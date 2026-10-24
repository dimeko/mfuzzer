use fast_rands::Rand;
use libafl::observers::{ExplicitTracking};

use serde_json;
use serde_hex::{SerHex,StrictPfx};
use libafl::{Evaluator, HasMetadata};
use shmem_providers::UnixShMemProvider;
use slog::Logger;
use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::fs::{self, File};
use slog::{warn};
use serde::{Serialize, Deserialize};
use std::time::Instant;

use libafl::corpus::{CorpusId, HasCurrentCorpusId, InMemoryCorpus, OnDiskCorpus, Testcase};
use libafl::events::{EventConfig, Launcher, LlmpRestartingEventManager, NopEventManager, SimpleEventManager};
use libafl::monitors::{MultiMonitor, SimpleMonitor};
use libafl_bolts::core_affinity::Cores;
use std::io::{BufRead, BufReader, Read, Write};
use core::time::Duration;
use libafl::executors::{ShadowExecutor};
use libafl::mutators::{HavocScheduledMutator, I2SRandReplaceBinonly};

use libafl::stages::{ReplayHook, ReplayRestarterMetadata, ReplayStage, ShadowTracingStage, Stage};
use libafl::state::{HasCurrentTestcase, HasExecutions, HasRand};

use libafl_targets::{
    CmpLogObserver, std_edges_map_observer
};
use std::{io, process};
use libafl::{
    corpus::{Corpus, InMemoryOnDiskCorpus},
    executors::{ExitKind},
    feedback_or, feedback_or_fast,
    feedbacks::{CrashFeedback, Feedback, MaxMapFeedback, StateInitializer, TimeFeedback, TimeoutFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::{BytesInput, HasTargetBytes},
    mutators::{havoc_mutations::havoc_mutations},
    observers::{CanTrack, HitcountsMapObserver, TimeObserver, VariableMapObserver},
    schedulers::{IndexesLenTimeMinimizerScheduler, QueueScheduler},
    stages::{CalibrationStage, StdMutationalStage},
    state::{HasCorpus, StdState},Error
};
use libafl::inputs::{ResizableMutator, ValueInput};

use libafl_bolts::os::unix_signals::Signal;
use libafl_bolts::{Named, ToSlice, generic_hash_std};
use libafl_bolts::{
    current_nanos,
    ownedref::OwnedMutSlice,
    rands::StdRand,
    shmem::{ShMemProvider, unix_shmem},
    tuples::{tuple_list},
};

use libafl_qemu::modules::utils::filters::{HasAddressFilterTuple, StdAddressFilter};
use libafl_qemu::modules::{CallTracerModule, CmpLogModule};
use libafl_qemu::{
    Qemu, QemuExitReason, QemuShutdownCause, Regs
};

use libafl_qemu::{
    config, config::QemuConfig,
    elf::EasyElf, GuestAddr,
    command::{StdCommandManager},
    emu::Emulator,
    executor::QemuExecutor,
    modules::{edges::StdEdgeCoverageModule, EmulatorModuleTuple},
    FastSnapshotManager, QemuInitError, StdEmulatorDriver
};
use libafl_targets::{EDGES_MAP_DEFAULT_SIZE, edges_map_mut_ptr};

// const MAX_INPUT_SIZE: usize = 1024 * 1024 * 1024 * 10;

/// On U-BOOT FIT parser methodology, the inputs are all on the BOOTM_FIT_IMAGE_ADDR.
/// That address then is used by U-BOOT to load the booting image (test input) on every execution
const BOOTM_FIT_IMAGE_ADDR: GuestAddr = 0x90000000;
const TEST_CASES_LOG: &'static str = "./fuzz_campaign_log.log";
const COVERAGE_DUMP: &'static str = "./coverage_dump.cov";
const BROKER_PORT: u16 = 1336;

use libafl_targets::{MAX_EDGES_FOUND};

use crate::config::BreakpointSet;
use crate::fit_parser::{FitImage, OffsetInfo};
// use crate::mutator::RandBytesMutator;

/// The FIT image field that a testcase was executed at
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct FitImageInputOffsetMeta {
    offset_info: OffsetInfo,
}
libafl_bolts::impl_serdeany!(FitImageInputOffsetMeta);

/// The FIT image field of the last execution. It is kept on the state (not on a testcase)
/// so that [`FitOffsetFeedback`] can attach it to the testcase that gets created out of that execution
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct LastFitOffsetMeta {
    offset_info: OffsetInfo,
}
libafl_bolts::impl_serdeany!(LastFitOffsetMeta);

/// The FIT image field that the [`RandBytesMutator`] requested for the input it just generated.
/// The harness takes it out of the state, so it only applies to the very next execution
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct RequestedFitOffsetMeta {
    offset_info: OffsetInfo,
}
libafl_bolts::impl_serdeany!(RequestedFitOffsetMeta);

/// Select a random field of the FIT image. The fields are parsed once, when the
/// FIT image is loaded, so no parsing happens here
fn select_fit_offset_and_len<S>(state: &mut S, fit_image: &FitImage) -> OffsetInfo
where
    S: HasRand,
{
    *state.rand_mut().choose(fit_image.get_offs()).expect("FIT image has no fields")
}

/// Used by the [`RandBytesMutator`] before every mutation: select a random field,
/// request it for the next execution and return the length of the input to generate
// fn request_fit_offset_and_len<S>(state: &mut S, fit_image: &FitImage) -> usize
// where
//     S: HasRand + HasMetadata,
// {
//     let offset_info = select_fit_offset_and_len(state, fit_image);
//     state.add_metadata(RequestedFitOffsetMeta { offset_info });
//     offset_info.length
// }

/// The FIT image field to insert the input of the current execution at. That is:
/// 1. the field requested by the [`RandBytesMutator`] that generated the input, or
/// 2. the field of the testcase currently being processed (calibration, and mutation of a testcase
///    by the other mutational stages), or
/// 3. a random field for inputs that are not related to any testcase (e.g. initial inputs).
///
/// The field is kept in [`LastFitOffsetMeta`], for [`FitOffsetFeedback`] to attach it to the new testcase
fn fit_offset_for_execution<S>(state: &mut S, fit_image: &FitImage) -> OffsetInfo
where
    S: HasCurrentTestcase<BytesInput> + HasRand + HasMetadata,
{
    let offset_info = state
        .remove_metadata::<RequestedFitOffsetMeta>()
        .map(|requested| requested.offset_info)
        .or_else(|| current_testcase_fit_offset(state))
        .unwrap_or_else(|| select_fit_offset_and_len(state, fit_image));
    state.add_metadata(LastFitOffsetMeta { offset_info });
    offset_info
}

/// The FIT image field that was recorded for the testcase currently being processed (e.g. replayed)
fn current_testcase_fit_offset<S>(state: &S) -> Option<OffsetInfo>
where
    S: HasCurrentTestcase<BytesInput>,
{
    state
        .current_testcase()
        .ok()
        .and_then(|tc| tc.metadata_map().get::<FitImageInputOffsetMeta>().map(|m| m.offset_info))
}

/// A feedback that never makes an input interesting by itself. It only attaches the FIT image field
/// that an input was executed at to the testcase, when the input is added to the corpus or the solutions.
/// It also trims the stored input to the field length: only those bytes were executed (see [`trim_to_field`]),
/// so the testcase, and every input mutated from it, starts from exactly what reached U-Boot
#[derive(Debug)]
struct FitOffsetFeedback;

impl Named for FitOffsetFeedback {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("FitOffsetFeedback");
        &NAME
    }
}

impl<S> StateInitializer<S> for FitOffsetFeedback {}

impl<EM, I, OT, S> Feedback<EM, I, OT, S> for FitOffsetFeedback
where
    S: HasMetadata,
    I: AsMut<Vec<u8>>,
{
    // Runs before the testcase is added to the corpus, so the trimmed input is what gets written to disk
    fn append_metadata(&mut self, state: &mut S, _manager: &mut EM, _observers: &OT, testcase: &mut Testcase<I>) -> Result<(), Error> {
        if let Some(last) = state.metadata_map().get::<LastFitOffsetMeta>() {
            let offset_info = last.offset_info;
            testcase.add_metadata(FitImageInputOffsetMeta { offset_info });
            if let Some(input) = testcase.input_mut() {
                input.as_mut().truncate(offset_info.length);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct OldCorpusMeta {
    elapsed_time: Option<Duration>,
}
libafl_bolts::impl_serdeany!(OldCorpusMeta);

#[derive(Debug, Clone)]
pub struct SrcLocStruct {
    _pc: usize,
    hits: usize,
}

pub fn dump_covered_lines() -> Vec<SrcLocStruct> {
    let mut res = Vec::new();
    unsafe {
        let map = edges_map_mut_ptr();
        let map_ptr = std::slice::from_raw_parts_mut(map, EDGES_MAP_DEFAULT_SIZE);
        for (i, hits) in map_ptr.iter().enumerate() {
            let loc = SrcLocStruct {
                _pc: i,
                hits: *hits as usize,
            };
            res.push(loc);
        }
    }
    res
}

#[derive(Serialize, Deserialize)]
struct LogMessage {
    /// The FIT image field the input was written to (None when fuzzing the UART)
    offset_info: Option<OffsetInfo>,
    exit_reason: Option<String>,
    #[serde(with = "SerHex::<StrictPfx>")]
    breakpoint: u64,
    breakpoint_name: Option<String>,
    #[serde(with = "SerHex::<StrictPfx>")]
    pc: u64,
    result: ExitKind,
    elapsed_time: Option<Duration>,
    #[serde(with = "SerHex::<StrictPfx>")]
    input_hash: u64,
}

impl LogMessage {
    fn default() -> Self {
        Self {
            offset_info: None,
            exit_reason: None,
            breakpoint: 0,
            breakpoint_name: None,
            pc: 0,
            result: ExitKind::Crash,
            elapsed_time: None,
            input_hash: 0
        }
    }
}

/// A hook that dumps coverage to files
#[derive(Debug, Clone)]
pub struct EdgeCoverageDumpHook {
    output_dir: Option<PathBuf>,
    _slog: Logger,
    flog: Logger,
}

impl EdgeCoverageDumpHook {
    /// Create a new [`CoverageDumpHook`]
    ///
    /// Coverage will be dumped to lcov .info files in `output_dir` if provided.
    #[must_use]
    pub fn new(_slog: Logger, flog: Logger, output_dir: Option<PathBuf>) -> Self {
        Self { _slog, flog, output_dir }
    }
}

impl<I, S> ReplayHook<I, S> for EdgeCoverageDumpHook
where
    S: HasCorpus<I> + HasCurrentCorpusId,
{
    fn pre_exec(&mut self, state: &mut S, _input: &I, id: CorpusId) -> Result<(), Error> {
        // ReplayStage does not set the current testcase, but the harness needs it to read
        // the testcase's metadata (e.g. the FIT image offset)
        state.set_corpus_id(id)
    }

    fn post_exec(&mut self, state: &mut S, _input: &I, id: CorpusId) -> Result<(), Error> {
        state.clear_corpus_id()?;
        if let Some(output_dir) = &self.output_dir {
            let map = dump_covered_lines();
            let corpus = state.corpus();
            let testcase = corpus.get(id)?.borrow();
            let old_corpus_meta: &OldCorpusMeta = testcase.metadata_map().get::<OldCorpusMeta>().unwrap();
            
            match fs::OpenOptions::new().create(true).append(true).open(PathBuf::from(output_dir).join(COVERAGE_DUMP)) {
                Ok(mut f) => {
                    let mut output_str = String::new();
                    let mut hit_sum = 0;
                    let mut unique_edges = 0;
                    for loc in map {
                        if loc.hits > 0 {
                            unique_edges = unique_edges + 1;
                        }
                        hit_sum = hit_sum + loc.hits;
                    }
                    let elapsed_time: Duration = match old_corpus_meta.elapsed_time {
                        Some(_el) => {
                            _el
                        },
                        None => {
                            return Ok(());
                        }
                    };
                    output_str.push_str(format!("HITS:{:?} ELAPSED_TIME:{:?} UNIQUE_HITS:{:?}\n", hit_sum, elapsed_time, unique_edges).as_str());
                    match f.write(output_str.as_bytes()) {
                        Ok(_) => {},
                        Err(_e) => {
                            error!(self.flog, "Could not dump coverage in dump file");
                        }
                    }
                }
                Err(_e) => {}
            }
        }
        Ok(())
    }
}

fn create_emulator<C, ET, I, S>(
    modules: ET,
    kernel: &Path,
) -> Result<
    Emulator<C, StdCommandManager<S>, StdEmulatorDriver, ET, I, S, FastSnapshotManager>,
    QemuInitError,
>
where
    ET: EmulatorModuleTuple<I, S> + HasAddressFilterTuple,
    I: HasTargetBytes + Unpin,
    S: HasExecutions + Unpin,
{

    // U-Boot only uses the first 1GB, the KASan shadow (128MB) lives right after it and QEMU puts
    // its DTB at the end of RAM, so it needs more than 1GB + 128MB + 2MB (KASAN_* in patcher/patch_uboot.py)
    let qemu_config = QemuConfig::builder()
        .machine("virt")
        .monitor(config::Monitor::Null)
        .raw_options(format!("-m 1280M -bios {}", kernel.display()))
        .no_graphic(true)
        .snapshot(true)
        .drives([config::Drive::builder()
            .interface(config::DriveInterface::None)
            .format(config::DiskImageFileFormat::Qcow2)
            .file(format!("./dummy.qcow2"))
            .build()])
       .build();

    Emulator::builder()
        .qemu_parameters(qemu_config)
        .modules(modules)
        .build()
}

fn create_edges_observer() -> ExplicitTracking<HitcountsMapObserver<VariableMapObserver<'static, u8>>, true, false> {
    let edges_observer = unsafe {
        HitcountsMapObserver::new(VariableMapObserver::from_mut_slice(
            "edges",
            OwnedMutSlice::from_raw_parts_mut(edges_map_mut_ptr(), EDGES_MAP_DEFAULT_SIZE),
            &raw mut MAX_EDGES_FOUND,
        ))
        .track_indices()
    };
    return edges_observer;
}

/// Overwrite the FIT image field `offset_info` with `input`, in the memory that U-BOOT loads the
/// FIT image from. At most `offset_info.length` bytes are written, so the input never spills over
/// the next fields. A shorter input only overwrites the beginning of the field and the rest keeps
/// its original bytes (the original image is restored from the snapshot on every execution)
fn inject_fit_input(qemu: Qemu, _: &[u8], offset_info: &OffsetInfo, input: &[u8]) {
    let bytes = trim_to_field(input, offset_info);
    if bytes.is_empty() {
        return;
    }
    if qemu.write_mem(BOOTM_FIT_IMAGE_ADDR + offset_info.offset as GuestAddr, bytes).is_err() {
        process::abort();
    }
}

/// The part of an input that fits in a FIT image field, i.e. the bytes that are actually executed
fn trim_to_field<'a>(input: &'a [u8], offset_info: &OffsetInfo) -> &'a [u8] {
    &input[..input.len().min(offset_info.length)]
}

/// Runtime address of a U-Boot symbol. `EasyElf::resolve_symbol` only adds its load address for
/// ET_DYN (PIC) binaries, U-Boot is ET_EXEC and moves itself at runtime (relocate_code), so the
/// relocation offset found by `MFuzzer::_uboot_reloc_offset` is added here
fn resolve_uboot_symbol(elf: &EasyElf, name: &str, reloc_offset: GuestAddr) -> GuestAddr {
    let link_address = elf.resolve_symbol(name, reloc_offset).unwrap_or_else(|| panic!("Symbol {name:?} not found")) as GuestAddr;
    link_address.wrapping_add(reloc_offset)
}

/// MFuzzer is the main fuzzer that bootstraps, configres and runs the fzz test
pub struct MFuzzer {
    slog: Logger,
    flog: Logger,
    input: PathBuf,
    output: PathBuf,
    fit_image: PathBuf,
    input_to_evaluate: PathBuf,
    timeout: u64,
    /// The U-Boot ELF, booted with -bios and used to resolve symbols
    kernel: PathBuf,
    ok_breakpoints: HashMap<GuestAddr, String>,
    crash_breakpoints: HashMap<GuestAddr, String>,
    /// The exit ok and crash symbols of the running command, from the config file
    breakpoints: BreakpointSet,
    /// How far U-Boot moved itself at boot (relocate_code), added to every symbol of the ELF.
    /// Set by `_uboot_reloc_offset` right after the emulator is created
    reloc_offset: GuestAddr
}

// type MState = StdState<InMemoryOnDiskCorpus<BytesInput>, BytesInput, StdRand, InMemoryOnDiskCorpus<BytesInput>>;

impl MFuzzer {
    // -------------------------------------------------------------------------------------------
    pub fn new_fit_fuzzer(sl: Logger, fl: Logger, output: PathBuf, input: PathBuf, fit_image: PathBuf, timeout: u64, kernel: PathBuf, breakpoints: BreakpointSet) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input,
            output,
            fit_image,
            input_to_evaluate: PathBuf::new(),
            timeout,
            kernel,
            ok_breakpoints: HashMap::new(),
            crash_breakpoints: HashMap::new(),
            breakpoints,
            reloc_offset: 0
        }
    }

    pub fn new_uart_fuzzer(sl: Logger, fl: Logger, output: PathBuf, input: PathBuf, timeout: u64, kernel: PathBuf, breakpoints: BreakpointSet) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input,
            output,
            fit_image: PathBuf::new(),
            input_to_evaluate: PathBuf::new(),
            timeout,
            kernel,
            ok_breakpoints: HashMap::new(),
            crash_breakpoints: HashMap::new(),
            breakpoints,
            reloc_offset: 0
        }
    }

    pub fn new_evaluate_uart_input(sl: Logger, fl: Logger, input_to_evaluate: PathBuf, timeout: u64, kernel: PathBuf, breakpoints: BreakpointSet) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input: PathBuf::new(),
            output: PathBuf::new(),
            fit_image: PathBuf::new(),
            input_to_evaluate,
            timeout,
            kernel,
            ok_breakpoints: HashMap::new(),
            crash_breakpoints: HashMap::new(),
            breakpoints,
            reloc_offset: 0
        }
    }

    pub fn new_evaluate_fit_input(sl: Logger, fl: Logger, input_to_evaluate: PathBuf, fit_image: PathBuf, timeout: u64, kernel: PathBuf, breakpoints: BreakpointSet) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input: PathBuf::new(),
            output: PathBuf::new(),
            fit_image,
            input_to_evaluate,
            timeout,
            kernel,
            ok_breakpoints: HashMap::new(),
            crash_breakpoints: HashMap::new(),
            breakpoints,
            reloc_offset: 0
        }
    }

    pub fn new_coverage_dump_fit(sl: Logger, fl: Logger, fit_image: PathBuf, timeout: u64, kernel: PathBuf, breakpoints: BreakpointSet) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input: PathBuf::new(),
            output: PathBuf::new(),
            fit_image,
            input_to_evaluate: PathBuf::new(),
            timeout,
            kernel,
            ok_breakpoints: HashMap::new(),
            crash_breakpoints: HashMap::new(),
            breakpoints,
            reloc_offset: 0
        }
    }

    pub fn new_coverage_dump_uart(sl: Logger, fl: Logger, timeout: u64, kernel: PathBuf, breakpoints: BreakpointSet) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input: PathBuf::new(),
            output: PathBuf::new(),
            fit_image: PathBuf::new(),
            input_to_evaluate: PathBuf::new(),
            timeout,
            kernel,
            ok_breakpoints: HashMap::new(),
            crash_breakpoints: HashMap::new(),
            breakpoints,
            reloc_offset: 0
        }
    }
    // ------------------------------------------------------------------------------- Util functions -------------------------------------------------------------------------------

    fn _remove_old_output(&self) {
        // Configure the filesystem (files and folders)
        info!(self.flog, "Removing previous objectives directory"); 
        let _ = fs::remove_dir_all(self.output.clone()).or_else(|err: io::Error| {
            warn!(self.flog, "Error removing output dir: {:?}", err);
            Err("no worries")
        });
    }

    /// U-Boot copies itself to the top of RAM in relocate_code(addr_sp, new_gd, relocaddr) and
    /// continues there with board_init_r, so the ELF symbols (link addresses) are not valid after it.
    /// Runs U-Boot until one of the two, both still at their link address:
    /// - relocate_code: U-Boot relocates, the destination is its 3rd argument (a2)
    /// - board_init_r: U-Boot reached it without relocating, the offset is 0
    /// Must be called right after the emulator is created, before any other symbol is resolved.
    fn _uboot_reloc_offset(&self, qemu: Qemu) -> GuestAddr {
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            &self.kernel,
            &mut elf_buffer,
        ).unwrap();
        let start = resolve_uboot_symbol(&elf, "_start", 0);
        let relocate_code = resolve_uboot_symbol(&elf, "relocate_code", 0);
        let board_init_r = resolve_uboot_symbol(&elf, "board_init_r", 0);

        qemu.set_breakpoint(relocate_code);
        qemu.set_breakpoint(board_init_r);
        let reloc_offset = unsafe {
            match qemu.run() {
                Ok(QemuExitReason::Breakpoint(addr)) if addr == relocate_code => {
                    let relocaddr = qemu.read_reg(Regs::A2).expect("Could not read the relocate_code destination") as GuestAddr;
                    relocaddr.wrapping_sub(start)
                },
                Ok(QemuExitReason::Breakpoint(addr)) if addr == board_init_r => 0,
                r => panic!("U-Boot did not reach relocate_code or board_init_r: {:?}", r),
            }
        };
        qemu.remove_breakpoint(relocate_code);
        qemu.remove_breakpoint(board_init_r);

        info!(self.flog, "U-Boot relocation offset: {reloc_offset:#x} (_start @ {:#x})", start.wrapping_add(reloc_offset));
        reloc_offset
    }

    fn _qemu_break_on_symbol(&self, qemu: Qemu, stop_symbol: &str) {
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            &self.kernel,
            &mut elf_buffer,
        ).unwrap();
        let cli_loop_breakpoint = resolve_uboot_symbol(&elf, stop_symbol, self.reloc_offset);
        info!(self.flog, "cli_loop @ {cli_loop_breakpoint:#x}");
        qemu.set_breakpoint(cli_loop_breakpoint);
        unsafe {
            // The breakpoint eventually will be hit and thiw will be the right time to create a snapshot
            match qemu.run() {
                Ok(QemuExitReason::Breakpoint(addr)) => {
                    info!(self.flog, "Breakpoint hit: {:?}", addr);
                }
                Err(e) => {
                    warn!(self.flog, "Unexpected QEMU exit: {:?}", e);
                    panic!("Unexpected QEMU exit.");
                },
                _ => {
                    panic!("Unknown error in QEMU run");
                }
            }
        }
        qemu.remove_breakpoint(cli_loop_breakpoint);
    }

    fn _set_exit_ok_breakpoint(&self, qemu: Qemu, symbols_list: &[String]) -> HashMap<GuestAddr, String> {
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            &self.kernel,
            &mut elf_buffer,
        ).unwrap();
        let mut breakpoints: HashMap<GuestAddr, String> = HashMap::new();
        for symbol in symbols_list {
            let breakpoint_address = resolve_uboot_symbol(&elf, symbol, self.reloc_offset);
            info!(self.flog, "exit_ok_breakpoint @ {breakpoint_address:#x}");
            qemu.set_breakpoint(breakpoint_address);
            breakpoints.insert(breakpoint_address, symbol.to_string());
        }
        breakpoints
    }

    fn _set_exit_crash_breakpoint(&self, qemu: Qemu, symbols_list: &[String]) -> HashMap<GuestAddr, String> {
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            &self.kernel,
            &mut elf_buffer,
        ).unwrap();
        let mut breakpoints: HashMap<GuestAddr, String> = HashMap::new();
        for symbol in symbols_list {
            let breakpoint_address = resolve_uboot_symbol(&elf, symbol, self.reloc_offset);
            info!(self.flog, "crash_breakpoint @ {breakpoint_address:#x}");
            qemu.set_breakpoint(breakpoint_address);
            breakpoints.insert(breakpoint_address, symbol.to_string());
        }
        breakpoints
    }

    fn _qemu_run(qemu: Qemu, crash_breakpoints: HashMap<GuestAddr, String>, ok_breakpoints: HashMap<GuestAddr, String>) -> (ExitKind, String, GuestAddr, String) {
        let mut _ret_exit = ExitKind::Ok;
        let mut _breakpoint = 0;
        let mut _breakpoint_name = String::new();
        let mut _exit_reason = String::new();
        unsafe {
            match qemu.run() {
                Ok(QemuExitReason::Breakpoint(_b)) => { 
                    if crash_breakpoints.contains_key(&_b) {
                        _ret_exit = ExitKind::Crash;
                        _breakpoint_name = crash_breakpoints.get(&_b).unwrap().to_string();
                    } else if ok_breakpoints.contains_key(&_b)  {
                        _ret_exit = ExitKind::Ok;
                        _breakpoint_name = ok_breakpoints.get(&_b).unwrap().to_string();
                    } else {
                        _ret_exit = ExitKind::Ok;
                    }
                    _breakpoint = _b;
                    _exit_reason = String::from("QemuExitReason::Breakpoint");
                },
                Ok(QemuExitReason::End(QemuShutdownCause::HostSignal(
                    Signal::SigInterrupt,
                ))) => process::abort(),
                Ok(QemuExitReason::Crash) => {
                    _ret_exit = ExitKind::Crash;
                    _exit_reason = String::from("QemuExitReason::Crash");
                },
                Ok(QemuExitReason::SyncExit) => {
                    _ret_exit = ExitKind::Ok;
                    _exit_reason = String::from("QemuExitReason::SyncExit");
                },
                Ok(QemuExitReason::Timeout) => {
                    _ret_exit = ExitKind::Timeout;
                    _exit_reason = String::from("QemuExitReason::Timeout");
                },
                Err(_e) => {
                    _ret_exit = ExitKind::Crash;
                    _exit_reason = String::from("QemuExitReason::Crash");
                },
                _ => {
                    _ret_exit = ExitKind::Ok;
                    _exit_reason = String::from("UNKNOWN");
                } 
            }       
            return (_ret_exit, _exit_reason, _breakpoint, _breakpoint_name)
        }
    }

    fn _save_run_to_log_file(&self, mut msg: LogMessage, start_time: Instant, input: ValueInput<Vec<u8>>) {
        let test_campaign_log: PathBuf = [self.output.clone(), PathBuf::from(TEST_CASES_LOG)].iter().collect();
        match fs::OpenOptions::new().create(true).append(true).open(test_campaign_log) {
            Ok(mut f) => {
                let elapsed_time = start_time.elapsed();
                let input_hash = generic_hash_std(&input);
                msg.elapsed_time = Some(elapsed_time);
                msg.input_hash = input_hash;

                match serde_json::to_string(&msg) {
                    Ok(mut _lstring) => {
                        _lstring.push('\n');

                        match f.write(_lstring.as_bytes()) {
                            Ok(_) => {},
                            Err(_) => {}
                        }    
                    },
                    Err(_e) => {}
                }
            },
            Err(_) => {}
        };
    }

    // ------------------------------------------------------------------------------- End of util functions -------------------------------------------------------------------------------

    pub fn evaluate_uart_input(&mut self) {
        info!(self.flog, "Evaluate U-BOOT UART input"); 
        // ----------------------------------------------------
        let timeout = Duration::from_millis(self.timeout);
        let input_to_evaluate = PathBuf::from(self.input_to_evaluate.clone());

        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            &self.kernel,
            &mut elf_buffer,
        ).map_err(|_| format!("U-Boot ELF {} not found", self.kernel.display())).unwrap();
        // Set a breakpoint to memory bugs found with KAsan
        
        let mut emu_edges_observer  = create_edges_observer();

        let emulator_modules = tuple_list!(
            StdEdgeCoverageModule::builder().map_observer(emu_edges_observer.as_mut()).build().expect("Could not create modules"),
            CmpLogModule::default(),
        );
        let emu = create_emulator(emulator_modules, &self.kernel).expect("Could not create emulator");
        let qemu = emu.qemu();
        self.reloc_offset = self._uboot_reloc_offset(qemu);
        // The input buffer was relocated with the rest of U-Boot's data
        let libafl_fuzz_input_address = resolve_uboot_symbol(&elf, "LIBAFL_FUZZ_INPUT_INTERNAL", self.reloc_offset);
        info!(self.flog, "libafl_fuzz_input_address @ {libafl_fuzz_input_address:#x}");
        
        self.ok_breakpoints = self._set_exit_ok_breakpoint(qemu, &self.breakpoints.exit_ok);
        self.crash_breakpoints = self._set_exit_crash_breakpoint(qemu, &self.breakpoints.crash);
        self._qemu_break_on_symbol(qemu, "cli_loop");
        let mut harness = |emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut StdState<_,_,_,_>, input: &BytesInput| {
            let qemu = emulator.qemu();
            // create a temp buffer with the input
            let mut new_byte_in = input.clone();

            let mut _ret_exit: ExitKind = ExitKind::Ok;
            new_byte_in.extend([13].iter());
            let input_bytes = new_byte_in.target_bytes();
            let buf = input_bytes.to_slice();
            info!(self.flog, "{}", format!("Writing {:?}", buf ).as_str());
            match qemu.write_mem(libafl_fuzz_input_address, buf) {
                Err(_e) => {
                    process::abort();
                },
                _ => {}
            };

            
            let (ret, exit_reason, _, _) = MFuzzer::_qemu_run(qemu, self.crash_breakpoints.clone(), self.ok_breakpoints.clone());
            info!(self.flog, "Exit reason @ {exit_reason}");
            ret
        };

        let mut feedback = feedback_or!(
            TimeoutFeedback::new()
        );
        // Objectives in the LibAFL universe, is th set of conditions that make an execution a crash
        let mut objective = feedback_or_fast!(CrashFeedback::new());
        // The execution estate
        let mut state = StdState::new(
                StdRand::with_seed(current_nanos()),
                InMemoryCorpus::new(),
                InMemoryCorpus::new(),
                &mut feedback,
                &mut objective)
            .unwrap();
        let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), feedback, objective);
        let mon = SimpleMonitor::new(|s| println!("{s}"));

        // The event manager handle the various events generated during the fuzzing loop
        // such as the notification of the addition of a new item to the corpus
        let mut mgr = SimpleEventManager::new(mon);
        let edges_observer = HitcountsMapObserver::new(unsafe { std_edges_map_observer("edges") }).track_indices();
        // Create a QEMU executor
        let mut executor = QemuExecutor::new(
            emu,
            &mut harness,
            tuple_list!(edges_observer),
            &mut fuzzer,
            &mut state,
            &mut mgr,
            timeout,
        ).expect("Failed to create QemuExecutor");
            
        executor.break_on_timeout();

        let  _ = match fs::OpenOptions::new().read(true).open(input_to_evaluate.clone()) {
            Ok(mut input_file) => {
                let mut input_bytes: Vec<_> = vec![];
                input_file.read_to_end(&mut input_bytes).unwrap();
                let _ = fuzzer.evaluate_input(&mut state,&mut executor,  &mut mgr, &BytesInput::new(input_bytes)).unwrap();
            },
            Err(_er) => {
                error!(self.flog, "Error opening file {:?}: {:?}", input_to_evaluate, _er);
            }
        };
    }

    // -------------------------------------------------------------------------------------------
    pub fn fuzz_uart(&mut self) {
        info!(self.flog, "Fuzzing U-BOOT UART parser"); 
        // ----------------------------------------------------
        // Prepare the files and folders that will be needed later
        let timeout = Duration::from_millis(self.timeout);
        let _to = self.timeout.clone();
        info!(self.flog, "Timeout @ {_to:?}");
        let cores = Cores::from_cmdline("0").unwrap();
        // ----------------------------------------------------
        self._remove_old_output();
        let shm_provider = unix_shmem::UnixShMemProvider::new().expect("Failed to init shared memory");

        // ----------------------------------------------------
        // Load the U-BOOT binary
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            &self.kernel,
            &mut elf_buffer,
        ).unwrap();

        // Set a breakpoint to memory bugs found with KAsan
        // ----------------------------------------------------

        let start_time = Instant::now();
        // Prepare the execution client
        let mut run_client = |_: Option<_>, mut mgr: LlmpRestartingEventManager<_, _, _, _, _>, _client_description: libafl::events::ClientDescription| {    
            // Observes the code block limits of the current fuzzing state. The more code blocks are run the more
            // adges have been observed
            let mut edges_observer = create_edges_observer();
            // Modules to be laoded in the emulator
            let emulator_modules = tuple_list!(
                StdEdgeCoverageModule::builder().map_observer(edges_observer.as_mut()).build().expect("Could not create modules"),
                CmpLogModule::default(),
            );
            // The time observer
            let time_observer = TimeObserver::new("time");

            // Feedback in the universe of LibAFL, is the set of conditions that make an execution interesting
            let mut feedback = feedback_or!(
                MaxMapFeedback::new(&edges_observer),
                TimeFeedback::new(&time_observer),
                // TimeoutFeedback::new()
            );

            // Objectives in the LibAFL universe, is the set of conditions that make an execution a crash
            let mut objective = feedback_or_fast!(CrashFeedback::new());

            // create the emulator
            let emu = create_emulator(emulator_modules, &self.kernel).expect("Could not create emulator");
            let qemu = emu.qemu();
            self.reloc_offset = self._uboot_reloc_offset(qemu);
            // The input buffer was relocated with the rest of U-Boot's data
            let libafl_fuzz_input_address = resolve_uboot_symbol(&elf, "LIBAFL_FUZZ_INPUT_INTERNAL", self.reloc_offset);
            info!(self.flog, "libafl_fuzz_input_address @ {libafl_fuzz_input_address:#x}");
            self.ok_breakpoints = self._set_exit_ok_breakpoint(qemu, &self.breakpoints.exit_ok);
            info!(self.flog, "Ok breakpoints set: {:?}", self.ok_breakpoints);
            self.crash_breakpoints = self._set_exit_crash_breakpoint(qemu, &self.breakpoints.crash);
            info!(self.flog, "Crash breakpoints set: {:?}", self.crash_breakpoints);
            self._qemu_break_on_symbol(qemu, "cli_loop");

            let snap = qemu.create_fast_snapshot(true);

            // Save the snapshot
            // qemu.save_snapshot("uboot_snapshot", true);
            // Here is the harness, the code that will handle the input for every execution
            let mut harness = |emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut StdState<_,_,_,_>, input: &BytesInput| {
                let qemu = emulator.qemu();
                // create a temp buffer with the input
                let mut new_byte_in = input.clone();

                let mut log_message: LogMessage = LogMessage::default();
                // add the next line (\n) character at the end of the input. This is combined with the 
                // libafl code that was added to U-BOOt to handle the input:
                // Here is the code itself that handles the input. It check s whether the previous character 
                // is a new line. If it is a new line and the program does not have crashed, then the execution
                // is considered ok and we finally exit.
                //
                //        int libafl_get_next_buffer_char(void)
                //        {
                //            char _r = LIBAFL_FUZZ_INPUT_INTERNAL[LIBAFL_FUZZ_INPUT_INTERNAL_COUNTER++];
                //            if(LIBAFL_PREVIOUS_CHAR == 10) {
                //                libafl_exit_ok();
                //                return -1;
                //            }
                //            LIBAFL_PREVIOUS_CHAR = _r;
                //            return (int)_r;
                //        }
                //
                new_byte_in.extend([13].iter());
                let input_bytes = new_byte_in.target_bytes();
                let buf = input_bytes.to_slice();
                // run the input
                unsafe {
                    match qemu.write_mem(libafl_fuzz_input_address, buf) {
                        Err(_e) => {
                            process::abort();
                        },
                        _ => {}
                    };
                    let (_ret_exit, _exit_reason, _breakpoint, _breakpoint_name) = MFuzzer::_qemu_run(qemu, self.crash_breakpoints.clone(), self.ok_breakpoints.clone());
                    qemu.restore_fast_snapshot(snap);
                    log_message.result = _ret_exit;
                    log_message.exit_reason = Some(_exit_reason);
                    log_message.breakpoint = _breakpoint as u64;
                    log_message.breakpoint_name = Some(_breakpoint_name);
                    self._save_run_to_log_file(log_message, start_time, input.clone());
                    _ret_exit
                }
            };
           
            let mut corpus_dir = self.output.clone();
            corpus_dir.push("corpus");
            let mut crashes_dir = self.output.clone();
            crashes_dir.push("crashes");
            // The execution estate
            let mut state = StdState::new(
                // RNG
                StdRand::with_seed(current_nanos()),
                // Corpus that will be evolved, we keep it in memory for performance
                OnDiskCorpus::new(corpus_dir.clone()).expect("No corpus dir"),
                // Corpus in which we store solutions (crashes in this example),
                // on disk so the user can get them after stopping the fuzzer
                OnDiskCorpus::new(crashes_dir.clone()).expect("No crashes dir"),
                // States of the feedbacks.
                // The feedbacks can report the data that should persist in the State.
                &mut feedback,
                // Same for objective feedbacks
                &mut objective)
            .unwrap();
            // A minimization+queue policy to get testcasess from the corpus
            let scheduler =
                IndexesLenTimeMinimizerScheduler::new(&edges_observer, QueueScheduler::new());
            // A fuzzer with feedbacks and a corpus scheduler
            let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);
            // -------------------------------------------------------------------------------
            // Below we specify the stages that process the input after each execution
            // Setup a havoc mutator with a mutational stage. Havoc mutations are an AFL+ defined type of mutations. 
            // Some of those are:
            //      BitFlipMutator,
            //      ByteFlipMutator,
            //      ByteIncMutator,
            //      ByteDecMutator,
            //      ByteNegMutator,
            let havoc_mutator = StdMutationalStage::new(
                HavocScheduledMutator::new(havoc_mutations())
            );

            let i2s_mutator = StdMutationalStage::new(
                HavocScheduledMutator::new(tuple_list!(I2SRandReplaceBinonly::new()))
            );

            let tracing = ShadowTracingStage::new();
            // Create an observation channel to keep track of the cmp operations
            let cmplog_observer = CmpLogObserver::new("cmplog_obs", true);

            
            let calibration_feedback = MaxMapFeedback::new(&edges_observer);

            // Create a QEMU executor
            let mut executor = QemuExecutor::new(
                emu,
                &mut harness,
                tuple_list!(edges_observer, time_observer), // cmpredqueelog_observer
                &mut fuzzer,
                &mut state,
                &mut mgr,
                timeout,
            ).expect("Failed to create QemuExecutor");
            
            executor.break_on_timeout();

            let mut shadow_executor = ShadowExecutor::new(executor, tuple_list!(cmplog_observer));
            let mut stages = tuple_list!(
                CalibrationStage::new(&calibration_feedback),
                tracing,
                // colorization,
                i2s_mutator,
                havoc_mutator
            );  

            if state.must_load_initial_inputs() {
                state
                    .load_initial_inputs(&mut fuzzer, &mut shadow_executor, &mut mgr, &[self.input.clone()])
                    .unwrap_or_else(|_| {
                        println!("Failed to load initial corpus.");
                        process::exit(0);
                    });
            }

            fuzzer
                .fuzz_loop(&mut stages, &mut shadow_executor, &mut state, &mut mgr)
                .expect("Oh shit");               
            Ok(())
        };
        let mon = MultiMonitor::new(|s| println!("{s}"));
        match Launcher::builder()
            .shmem_provider(shm_provider)
            .broker_port(BROKER_PORT)
            .configuration(EventConfig::from_build_id())
            .monitor(mon)
            .run_client(&mut run_client)
            .cores(&cores)
            .build()
            .launch() {

            Ok(()) => (),

            Err(Error::ShuttingDown) => debug!(self.flog, "Fuzzing stopped by user. Good bye."),

            Err(err) => panic!("Failed to run launcher: {err:?}"),
        }
    }

    pub fn coverage_dump_uart(&mut self, corpus_dir_input: PathBuf, log_file: PathBuf) {
        info!(self.flog, "Dump U-BOOT UART coverage");

        let timeout = Duration::from_millis(self.timeout);
        let corpus_dir = corpus_dir_input.clone();
        // ----------------------------------------------------

        self._remove_old_output();

        // Load the U-BOOT binary
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            &self.kernel,
            &mut elf_buffer,
        ).unwrap();

        // Set a breakpoint to memory bugs found with KAsan

        // ----------------------------------------------------

        let mut feedback = ();
        let mut objective = ();

        // ----------------------------------------------------
        info!(self.flog, "Creating State");
        let mut state = StdState::new(
            StdRand::new(),
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut feedback,
            &mut objective,
        )
        .unwrap();

        let paths = fs::read_dir(&corpus_dir);

        debug!(self.slog, "Searching for input metadata in the logfile");

        // --------------------------------------------------------------------------------- Load inputs into fuzzer memory
        let input_to_offsets: HashMap<u64, Vec::<(Option<OffsetInfo>, Option<Duration>)>> = MFuzzer::find_log_input_entry(log_file.clone());
        for path in paths.unwrap() {
            match path {
                Ok(_f) => {
                    let dir_entry_path = _f.path();
                    if dir_entry_path.is_file() {
                        
                        let path_string = dir_entry_path.file_name().unwrap().to_str().unwrap();
                        let fc: char = path_string.chars().nth(0).unwrap();

                        if fc != '.' && !path_string.ends_with("metadata") {

                            let mut file = File::open(&dir_entry_path).expect("No file found");
                            let mut buffer = vec![];
                            file.read_to_end(&mut buffer).expect("Buffer overflow");

                            let filename = dir_entry_path.to_str().unwrap();
                            let file_name = u64::from_str_radix(dir_entry_path.file_name().unwrap().to_str().unwrap(), 16).unwrap();
                            
                            let offset_elapsed_time_vec: &Vec::<(Option<OffsetInfo>, Option<Duration>)> = input_to_offsets.get(&file_name).unwrap();
                            for ofe in offset_elapsed_time_vec {

                                let mut testcase: Testcase<libafl::inputs::ValueInput<Vec<u8>>> = Testcase::new(BytesInput::new(buffer.clone()));
                                
                                // Inputs of FIT campaigns have the field they were executed at (UART ones do not)
                                if let Some(offset_info) = ofe.0 {
                                    testcase.add_metadata(FitImageInputOffsetMeta { offset_info });
                                }
                                testcase.add_metadata(OldCorpusMeta {
                                    elapsed_time: ofe.1
                                });
                                
                                *testcase.filename_mut() = Some(filename.to_string());
                                info!(self.flog, "Added file: {:?}", dir_entry_path);
                                state.corpus_mut().add(testcase).unwrap();
                            }
                            
                        }
                    }
                },
                Err(_e) =>{
                    error!(self.flog, "Could not open directory: {:?}", _e);
                }
            }
        }
        // -----------------------------------------------------------------------------------------------------------------
        state.add_metadata(ReplayRestarterMetadata::new());
        let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), feedback, objective);

        let mut edges_observer = create_edges_observer();
        // Modules to be laoded in the emulator
        let emulator_modules = tuple_list!(
            StdEdgeCoverageModule::builder().map_observer(edges_observer.as_mut()).build().expect("Could not create modules"),
            CallTracerModule::new(StdAddressFilter::default(), ())
        );
        let emu = create_emulator(emulator_modules, &self.kernel).expect("Could not create emulator");

        let qemu = emu.qemu();
        self.reloc_offset = self._uboot_reloc_offset(qemu);
        // The input buffer was relocated with the rest of U-Boot's data
        let libafl_fuzz_input_address = resolve_uboot_symbol(&elf, "LIBAFL_FUZZ_INPUT_INTERNAL", self.reloc_offset);
        info!(self.flog, "libafl_fuzz_input_address @ {libafl_fuzz_input_address:#x}");

        self.ok_breakpoints = self._set_exit_ok_breakpoint(qemu, &self.breakpoints.exit_ok);
        self.crash_breakpoints = self._set_exit_crash_breakpoint(qemu, &self.breakpoints.crash);
        self._qemu_break_on_symbol(qemu, "cli_loop");

        let snap = qemu.create_fast_snapshot(true);        
        let mut harness =
            |emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut StdState<_,_,_,_>, input: &BytesInput| {
            let qemu = emulator.qemu();
                // create a temp buffer with the input
            let mut new_byte_in = input.clone();

            let mut _ret_exit: ExitKind = ExitKind::Ok;

            new_byte_in.extend([10].iter());
            let input_bytes = new_byte_in.target_bytes();
            let buf = input_bytes.to_slice();

            info!(self.flog, "Input buf: {:?}", String::from_utf8_lossy(buf));
            unsafe {
                match qemu.write_mem(libafl_fuzz_input_address, buf) {
                    Err(_e) => {
                        process::abort();
                    },
                    _ => {}
                };
                let (_ret_exit, _, _, _) = MFuzzer::_qemu_run(qemu, self.crash_breakpoints.clone(), self.ok_breakpoints.clone());
                qemu.restore_fast_snapshot(snap);
                _ret_exit
            }
        };
        
        let mut mgr = NopEventManager::new();
        let mut executor = QemuExecutor::new(
            emu,
            &mut harness,
            tuple_list!(edges_observer),
            &mut fuzzer,
            &mut state,
            &mut mgr,
            timeout,
        )
        .expect("Failed to create QemuExecutor");
        executor.break_on_timeout();
        // let mut executor = ShadowExecutor::new(executor,());

        if fs::exists("./dump_coverage_dir").unwrap() {
            fs::remove_dir_all("./dump_coverage_dir").unwrap();
        }
        fs::create_dir("./dump_coverage_dir").unwrap();
        let _dump_coverage_dir = Some(PathBuf::from("./dump_coverage_dir"));

        let mut stage = ReplayStage::with_hook(EdgeCoverageDumpHook::new(self.slog.clone(), self.flog.clone(), _dump_coverage_dir));
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
    }


    fn find_log_input_entry(log_file: PathBuf) -> HashMap<u64, Vec::<(Option<OffsetInfo>, Option<Duration>)>> {
        let file = File::open(&log_file).unwrap();
        let reader = BufReader::new(file);

        let mut hm = HashMap::<u64, Vec::<(Option<OffsetInfo>, Option<Duration>)>>::new();
        for line in reader.lines() {
            match line {
                Ok(_line) => {
                    let log_message: LogMessage = match serde_json::from_str(&_line) {
                        Ok(_lm) => {
                            _lm
                        },
                        Err(_e) => {
                            continue;
                        }
                    };
                    match hm.get_mut(&log_message.input_hash) {
                        Some(mut _vec) => {
                            // Keep only the first (earliest) execution of an input at each FIT field
                            let offset_exists = _vec.iter().any(|(offset_info, _)| *offset_info == log_message.offset_info);

                            if !offset_exists {
                                _vec.push((log_message.offset_info, log_message.elapsed_time));
                            }
                        },
                        None => {
                            hm.insert(log_message.input_hash, vec![(log_message.offset_info, log_message.elapsed_time)]);
                        }
                    };
                },
                Err(_er) => {
                    continue;
                }
            }
        }
        hm
    }

    pub fn coverage_dump_fit(&mut self, corpus_dir_input: PathBuf, log_file: PathBuf) {
        info!(self.flog, "Dump U-BOOT FIT coverage");

        let timeout = Duration::from_millis(self.timeout);
        let corpus_dir = corpus_dir_input.clone();


        let mut feedback = ();
        let mut objective = ();

        info!(self.flog, "Creating State");
        let mut state = StdState::new(
            StdRand::new(),
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut feedback,
            &mut objective,
        )
        .unwrap();

        let paths = fs::read_dir(&corpus_dir);

        info!(self.flog, "Searching for input metadata in the logfile");
        let input_to_offsets: HashMap<u64, Vec::<(Option<OffsetInfo>, Option<Duration>)>> = MFuzzer::find_log_input_entry(log_file.clone());
        for path in paths.unwrap() {
            match path {
                Ok(_f) => {
                    let dir_entry_path = _f.path();
                    if dir_entry_path.is_file() {
                        
                        let path_string = dir_entry_path.file_name().unwrap().to_str().unwrap();
                        let fc: char = path_string.chars().nth(0).unwrap();

                        if fc != '.' && !path_string.ends_with("metadata") {

                            let mut file = File::open(&dir_entry_path).expect("No file found");
                            let mut buffer = vec![];
                            file.read_to_end(&mut buffer).expect("Buffer overflow");

                            let filename = dir_entry_path.to_str().unwrap();
                            let file_name = u64::from_str_radix(dir_entry_path.file_name().unwrap().to_str().unwrap(), 16).unwrap();
                            
                            let offset_elapsed_time_vec: &Vec::<(Option<OffsetInfo>, Option<Duration>)> = input_to_offsets.get(&file_name).unwrap();
                            for ofe in offset_elapsed_time_vec {
                                let mut testcase: Testcase<libafl::inputs::ValueInput<Vec<u8>>> = Testcase::new(BytesInput::new(buffer.clone()));

                                // Inputs of FIT campaigns have the field they were executed at (UART ones do not)
                                if let Some(offset_info) = ofe.0 {
                                    testcase.add_metadata(FitImageInputOffsetMeta { offset_info });
                                }
                                testcase.add_metadata(OldCorpusMeta {
                                    elapsed_time: ofe.1
                                });
                                
                                *testcase.filename_mut() = Some(filename.to_string());
                                info!(self.flog, "Added file: {:?}", dir_entry_path);
                                state.corpus_mut().add(testcase).unwrap();
                            }
                        }
                    }
                },
                Err(_e) =>{
                    error!(self.flog, "Could not open directory: {:?}", _e);
                }
            }
        }
        state.add_metadata(ReplayRestarterMetadata::new());
        let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), feedback, objective);
        
        // Load the image in the emulator memory
        info!(self.flog, "Loading FIT image");
        let ftbfs = File::open(self.fit_image.clone()).unwrap();
        let mut fit_image_buff: Vec<u8> = Vec::new();
        let mut buf_reads = BufReader::new(ftbfs);
        buf_reads.read_to_end(&mut fit_image_buff).unwrap();

        let mut edges_observer = create_edges_observer();
        // Modules to be laoded in the emulator
        let emulator_modules = tuple_list!(
            StdEdgeCoverageModule::builder().map_observer(edges_observer.as_mut()).build().expect("Could not create modules"),
            CallTracerModule::new(StdAddressFilter::default(), ())
        );
        let emu = create_emulator(emulator_modules, &self.kernel).expect("Could not create emulator");

        let qemu = emu.qemu();
        self.reloc_offset = self._uboot_reloc_offset(qemu);
        self.ok_breakpoints = self._set_exit_ok_breakpoint(qemu, &self.breakpoints.exit_ok);
        self.crash_breakpoints = self._set_exit_crash_breakpoint(qemu, &self.breakpoints.crash);
        
        self._qemu_break_on_symbol(qemu, "do_bootm");

        info!(self.flog, "Loading FIT image to emulator");
        qemu.write_mem(BOOTM_FIT_IMAGE_ADDR, fit_image_buff.as_slice()).unwrap();
        let fit_image: FitImage = FitImage::new(&fit_image_buff).unwrap();

        let snap = qemu.create_fast_snapshot(true);
        let mut harness =
            |emulator: &mut Emulator<_, _, _, _, _, _, _>, state: &mut StdState<_,_,_,_>, input: &BytesInput| {
            let qemu = emulator.qemu();
            let new_byte_in = input.clone();

            let target = new_byte_in.target_bytes();
            let buf = target.to_slice();

            // Replay the input at the offset it was recorded with in the campaign log
            let fit_offset = current_testcase_fit_offset(state).unwrap_or_else(|| {
                warn!(self.flog, "No FIT offset recorded for the replayed input, selecting a random one");
                select_fit_offset_and_len(state, &fit_image)
            });

            debug!(self.flog, "Input buf: {:?} at offset {:?}", String::from_utf8_lossy(buf), fit_offset);
            inject_fit_input(qemu, &fit_image_buff, &fit_offset, buf);
            unsafe {
                let (_ret_exit, _, _, _) = MFuzzer::_qemu_run(qemu, self.crash_breakpoints.clone(), self.ok_breakpoints.clone());
                qemu.restore_fast_snapshot(snap);
                _ret_exit
            }
        };
        
        let mut mgr = NopEventManager::new();
        let mut executor = QemuExecutor::new(
            emu,
            &mut harness,
            tuple_list!(edges_observer),
            &mut fuzzer,
            &mut state,
            &mut mgr,
            timeout,
        )
        .expect("Failed to create QemuExecutor");
        executor.break_on_timeout();
        // let mut executor = ShadowExecutor::new(executor,());

        if fs::exists("./dump_coverage_dir").unwrap() {
            fs::remove_dir_all("./dump_coverage_dir").unwrap();
        }
        fs::create_dir("./dump_coverage_dir").unwrap();
        let _dump_coverage_dir = Some(PathBuf::from("./dump_coverage_dir"));

        let mut stage = ReplayStage::with_hook(EdgeCoverageDumpHook::new(self.slog.clone(), self.flog.clone(), _dump_coverage_dir));
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
    }

    // -------------------------------------------------------------------------------------------
    pub fn fuzz_fit_image(&mut self) {   
        info!(self.flog, "Fuzzing U-BOOT FIT"); 
        // ---------------------------------------------------------------
        let timeout = Duration::from_millis(self.timeout);
        let cores = Cores::from_cmdline("1").unwrap();
        // ---------------------------------------------------------------
        self._remove_old_output();

        let start_time = Instant::now();
        // Create the execution client
        let mut run_client = |_: Option<_>, mut mgr: LlmpRestartingEventManager<_, _, _, _, _>, _client_description: libafl::events::ClientDescription| {
            // Observes the code block limits of the current fuzzing state. The more code blocks are run the more
            // edges have been observed
            let mut edges_observer = create_edges_observer();
            // Setup the emulator modules
            let emulator_modules = tuple_list!(
                // DrCovModule::builder().path(cov_path).build(),
                StdEdgeCoverageModule::builder()
                    .map_observer(edges_observer.as_mut())
                    .build().expect("Could not create modules"),
                CmpLogModule::default(),
            );

            // Create an observation channel to keep track of the execution time
            let time_observer = TimeObserver::new("time");
            // Create an observation channel to keep tracl of the cmp operations
            let cmplog_observer = CmpLogObserver::new("cmplog", true);
            
            // Feedback to rate the interestingness of an input
            // This one is composed by two Feedbacks in OR
            let mut feedback = feedback_or!(
                // New maximization map feedback linked to the edges observer and the feedback state
                MaxMapFeedback::new(&edges_observer),
                // Time feedback, this one does not need a feedback state
                TimeFeedback::new(&time_observer),
                TimeoutFeedback::new(),
                // Attaches the FIT image offset that the input was run at, to the new testcase
                FitOffsetFeedback
            );
            // A feedback to choose if an input is a solution or not
            let mut objective = feedback_or_fast!(CrashFeedback::new(), FitOffsetFeedback);

            let emu = create_emulator(emulator_modules, &self.kernel).expect("Could not create emulator");

            let qemu = emu.qemu();
            self.reloc_offset = self._uboot_reloc_offset(qemu);
            self.ok_breakpoints = self._set_exit_ok_breakpoint(qemu, &self.breakpoints.exit_ok);
            self.crash_breakpoints = self._set_exit_crash_breakpoint(qemu, &self.breakpoints.crash);
            
            self._qemu_break_on_symbol(qemu, "do_bootm");
            // -----------------------------------------------------------------------------------------
            // Load the image in the emulator memory
            let ftbfs = File::open(self.fit_image.clone()).unwrap();
            let mut fit_image_buff: Vec<u8> = Vec::new();
            let mut buf_reads = BufReader::new(ftbfs);
            buf_reads.read_to_end(&mut fit_image_buff).unwrap();

            qemu.write_mem(BOOTM_FIT_IMAGE_ADDR, fit_image_buff.as_slice()).unwrap();
            // Parse the node offsets once. Every execution picks a random one of them to insert its input at
            let fit_image: FitImage = FitImage::new(&fit_image_buff).expect("Could not parse the FIT image");
            info!(self.flog, "FIT image node offsets: {:x?}", fit_image.get_offs());
            // -----------------------------------------------------------------------------------------

            let snap = qemu.create_fast_snapshot(true);

            let mut harness =
                |emulator: &mut Emulator<_, _, _, _, _, _, _>, state: &mut StdState<_,_,_,_>, input: &BytesInput| {
                let qemu = emulator.qemu();
                let new_byte_in = input.clone();

                let target = new_byte_in.target_bytes();
                let buf = target.to_slice();

                let mut log_message: LogMessage = LogMessage::default();
                let offset_info = fit_offset_for_execution(state, &fit_image);
                // For FitOffsetFeedback to attach the field to the testcase, if the input becomes one
                state.add_metadata(LastFitOffsetMeta { offset_info });
                log_message.offset_info = Some(offset_info);

                inject_fit_input(qemu, &fit_image_buff, &offset_info, buf);
                unsafe {
                    let (_ret_exit, _exit_reason, _breakpoint, _breakpoint_name) = MFuzzer::_qemu_run(qemu, self.crash_breakpoints.clone(), self.ok_breakpoints.clone());
                    
                    qemu.restore_fast_snapshot(snap);
                    log_message.result = _ret_exit;
                    log_message.exit_reason = Some(_exit_reason);
                    log_message.breakpoint = _breakpoint as u64;
                    log_message.breakpoint_name = Some(_breakpoint_name);
                    // Hash the trimmed input, the same one FitOffsetFeedback stores, so input_hash matches the corpus file name
                    self._save_run_to_log_file(log_message, start_time, BytesInput::new(trim_to_field(buf, &offset_info).to_vec()));
                    _ret_exit
                }
            };

            let mut corpus_dir = self.output.clone();
            corpus_dir.push("corpus");
            let mut crashes_dir = self.output.clone();
            crashes_dir.push("crashes");
            // If not restarting, create a State from scratch
            let mut state = StdState::new(
                    // RNG
                    StdRand::with_seed(current_nanos()),
                    // Corpus that will be evolved, we keep it in memory for performance
                     InMemoryOnDiskCorpus::new(corpus_dir.clone()).expect("No corpus dir"),
                    // Corpus in which we store solutions (crashes in this example),
                    // on disk so the user can get them after stopping the fuzzer
                    InMemoryOnDiskCorpus::new(crashes_dir.clone()).expect("No crashes dir"),
                    // States of the feedbacks.
                    // The feedbacks can report the data that should persist in the State.
                    &mut feedback,
                    // Same for objective feedbacks
                    &mut objective,
                ).unwrap();

            // A minimization+queue policy to get testcasess from the corpus
            let scheduler =
                IndexesLenTimeMinimizerScheduler::new(&edges_observer, QueueScheduler::new());

            // A fuzzer with feedbacks and a corpus scheduler
            let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

            let havoc_mutator = StdMutationalStage::new(HavocScheduledMutator::new(havoc_mutations()));

            let i2s_mutator = StdMutationalStage::new(HavocScheduledMutator::new(tuple_list!(
                I2SRandReplaceBinonly::new()
            )));

            // Generates random inputs: for every execution a random (offset, length) pair of the FIT image
            // is selected, the input is `length` random bytes and it is inserted at `offset`
            // let rand_bytes_mutator = StdMutationalStage::new(HavocScheduledMutator::new(tuple_list!(
            //     RandBytesMutator::new(|state: &mut StdState<_, _, _, _>| request_fit_offset_and_len(state, &fit_image))
            // )));

            let tracing = ShadowTracingStage::new();

            let calibration_feedback = MaxMapFeedback::new(&edges_observer);
            let mut stages = tuple_list!(
                CalibrationStage::new(&calibration_feedback),
                tracing,
                // rand_bytes_mutator,
                i2s_mutator,
                havoc_mutator,
            );
            info!(self.flog, "Initializing monitor");

            // Create a QEMU in-process executor
            let mut executor = QemuExecutor::new(
                emu,
                &mut harness,
                tuple_list!(edges_observer, time_observer),
                &mut fuzzer,
                &mut state,
                &mut mgr,
                timeout,
            )
            .expect("Failed to create QemuExecutor");
        
            executor.break_on_timeout();
            let mut executor = ShadowExecutor::new(
                executor,
            tuple_list!(cmplog_observer));
            

            if state.must_load_initial_inputs() {
                state
                    .load_initial_inputs(&mut fuzzer, &mut executor, &mut mgr, &[self.input.clone()])
                    .unwrap_or_else(|_| {
                        process::abort();
                    });
                debug!(self.flog, "We imported {} inputs from disk.", state.corpus().count());
            }

            fuzzer
                .fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)
                .expect("Oh shit");
            Ok(())
        };

        match Launcher::builder()
            .shmem_provider(UnixShMemProvider::new().expect("Failed to init shared memory"))
            .broker_port(BROKER_PORT)
            .configuration(EventConfig::from_build_id())
            .monitor(MultiMonitor::new(|s| println!("{s}")))
            .run_client(&mut run_client)
            .cores(&cores)
            .build()
            .launch()
        {
            Ok(()) => (),
            Err(Error::ShuttingDown) => debug!(self.flog, "Fuzzing stopped by user. Good bye."),
            Err(err) => panic!("Failed to run launcher: {err:?}"),
        }
    }


    pub fn evaluate_fit_input(&mut self, offset: usize, legnth: usize) {
        let timeout = Duration::from_millis(self.timeout);
        let input_to_evaluate = PathBuf::from(self.input_to_evaluate.clone());

        // --------------------------------------------------------------------------------------------------------
        let mut emu_edges_observer = create_edges_observer();
        // Modules to be laoded in the emulator
        let emulator_modules = tuple_list!(
            StdEdgeCoverageModule::builder().map_observer(emu_edges_observer.as_mut()).build().expect("Could not create modules"),
            CmpLogModule::default(),
        );
        let emu = create_emulator(emulator_modules, &self.kernel).expect("Could not create emulator");
        let qemu = emu.qemu();
        self.reloc_offset = self._uboot_reloc_offset(qemu);
        self.ok_breakpoints = self._set_exit_ok_breakpoint(qemu, &self.breakpoints.exit_ok);
        self.crash_breakpoints = self._set_exit_crash_breakpoint(qemu, &self.breakpoints.crash);
        
        self._qemu_break_on_symbol(qemu, "do_bootm");
        // -----------------------------------------------------------------------------------------
        // Load the image in the emulator memory
        let ftbfs = File::open(self.fit_image.clone()).unwrap();
        let mut fit_image_buff: Vec<u8> = Vec::new();
        let mut buf_reads = BufReader::new(ftbfs);
        buf_reads.read_to_end(&mut fit_image_buff).unwrap();

        info!(self.flog, "Loading FIT image to emulator");
        qemu.write_mem(BOOTM_FIT_IMAGE_ADDR, fit_image_buff.as_slice()).unwrap();
        info!(self.flog, "Loading FIT image node offsets");
        let fit_image: FitImage = FitImage::new(&fit_image_buff).unwrap();
        // The field to write the input to. Its kind comes from the parsed FIT image
        let offset_info = match fit_image.get_offs().iter().find(|field| field.offset == offset) {
            Some(field) => OffsetInfo { length: legnth, ..*field },
            None => {
                error!(self.flog, "Offset {:#x} is not a field of the FIT image. Fields: {:x?}", offset, fit_image.get_offs());
                return;
            }
        };
        // -----------------------------------------------------------------------------------------
        let mut harness =
            |emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut StdState<_,_,_,_>, input: &BytesInput| {
            let qemu = emulator.qemu();
            let new_byte_in = input.clone();
            let mut _ret_exit: ExitKind = ExitKind::Ok;
            let target = new_byte_in.target_bytes();
            let buf = target.to_slice();
            inject_fit_input(qemu, &fit_image_buff, &offset_info, buf);
            let (_ret_exit, _exit_reason, _breakpoint, _breakpoint_name) = MFuzzer::_qemu_run(qemu, self.crash_breakpoints.clone(), self.ok_breakpoints.clone());
            _ret_exit
        };
        let mut feedback = feedback_or!(
            TimeoutFeedback::new()
        );
        // Objectives in the LibAFL universe, is th set of conditions that make an execution a crash
        let mut objective = feedback_or_fast!(CrashFeedback::new());
        // The execution estate
        let mut state = StdState::new(
                StdRand::with_seed(current_nanos()),
                InMemoryCorpus::new(),
                InMemoryCorpus::new(),
                &mut feedback,
                &mut objective)
            .unwrap();

        let scheduler = QueueScheduler::new();
        // A fuzzer with feedbacks and a corpus scheduler
        let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);
        let mon = SimpleMonitor::new(|s| println!("{s}"));

        // The event manager handle the various events generated during the fuzzing loop
        // such as the notification of the addition of a new item to the corpus
        let mut mgr = SimpleEventManager::new(mon);
        let edges_observer = HitcountsMapObserver::new(unsafe { std_edges_map_observer("edges") }).track_indices();
        // Create a QEMU executor
        let mut executor = QemuExecutor::new(
            emu,
            &mut harness,
            tuple_list!(edges_observer),
            &mut fuzzer,
            &mut state,
            &mut mgr,
            timeout,
        ).expect("Failed to create QemuExecutor");
            
        executor.break_on_timeout();
        
        let  _ = match fs::OpenOptions::new().read(true).open(input_to_evaluate.clone()) {
            Ok(mut input_file) => {
                let mut input_bytes: Vec<_> = vec![];
                input_file.read_to_end(&mut input_bytes).unwrap();
                let _ = fuzzer.evaluate_input(&mut state,&mut executor,  &mut mgr, &BytesInput::new(input_bytes)).unwrap();
            },
            Err(_er) => {
                error!(self.flog, "Error opening file {:?}: {:?}", input_to_evaluate, _er);
            }
        };
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fit_parser::NodeType;
    use libafl::state::NopState;

    const NAME_OFF: OffsetInfo = OffsetInfo { offset: 0x100, length: 4, node_type: NodeType::PropertyNameOff };

    fn append(state: &mut NopState<BytesInput>, bytes: &[u8]) -> Testcase<BytesInput> {
        let mut testcase = Testcase::new(BytesInput::new(bytes.to_vec()));
        Feedback::<(), BytesInput, (), _>::append_metadata(&mut FitOffsetFeedback, state, &mut (), &(), &mut testcase).unwrap();
        testcase
    }

    #[test]
    fn trims_input_to_field_and_records_offset() {
        let mut state = NopState::<BytesInput>::new();
        state.add_metadata(LastFitOffsetMeta { offset_info: NAME_OFF });

        let testcase = append(&mut state, b"ABCDEFGH");
        assert_eq!(testcase.input().as_ref().unwrap().as_ref(), b"ABCD");
        assert_eq!(testcase.metadata::<FitImageInputOffsetMeta>().unwrap().offset_info, NAME_OFF);
        // Same bytes as the ones written to U-Boot, so the log hash matches the corpus file name
        assert_eq!(trim_to_field(b"ABCDEFGH", &NAME_OFF), b"ABCD");
    }

    #[test]
    fn keeps_inputs_shorter_than_the_field() {
        let mut state = NopState::<BytesInput>::new();
        state.add_metadata(LastFitOffsetMeta { offset_info: NAME_OFF });
        assert_eq!(append(&mut state, b"AB").input().as_ref().unwrap().as_ref(), b"AB");
    }

    #[test]
    fn leaves_input_untouched_without_an_offset() {
        let mut state = NopState::<BytesInput>::new();
        let testcase = append(&mut state, b"ABCDEFGH");
        assert_eq!(testcase.input().as_ref().unwrap().as_ref(), b"ABCDEFGH");
        assert!(testcase.metadata::<FitImageInputOffsetMeta>().is_err());
    }
}
