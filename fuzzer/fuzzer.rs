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
use std::fs;
use slog::{warn};
use serde::{Serialize, Deserialize};
use serde::de::DeserializeOwned;
use std::any::type_name;
use std::time::Instant;

use libafl::corpus::{CorpusId, HasCurrentCorpusId, InMemoryCorpus, Testcase};
use libafl::events::{EventConfig, Launcher, LlmpRestartingEventManager, NopEventManager, SimpleEventManager};
use libafl::monitors::{MultiMonitor, SimpleMonitor};
use libafl_bolts::core_affinity::Cores;
use std::io::Write;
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
    feedback_and_fast, feedback_or, feedback_or_fast,
    feedbacks::{ConstFeedback, CrashFeedback, Feedback, MaxMapFeedback, StateInitializer, TimeFeedback, TimeoutFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::{BytesInput, HasTargetBytes},
    mutators::{havoc_mutations::havoc_mutations},
    observers::{CanTrack, HitcountsMapObserver, TimeObserver, VariableMapObserver},
    schedulers::{IndexesLenTimeMinimizerScheduler, QueueScheduler},
    stages::{CalibrationStage, StdMutationalStage},
    state::{HasCorpus, StdState},Error
};

use libafl_bolts::os::unix_signals::Signal;
use libafl_bolts::Named;
use libafl_bolts::{
    current_nanos,
    ownedref::OwnedMutSlice,
    rands::StdRand,
    shmem::ShMemProvider,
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
    FastSnapshotManager, FastSnapshotPtr, QemuInitError, StdEmulatorDriver
};
use libafl_targets::{EDGES_MAP_DEFAULT_SIZE, edges_map_mut_ptr};

// const MAX_INPUT_SIZE: usize = 1024 * 1024 * 1024 * 10;

/// On U-BOOT FIT parser methodology, the inputs are all on the BOOTM_FIT_IMAGE_ADDR.
/// That address then is used by U-BOOT to load the booting image (test input) on every execution
const BOOTM_FIT_IMAGE_ADDR: GuestAddr = 0x90000000;
/// The files holding the data of the FIT images that are stored outside of the FIT (`mkimage -E -p`),
/// by image node name. They are next to the FIT image (e.g. external_image_files/)
const BOOTM_KERNEL_IMAGE_ADDR: GuestAddr = 0x91000000;
const BOOTM_FDT_IMAGE_ADDR: GuestAddr = 0x92a23a00;

const COVERAGE_DUMP: &'static str = "./coverage_dump.cov";
const BROKER_PORT: u16 = 1336;

use libafl_targets::{MAX_EDGES_FOUND};

use crate::config::BreakpointSet;
use crate::FitImages;
use crate::fit_parser::{FitImage, OffsetInfo};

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
    state.rand_mut().choose(fit_image.get_offs()).expect("FIT image has no fields").clone()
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

/// Probability that an input mutated from a testcase is executed at a new random field, instead of the
/// testcase's field. The mutational stages run ~128 inputs per scheduled testcase, so ~13 of them try a
/// new field (and start a new family of testcases if they find coverage there), while the rest keep
/// exploring the field the testcase was found at
const NEW_FIT_FIELD_PROBABILITY: f64 = 0.1;

/// The FIT image field to insert the input of the current execution at. That is:
/// 1. the field requested by the [`RandBytesMutator`] that generated the input, or
/// 2. the field of the testcase currently being processed, when the input is the testcase itself
///    (calibration, tracing), so that its coverage is stable, or
/// 3. for inputs mutated from that testcase: its field, or a new random field with [`NEW_FIT_FIELD_PROBABILITY`], or
/// 4. a random field for inputs that are not related to any testcase (e.g. initial inputs).
///
/// The field is kept in [`LastFitOffsetMeta`], for [`FitOffsetFeedback`] to attach it to the new testcase
fn fit_offset_for_execution<S>(state: &mut S, fit_image: &FitImage, input: &BytesInput) -> OffsetInfo
where
    S: HasCurrentTestcase<BytesInput> + HasRand + HasMetadata,
{
    let offset_info = match state.remove_metadata::<RequestedFitOffsetMeta>() {
        Some(requested) => requested.offset_info,
        None => match current_testcase_fit_offset(state) {
            Some(offset_info) if current_testcase_has_input(state, input) => offset_info,
            Some(offset_info) if !state.rand_mut().coinflip(NEW_FIT_FIELD_PROBABILITY) => offset_info,
            _ => select_fit_offset_and_len(state, fit_image),
        },
    };
    state.add_metadata(LastFitOffsetMeta { offset_info: offset_info.clone() });
    offset_info
}

/// Whether `input` is the input of the testcase currently being processed (and not mutated from it)
fn current_testcase_has_input<S>(state: &S, input: &BytesInput) -> bool
where
    S: HasCurrentTestcase<BytesInput>,
{
    state
        .current_testcase()
        .ok()
        .is_some_and(|tc| tc.input().as_ref() == Some(input))
}

/// The FIT image field that was recorded for the testcase currently being processed (e.g. replayed)
fn current_testcase_fit_offset<S>(state: &S) -> Option<OffsetInfo>
where
    S: HasCurrentTestcase<BytesInput>,
{
    state
        .current_testcase()
        .ok()
        .and_then(|tc| tc.metadata_map().get::<FitImageInputOffsetMeta>().map(|m| m.offset_info.clone()))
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
            let offset_info = last.offset_info.clone();
            if let Some(input) = testcase.input_mut() {
                input.as_mut().truncate(offset_info.length);
            }
            testcase.add_metadata(FitImageInputOffsetMeta { offset_info });
        }
        Ok(())
    }
}

/// The breakpoint that ended an execution
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct BreakpointHit {
    #[serde(with = "SerHex::<StrictPfx>")]
    address: u64,
    /// The symbol, when the address is one of the exit ok or crash breakpoints
    name: Option<String>,
}

/// How an execution ended and when, relative to the start of the campaign
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct ExecutionInfo {
    exit_reason: String,
    breakpoint: Option<BreakpointHit>,
    elapsed_time: Duration,
}

/// The [`ExecutionInfo`] of the execution that a testcase was created from
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct ExecutionInfoMeta {
    info: ExecutionInfo,
}
libafl_bolts::impl_serdeany!(ExecutionInfoMeta);

/// The [`ExecutionInfo`] of the last execution. It is kept on the state (not on a testcase)
/// so that [`ExecutionInfoFeedback`] can attach it to the testcase that gets created out of that execution
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct LastExecutionMeta {
    info: ExecutionInfo,
}
libafl_bolts::impl_serdeany!(LastExecutionMeta);

/// A feedback that never makes an input interesting by itself. It only attaches how the execution of an input
/// ended (exit reason, breakpoint hit, elapsed time) to the testcase, when the input is added to the corpus or the solutions
#[derive(Debug)]
struct ExecutionInfoFeedback;

impl Named for ExecutionInfoFeedback {
    fn name(&self) -> &Cow<'static, str> {
        static NAME: Cow<'static, str> = Cow::Borrowed("ExecutionInfoFeedback");
        &NAME
    }
}

impl<S> StateInitializer<S> for ExecutionInfoFeedback {}

impl<EM, I, OT, S> Feedback<EM, I, OT, S> for ExecutionInfoFeedback
where
    S: HasMetadata,
{
    fn append_metadata(&mut self, state: &mut S, _manager: &mut EM, _observers: &OT, testcase: &mut Testcase<I>) -> Result<(), Error> {
        if let Some(last) = state.metadata_map().get::<LastExecutionMeta>() {
            testcase.add_metadata(ExecutionInfoMeta { info: last.info.clone() });
        }
        Ok(())
    }
}

/// One entry of the metadata file that the corpus stores next to every testcase (`.<input>[_<n>].metadata`).
/// The entries are keyed by type name (`stable_anymap`), only the ones of type `T` are deserialized,
/// so files that contain types of older fuzzer versions can still be read
fn stored_metadata<T: DeserializeOwned>(metadata_file: &serde_json::Value) -> Option<T> {
    let entry = metadata_file.get("metadata")?.get("map")?.get(type_name::<T>())?.get(1)?;
    // From a reference: SerHex (breakpoint address) can only deserialize borrowed strings
    T::deserialize(entry).ok()
}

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
            // Inputs without an execution info can not be placed in time
            let Some(execution_meta) = testcase.metadata_map().get::<ExecutionInfoMeta>() else {
                return Ok(());
            };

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
                    let elapsed_time = execution_meta.info.elapsed_time;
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
        // No leading/trailing/double spaces: LibAFL splits the options on ' ', and an empty argument is
        // taken by QEMU as a disk image ("Device needs media, but drive is empty")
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
fn inject_fit_input(qemu: Qemu, offset_info: &OffsetInfo, input: &[u8]) {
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
/// relocation offset found by `MFuzzer::_relocate` is added here
fn resolve_uboot_symbol(elf: &EasyElf, name: &str, reloc_offset: GuestAddr) -> GuestAddr {
    let link_address = elf.resolve_symbol(name, reloc_offset).unwrap_or_else(|| panic!("Symbol {name:?} not found")) as GuestAddr;
    link_address.wrapping_add(reloc_offset)
}

/// Where the inputs are written in U-Boot
enum Target {
    /// The UART input buffer (LIBAFL_FUZZ_INPUT_INTERNAL), read by U-Boot's CLI
    Uart { input_address: GuestAddr },
    /// A field of the FIT image that do_bootm boots
    Fit(FitImage),
}

/// MFuzzer is the main fuzzer that bootstraps, configres and runs the fzz test
pub struct MFuzzer {
    slog: Logger,
    flog: Logger,
    timeout: u64,
    /// The U-Boot ELF, booted with -bios and used to resolve symbols
    kernel: PathBuf,
    /// The contents of `kernel`, read once at boot
    elf: Vec<u8>,
    /// The exit ok and crash symbols of the running command, from the config file
    breakpoints: BreakpointSet,
    /// The addresses of `breakpoints`: hitting one ends the execution with its ExitKind
    exits: HashMap<GuestAddr, (String, ExitKind)>,
    /// How far U-Boot moved itself at boot (relocate_code), added to every symbol of the ELF.
    /// Set by `_relocate` right after the emulator is created
    reloc_offset: GuestAddr
}

impl MFuzzer {
    pub fn new(slog: Logger, flog: Logger, timeout: u64, kernel: PathBuf, breakpoints: BreakpointSet) -> MFuzzer {
        Self { slog, flog, timeout, kernel, elf: Vec::new(), breakpoints, exits: HashMap::new(), reloc_offset: 0 }
    }
    // ------------------------------------------------------------------------------- Util functions -------------------------------------------------------------------------------

    /// Runtime address of a U-Boot symbol (see [`resolve_uboot_symbol`])
    fn symbol(&self, name: &str) -> GuestAddr {
        let elf = EasyElf::from_slice(&self.elf).expect("Could not parse the U-Boot ELF");
        resolve_uboot_symbol(&elf, name, self.reloc_offset)
    }

    /// Boot U-Boot up to where the inputs are injected and take the snapshot that every execution starts from:
    /// the CLI loop for UART inputs, do_bootm with the FIT image loaded for FIT inputs (`fit`).
    /// The exit ok and crash breakpoints are set on the way
    fn boot<C, ET, I, S>(
        &mut self,
        modules: ET,
        fit: Option<&FitImages>,
    ) -> (Emulator<C, StdCommandManager<S>, StdEmulatorDriver, ET, I, S, FastSnapshotManager>, Target, FastSnapshotPtr)
    where
        ET: EmulatorModuleTuple<I, S> + HasAddressFilterTuple,
        I: HasTargetBytes + Unpin,
        S: HasExecutions + Unpin,
    {
        self.elf = fs::read(&self.kernel).unwrap_or_else(|e| panic!("Could not read the U-Boot ELF {}: {e}", self.kernel.display()));
        let emu = create_emulator(modules, &self.kernel).expect("Could not create emulator");
        let qemu = emu.qemu();
        self._relocate(qemu);
        self._set_exit_breakpoints(qemu);
        self._qemu_break_on_symbol(qemu, if fit.is_some() { "do_bootm" } else { "cli_loop" });

        let target = match fit {
            None => {
                // The input buffer was relocated with the rest of U-Boot's data
                let input_address = self.symbol("LIBAFL_FUZZ_INPUT_INTERNAL");
                info!(self.flog, "libafl_fuzz_input_address @ {input_address:#x}");
                Target::Uart { input_address }
            }
            Some(images) => {
                // Load the image, and the data of its external images (kernel, fdt), in the emulator memory.
                // Parse the node offsets once: the inputs are inserted at one of them
                let fit_image = FitImage::new(&self._load_fit_image_with_external_data(qemu, images)).expect("Could not parse the FIT image");
                info!(self.flog, "FIT image node offsets: {:x?}", fit_image.get_offs());
                Target::Fit(fit_image)
            }
        };
        let snap = qemu.create_fast_snapshot(true);
        (emu, target, snap)
    }

    /// Run one input from the snapshot and restore it. A UART input is followed by `uart_end`, a FIT input
    /// is written at the field that `field` selects
    fn execute(
        &self,
        qemu: Qemu,
        snap: FastSnapshotPtr,
        target: &Target,
        input: &[u8],
        uart_end: u8,
        field: impl FnOnce(&FitImage) -> OffsetInfo,
    ) -> (ExitKind, String, Option<BreakpointHit>) {
        match target {
            Target::Uart { input_address } => {
                // The end character makes U-Boot's CLI run the input. See libafl_get_next_buffer_char() in the
                // patched U-Boot: once the previous character is a new line, the execution exits ok
                let buf = [input, &[uart_end]].concat();
                if qemu.write_mem(*input_address, &buf).is_err() {
                    process::abort();
                }
            }
            Target::Fit(fit_image) => inject_fit_input(qemu, &field(fit_image), input),
        }
        let result = self._qemu_run(qemu);
        unsafe { qemu.restore_fast_snapshot(snap) };
        result
    }

    /// Load the FIT image to BOOTM_FIT_IMAGE_ADDR and the data of every image of it that is stored outside of the FIT
    /// (see [`EXTERNAL_DATA_FILES`]) to BOOTM_FIT_IMAGE_ADDR + its `data-position`, where U-Boot reads it from.
    /// A FIT with all its data embedded is loaded as is (no kernel/fdt image given). Returns the FIT image
    fn _load_fit_image_with_external_data(&self, qemu: Qemu, images: &FitImages) -> Vec<u8> {
        let read = |path: &Path| fs::read(path).unwrap_or_else(|e| panic!("Could not read {}: {e}", path.display()));
        let fit_image_buff = read(&images.fit_image);
        qemu.write_mem(BOOTM_FIT_IMAGE_ADDR, fit_image_buff.as_slice()).unwrap();
        for (path, address) in [(&images.kernel_image, BOOTM_KERNEL_IMAGE_ADDR), (&images.fdt_image, BOOTM_FDT_IMAGE_ADDR)] {
            if let Some(path) = path {
                qemu.write_mem(address, read(path).as_slice()).unwrap();
            }
        }
        fit_image_buff
    }

    fn _remove_old_output(&self, output: &Path) {
        // Configure the filesystem (files and folders)
        info!(self.flog, "Removing previous objectives directory");
        let _ = fs::remove_dir_all(output).or_else(|err: io::Error| {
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
    fn _relocate(&mut self, qemu: Qemu) {
        self.reloc_offset = 0;
        let start = self.symbol("_start");
        let relocate_code = self.symbol("relocate_code");
        let board_init_r = self.symbol("board_init_r");

        qemu.set_breakpoint(relocate_code);
        qemu.set_breakpoint(board_init_r);
        self.reloc_offset = unsafe {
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

        info!(self.flog, "U-Boot relocation offset: {:#x} (_start @ {:#x})", self.reloc_offset, start.wrapping_add(self.reloc_offset));
    }

    fn _qemu_break_on_symbol(&self, qemu: Qemu, stop_symbol: &str) {
        let breakpoint = self.symbol(stop_symbol);
        info!(self.flog, "{stop_symbol} @ {breakpoint:#x}");
        qemu.set_breakpoint(breakpoint);
        // The breakpoint eventually will be hit and this will be the right time to create a snapshot
        match unsafe { qemu.run() } {
            Ok(QemuExitReason::Breakpoint(addr)) => info!(self.flog, "Breakpoint hit: {:?}", addr),
            r => panic!("Unexpected QEMU exit: {:?}", r),
        }
        qemu.remove_breakpoint(breakpoint);
    }

    fn _set_exit_breakpoints(&mut self, qemu: Qemu) {
        let symbols = self.breakpoints.exit_ok.iter().map(|symbol| (symbol, ExitKind::Ok))
            .chain(self.breakpoints.crash.iter().map(|symbol| (symbol, ExitKind::Crash)));
        self.exits = symbols.map(|(symbol, kind)| {
            let address = self.symbol(symbol);
            info!(self.flog, "{kind:?} breakpoint {symbol} @ {address:#x}");
            qemu.set_breakpoint(address);
            (address, (symbol.clone(), kind))
        }).collect();
    }

    fn _qemu_run(&self, qemu: Qemu) -> (ExitKind, String, Option<BreakpointHit>) {
        let result = |kind, reason: &str| (kind, String::from(reason), None);
        match unsafe { qemu.run() } {
            Ok(QemuExitReason::Breakpoint(address)) => {
                // Breakpoints that are not exit ok or crash ones (none at the moment) are normal exits
                let exit = self.exits.get(&address);
                let breakpoint = BreakpointHit { address: address as u64, name: exit.map(|(name, _)| name.clone()) };
                (exit.map_or(ExitKind::Ok, |(_, kind)| *kind), String::from("QemuExitReason::Breakpoint"), Some(breakpoint))
            },
            Ok(QemuExitReason::End(QemuShutdownCause::HostSignal(Signal::SigInterrupt))) => process::abort(),
            Ok(QemuExitReason::Crash) | Err(_) => result(ExitKind::Crash, "QemuExitReason::Crash"),
            Ok(QemuExitReason::SyncExit) => result(ExitKind::Ok, "QemuExitReason::SyncExit"),
            Ok(QemuExitReason::Timeout) => result(ExitKind::Timeout, "QemuExitReason::Timeout"),
            _ => result(ExitKind::Ok, "UNKNOWN"),
        }
    }

    // ------------------------------------------------------------------------------- End of util functions -------------------------------------------------------------------------------

    /// Run a fuzzing campaign on the UART input, or on the FIT image when `fit` is given
    pub fn fuzz(&mut self, fit: Option<&FitImages>, input: &Path, output: &Path) {
        info!(self.flog, "Fuzzing U-BOOT {}", if fit.is_some() { "FIT" } else { "UART" });
        let timeout = Duration::from_millis(self.timeout);
        let cores = Cores::from_cmdline(if fit.is_some() { "1" } else { "0" }).unwrap();
        self._remove_old_output(output);

        let start_time = Instant::now();
        // Create the execution client
        let mut run_client = |_: Option<_>, mut mgr: LlmpRestartingEventManager<_, _, _, _, _>, _client_description: libafl::events::ClientDescription| {
            // Observes the code block limits of the current fuzzing state. The more code blocks are run the more
            // edges have been observed
            let mut edges_observer = create_edges_observer();
            let emulator_modules = tuple_list!(
                StdEdgeCoverageModule::builder().map_observer(edges_observer.as_mut()).build().expect("Could not create modules"),
                CmpLogModule::default(),
            );
            let time_observer = TimeObserver::new("time");
            let cmplog_observer = CmpLogObserver::new("cmplog", true);

            // Feedback to rate the interestingness of an input
            let mut feedback = feedback_or!(
                MaxMapFeedback::new(&edges_observer),
                TimeFeedback::new(&time_observer),
                // Timeouts are only interesting on the FIT image
                feedback_and_fast!(ConstFeedback::new(fit.is_some()), TimeoutFeedback::new()),
                // Attaches the FIT image offset that the input was run at, to the new testcase (FIT only)
                FitOffsetFeedback,
                // Attaches how the execution ended (breakpoint hit, elapsed time) to the new testcase
                ExecutionInfoFeedback
            );
            // A feedback to choose if an input is a solution or not
            let mut objective = feedback_or_fast!(CrashFeedback::new(), FitOffsetFeedback, ExecutionInfoFeedback);

            let (emu, target, snap) = self.boot(emulator_modules, fit);

            let mut harness =
                |emulator: &mut Emulator<_, _, _, _, _, _, _>, state: &mut StdState<_,_,_,_>, input: &BytesInput| {
                // The FIT field is also kept in LastFitOffsetMeta, for FitOffsetFeedback to attach it to the testcase
                let (exit_kind, exit_reason, breakpoint) = self.execute(emulator.qemu(), snap, &target, input.as_ref(), b'\r',
                    |fit_image| fit_offset_for_execution(state, fit_image, input));
                // For ExecutionInfoFeedback to attach it to the testcase, if the input becomes one
                state.add_metadata(LastExecutionMeta {
                    info: ExecutionInfo { exit_reason, breakpoint, elapsed_time: start_time.elapsed() }
                });
                exit_kind
            };

            let mut state = StdState::new(
                StdRand::with_seed(current_nanos()),
                // Corpus that will be evolved, in memory for performance and on disk for later runs
                InMemoryOnDiskCorpus::new(output.join("corpus")).expect("No corpus dir"),
                // Corpus in which we store solutions (crashes), on disk so the user can get them after stopping the fuzzer
                InMemoryOnDiskCorpus::new(output.join("crashes")).expect("No crashes dir"),
                &mut feedback,
                &mut objective,
            ).unwrap();

            // A minimization+queue policy to get testcasess from the corpus
            let scheduler = IndexesLenTimeMinimizerScheduler::new(&edges_observer, QueueScheduler::new());
            let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

            let calibration_feedback = MaxMapFeedback::new(&edges_observer);
            let mut stages = tuple_list!(
                CalibrationStage::new(&calibration_feedback),
                ShadowTracingStage::new(),
                StdMutationalStage::new(HavocScheduledMutator::new(tuple_list!(I2SRandReplaceBinonly::new()))),
                // Havoc mutations are an AFL++ defined type of mutations (bit flips, byte increments, ...)
                StdMutationalStage::new(HavocScheduledMutator::new(havoc_mutations())),
            );

            let mut executor = QemuExecutor::new(
                emu,
                &mut harness,
                tuple_list!(edges_observer, time_observer),
                &mut fuzzer,
                &mut state,
                &mut mgr,
                timeout,
            ).expect("Failed to create QemuExecutor");
            executor.break_on_timeout();
            let mut executor = ShadowExecutor::new(executor, tuple_list!(cmplog_observer));

            if state.must_load_initial_inputs() {
                state
                    .load_initial_inputs(&mut fuzzer, &mut executor, &mut mgr, &[input.to_path_buf()])
                    .expect("Failed to load initial corpus");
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

    /// Run one input on the UART, or on the FIT image when `fit` is given: the FIT image, and the offset
    /// and length of the field to write the input to
    pub fn evaluate(&mut self, fit: Option<(&FitImages, usize, usize)>, input_to_evaluate: &Path) {
        info!(self.flog, "Evaluate U-BOOT {} input", if fit.is_some() { "FIT" } else { "UART" });
        let timeout = Duration::from_millis(self.timeout);

        let mut emu_edges_observer = create_edges_observer();
        let emulator_modules = tuple_list!(
            StdEdgeCoverageModule::builder().map_observer(emu_edges_observer.as_mut()).build().expect("Could not create modules"),
            CmpLogModule::default(),
        );
        let (emu, target, snap) = self.boot(emulator_modules, fit.map(|(images, _, _)| images));

        // The field to write the input to. Its kind comes from the parsed FIT image
        let field = match (&target, fit) {
            (Target::Fit(fit_image), Some((_, offset, length))) => match fit_image.get_offs().iter().find(|field| field.offset == offset) {
                Some(field) => Some(OffsetInfo { length, ..field.clone() }),
                None => {
                    error!(self.flog, "Offset {:#x} is not a field of the FIT image. Fields: {:x?}", offset, fit_image.get_offs());
                    return;
                }
            },
            _ => None,
        };

        let mut harness =
            |emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut StdState<_,_,_,_>, input: &BytesInput| {
            info!(self.flog, "Writing {:?}", input.as_ref() as &[u8]);
            let (exit_kind, exit_reason, breakpoint) = self.execute(emulator.qemu(), snap, &target, input.as_ref(), b'\r',
                |_| field.clone().expect("FIT input without a field"));
            info!(self.flog, "Exit reason @ {exit_reason}, breakpoint: {breakpoint:x?}");
            exit_kind
        };

        let mut feedback = feedback_or!(TimeoutFeedback::new());
        // Objectives in the LibAFL universe, is th set of conditions that make an execution a crash
        let mut objective = feedback_or_fast!(CrashFeedback::new());
        let mut state = StdState::new(
                StdRand::with_seed(current_nanos()),
                InMemoryCorpus::new(),
                InMemoryCorpus::new(),
                &mut feedback,
                &mut objective)
            .unwrap();
        let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), feedback, objective);
        let mut mgr = SimpleEventManager::new(SimpleMonitor::new(|s| println!("{s}")));
        let edges_observer = HitcountsMapObserver::new(unsafe { std_edges_map_observer("edges") }).track_indices();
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

        match fs::read(input_to_evaluate) {
            Ok(input_bytes) => {
                fuzzer.evaluate_input(&mut state, &mut executor, &mut mgr, &BytesInput::new(input_bytes)).unwrap();
            },
            Err(e) => error!(self.flog, "Error opening file {:?}: {:?}", input_to_evaluate, e),
        }
    }

    /// Load the testcases of a previous campaign, together with the metadata the corpus stored next to them
    /// (FIT field, execution info). The corpus writes a `.<input>_<n>.metadata` file every time the same input
    /// is added (e.g. the same bytes found at two FIT fields), so a testcase is created per metadata file
    fn _load_campaign_corpus(&self, corpus_dir: &Path) -> Vec<Testcase<BytesInput>> {
        let mut testcases = Vec::new();
        let entries = fs::read_dir(corpus_dir).unwrap_or_else(|e| panic!("Could not read corpus dir {}: {e}", corpus_dir.display()));
        for entry in entries.flatten() {
            let metadata_path = entry.path();
            let Some(file_name) = metadata_path.file_name().and_then(|n| n.to_str()) else { continue };
            // .<input>.metadata, or .<input>_<n>.metadata when the corpus uses locking
            let Some(stem) = file_name.strip_prefix('.').and_then(|n| n.strip_suffix(".metadata")) else { continue };
            let input_name = match stem.rsplit_once('_') {
                Some((name, ctr)) if ctr.parse::<u32>().is_ok() => name,
                _ => stem,
            };
            let input_path = corpus_dir.join(input_name);
            let Ok(input) = fs::read(&input_path) else {
                warn!(self.flog, "No input file for metadata file {:?}", metadata_path);
                continue;
            };
            let Some(metadata) = fs::read_to_string(&metadata_path).ok().and_then(|c| serde_json::from_str::<serde_json::Value>(&c).ok()) else {
                warn!(self.flog, "Could not parse metadata file {:?}", metadata_path);
                continue;
            };

            let mut testcase = Testcase::new(BytesInput::new(input));
            // Inputs of FIT campaigns have the field they were executed at (UART ones do not)
            if let Some(offset_meta) = stored_metadata::<FitImageInputOffsetMeta>(&metadata) {
                testcase.add_metadata(offset_meta);
            }
            match stored_metadata::<ExecutionInfoMeta>(&metadata) {
                Some(execution_meta) => testcase.add_metadata(execution_meta),
                None => warn!(self.flog, "No execution info in {:?} (corpus of an older fuzzer version?)", metadata_path),
            }
            *testcase.filename_mut() = Some(input_path.to_string_lossy().into_owned());
            info!(self.flog, "Added file: {:?}", input_path);
            testcases.push(testcase);
        }
        testcases
    }

    /// Replay the corpus of a UART campaign, or of a FIT campaign when `fit` is given, and dump the coverage of every testcase
    pub fn coverage_dump(&mut self, fit: Option<&FitImages>, corpus_dir: &Path) {
        info!(self.flog, "Dump U-BOOT {} coverage", if fit.is_some() { "FIT" } else { "UART" });
        let timeout = Duration::from_millis(self.timeout);

        let mut feedback = ();
        let mut objective = ();
        let mut state = StdState::new(
            StdRand::new(),
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut feedback,
            &mut objective,
        )
        .unwrap();
        for testcase in self._load_campaign_corpus(corpus_dir) {
            state.corpus_mut().add(testcase).unwrap();
        }
        state.add_metadata(ReplayRestarterMetadata::new());
        let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), feedback, objective);

        let mut edges_observer = create_edges_observer();
        let emulator_modules = tuple_list!(
            StdEdgeCoverageModule::builder().map_observer(edges_observer.as_mut()).build().expect("Could not create modules"),
            CallTracerModule::new(StdAddressFilter::default(), ())
        );
        let (emu, target, snap) = self.boot(emulator_modules, fit);

        let mut harness =
            |emulator: &mut Emulator<_, _, _, _, _, _, _>, state: &mut StdState<_,_,_,_>, input: &BytesInput| {
            debug!(self.flog, "Input buf: {:?}", String::from_utf8_lossy(input.as_ref()));
            // Replay the FIT input at the offset it was recorded with in its metadata.
            // UART inputs end with '\n' here, while fuzzing ends them with '\r'
            self.execute(emulator.qemu(), snap, &target, input.as_ref(), b'\n', |fit_image| {
                current_testcase_fit_offset(state).unwrap_or_else(|| {
                    warn!(self.flog, "No FIT offset recorded for the replayed input, selecting a random one");
                    select_fit_offset_and_len(state, fit_image)
                })
            }).0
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

        if fs::exists("./dump_coverage_dir").unwrap() {
            fs::remove_dir_all("./dump_coverage_dir").unwrap();
        }
        fs::create_dir("./dump_coverage_dir").unwrap();
        let dump_coverage_dir = Some(PathBuf::from("./dump_coverage_dir"));

        let mut stage = ReplayStage::with_hook(EdgeCoverageDumpHook::new(self.slog.clone(), self.flog.clone(), dump_coverage_dir));
        stage
            .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
            .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fit_parser::NodeType;
    use libafl::state::NopState;

    const NAME_OFF: OffsetInfo = OffsetInfo { node_name: String::new(), prop_name: String::new(), offset: 0x100, length: 4, node_type: NodeType::PropertyNameOff };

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

    fn execution_info(name: &str, secs: u64) -> ExecutionInfo {
        ExecutionInfo {
            exit_reason: String::from("QemuExitReason::Breakpoint"),
            breakpoint: Some(BreakpointHit { address: 0x8020_1234, name: Some(name.to_string()) }),
            elapsed_time: Duration::from_secs(secs),
        }
    }

    #[test]
    fn attaches_last_execution_info() {
        let mut state = NopState::<BytesInput>::new();
        state.add_metadata(LastExecutionMeta { info: execution_info("do_reset", 3) });
        let mut testcase = Testcase::new(BytesInput::new(b"A".to_vec()));
        Feedback::<(), BytesInput, (), _>::append_metadata(&mut ExecutionInfoFeedback, &mut state, &mut (), &(), &mut testcase).unwrap();
        assert_eq!(testcase.metadata::<ExecutionInfoMeta>().unwrap().info, execution_info("do_reset", 3));
    }

    #[test]
    fn loads_corpus_written_by_libafl_with_its_metadata() {
        let dir = std::env::temp_dir().join(format!("mfuzzer-corpus-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut corpus = InMemoryOnDiskCorpus::<BytesInput>::new(&dir).unwrap();
        // The same bytes found at two FIT fields: one input file, two metadata files
        let other_field = OffsetInfo { node_name: String::from("kernel_1"), prop_name: String::from("data"), offset: 0x200, ..NAME_OFF };
        for (offset_info, secs) in [(NAME_OFF, 1), (other_field.clone(), 2)] {
            let mut testcase = Testcase::new(BytesInput::new(b"ABCD".to_vec()));
            testcase.add_metadata(FitImageInputOffsetMeta { offset_info });
            testcase.add_metadata(ExecutionInfoMeta { info: execution_info("kasan_bug_report_breakpoint", secs) });
            corpus.add(testcase).unwrap();
        }

        let discard = Logger::root(slog::Discard, slog::o!());
        let mfuzzer = MFuzzer::new(discard.clone(), discard, 0, PathBuf::new(), BreakpointSet::default());
        let mut loaded: Vec<(OffsetInfo, ExecutionInfo)> = mfuzzer._load_campaign_corpus(&dir).into_iter().map(|tc| {
            assert_eq!(tc.input().as_ref().unwrap().as_ref(), b"ABCD");
            (tc.metadata::<FitImageInputOffsetMeta>().unwrap().offset_info.clone(), tc.metadata::<ExecutionInfoMeta>().unwrap().info.clone())
        }).collect();
        loaded.sort_by_key(|(_, info)| info.elapsed_time);
        fs::remove_dir_all(&dir).unwrap();

        assert_eq!(loaded, vec![
            (NAME_OFF, execution_info("kasan_bug_report_breakpoint", 1)),
            (other_field, execution_info("kasan_bug_report_breakpoint", 2)),
        ]);
    }

    #[test]
    fn stored_metadata_skips_unknown_and_stale_entries() {
        let file: serde_json::Value = serde_json::from_str(&format!(r#"{{"metadata": {{"map": {{
            "some::other::Type": ["some::other::Type", {{"x": 1}}],
            "{}": ["{}", {{"offset_type": {{"node_name": "kernel_1", "prop_name": "data", "offset": 1, "length": 4, "node_type": "PropertyNameOff"}}}}]
        }}}}}}"#, type_name::<FitImageInputOffsetMeta>(), type_name::<FitImageInputOffsetMeta>())).unwrap();
        // Old field name (offset_type): not deserializable, so ignored instead of failing the whole file
        assert!(stored_metadata::<FitImageInputOffsetMeta>(&file).is_none());
        assert!(stored_metadata::<ExecutionInfoMeta>(&file).is_none());
    }

    type TestState = StdState<InMemoryCorpus<BytesInput>, BytesInput, StdRand, InMemoryCorpus<BytesInput>>;

    /// A state whose current testcase is `parent` (bytes "ABCD"), found at `parent_field`
    fn state_with_current_testcase(parent_field: &OffsetInfo) -> TestState {
        let mut state: TestState = StdState::new(StdRand::with_seed(1), InMemoryCorpus::new(), InMemoryCorpus::new(), &mut (), &mut ()).unwrap();
        let mut parent = Testcase::new(BytesInput::new(b"ABCD".to_vec()));
        parent.add_metadata(FitImageInputOffsetMeta { offset_info: parent_field.clone() });
        let id = state.corpus_mut().add(parent).unwrap();
        state.set_corpus_id(id).unwrap();
        state
    }

    fn repo_fit_image() -> FitImage {
        FitImage::new(&fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/corpus/linux_image/fit.itb")).unwrap()).unwrap()
    }

    #[test]
    fn mutated_inputs_mostly_keep_the_parent_field() {
        let fit_image = repo_fit_image();
        let parent_field = fit_image.get_offs()[0].clone();
        let mut state = state_with_current_testcase(&parent_field);

        let runs = 10_000;
        let moved = (0..runs)
            .filter(|_| fit_offset_for_execution(&mut state, &fit_image, &BytesInput::new(b"ABCE".to_vec())) != parent_field)
            .count();
        // A new random field can also be the parent's field, so slightly less than the probability
        let ratio = moved as f64 / runs as f64;
        assert!((0.07..0.13).contains(&ratio), "{ratio}");
    }

    #[test]
    fn the_testcase_itself_always_runs_at_its_field() {
        let fit_image = repo_fit_image();
        let parent_field = fit_image.get_offs()[0].clone();
        let mut state = state_with_current_testcase(&parent_field);
        for _ in 0..1000 {
            assert_eq!(fit_offset_for_execution(&mut state, &fit_image, &BytesInput::new(b"ABCD".to_vec())), parent_field);
        }
        assert_eq!(state.metadata::<LastFitOffsetMeta>().unwrap().offset_info, parent_field);
    }

    #[test]
    fn inputs_without_a_testcase_get_random_fields() {
        let fit_image = repo_fit_image();
        let mut state: TestState = StdState::new(StdRand::with_seed(1), InMemoryCorpus::new(), InMemoryCorpus::new(), &mut (), &mut ()).unwrap();
        let fields: std::collections::HashSet<usize> = (0..100)
            .map(|_| fit_offset_for_execution(&mut state, &fit_image, &BytesInput::new(b"ABCD".to_vec())).offset)
            .collect();
        assert!(fields.len() > 10);
    }

    #[test]
    fn leaves_input_untouched_without_an_offset() {
        let mut state = NopState::<BytesInput>::new();
        let testcase = append(&mut state, b"ABCDEFGH");
        assert_eq!(testcase.input().as_ref().unwrap().as_ref(), b"ABCDEFGH");
        assert!(testcase.metadata::<FitImageInputOffsetMeta>().is_err());
    }

    #[test]
    fn requested_field_wins_once() {
        let fit_image = repo_fit_image();
        let parent_field = fit_image.get_offs()[0].clone();
        let requested = fit_image.get_offs()[1].clone();
        let mut state = state_with_current_testcase(&parent_field);
        state.add_metadata(RequestedFitOffsetMeta { offset_info: requested.clone() });

        let parent_input = BytesInput::new(b"ABCD".to_vec());
        assert_eq!(fit_offset_for_execution(&mut state, &fit_image, &parent_input), requested);
        // Taken out of the state by the execution it was requested for
        assert!(state.metadata::<RequestedFitOffsetMeta>().is_err());
        assert_eq!(fit_offset_for_execution(&mut state, &fit_image, &parent_input), parent_field);
    }

    #[test]
    fn trims_to_empty_field_and_empty_input() {
        assert!(trim_to_field(b"ABCD", &OffsetInfo { length: 0, ..NAME_OFF }).is_empty());
        assert!(trim_to_field(b"", &NAME_OFF).is_empty());
        assert_eq!(trim_to_field(b"ABCD", &NAME_OFF), b"ABCD");
    }

    #[test]
    fn no_execution_info_without_a_last_execution() {
        let mut state = NopState::<BytesInput>::new();
        let mut testcase = Testcase::new(BytesInput::new(b"A".to_vec()));
        Feedback::<(), BytesInput, (), _>::append_metadata(&mut ExecutionInfoFeedback, &mut state, &mut (), &(), &mut testcase).unwrap();
        assert!(testcase.metadata::<ExecutionInfoMeta>().is_err());
    }

    #[test]
    fn breakpoint_address_is_stored_as_hex() {
        let json = serde_json::to_value(execution_info("do_reset", 1)).unwrap();
        assert_eq!(json["breakpoint"]["address"], "0x0000000080201234");
        let info: ExecutionInfo = serde_json::from_str(&json.to_string()).unwrap();
        assert_eq!(info, execution_info("do_reset", 1));
    }

    #[test]
    fn loads_uart_corpus_and_skips_orphan_metadata() {
        let dir = std::env::temp_dir().join(format!("mfuzzer-uart-corpus-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut corpus = InMemoryOnDiskCorpus::<BytesInput>::new(&dir).unwrap();
        // A UART testcase: no FIT field
        let mut testcase = Testcase::new(BytesInput::new(b"help".to_vec()));
        testcase.add_metadata(ExecutionInfoMeta { info: execution_info("do_reset", 1) });
        corpus.add(testcase).unwrap();
        // Metadata whose input file is gone, a file that is not metadata and unparsable metadata
        fs::write(dir.join(".deleted_input.metadata"), "{}").unwrap();
        fs::write(dir.join("notes.txt"), "not a testcase").unwrap();
        fs::write(dir.join("broken"), "x").unwrap();
        fs::write(dir.join(".broken.metadata"), "not json").unwrap();

        let discard = Logger::root(slog::Discard, slog::o!());
        let mfuzzer = MFuzzer::new(discard.clone(), discard, 0, PathBuf::new(), BreakpointSet::default());
        let loaded = mfuzzer._load_campaign_corpus(&dir);
        fs::remove_dir_all(&dir).unwrap();

        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].input().as_ref().unwrap().as_ref(), b"help");
        assert!(loaded[0].metadata::<FitImageInputOffsetMeta>().is_err());
        assert_eq!(loaded[0].metadata::<ExecutionInfoMeta>().unwrap().info, execution_info("do_reset", 1));
    }
}
