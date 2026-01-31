use fast_rands::{Rand, RomuDuoJrRand};
use libafl::executors::forkserver::SHM_CMPLOG_ENV_VAR;
use libafl::observers::{ExplicitTracking};
use libafl::stages::mutational::MultiMutationalStage;
use libafl_bolts::staterestore::StateRestorer;
use serde_json;
use serde_hex::{SerHex,StrictPfx};
use libafl::{Evaluator, HasMetadata};
use shmem_providers::UnixShMemProvider;
use shmem_providers::{ShMem};
use slog::Logger;
use std::any::Any;
use std::collections::HashMap;
use std::path::PathBuf;
use std::fs::{self, File};
use slog::{warn};
use serde::{Serialize, Deserialize};
use std::time::Instant;

use libafl::corpus::{CorpusId, InMemoryCorpus, OnDiskCorpus, Testcase};
use libafl::events::{EventConfig, Launcher, LlmpEventManager, LlmpRestartingEventManager, NopEventManager, RestartingEventManager, SimpleEventManager};
use libafl::monitors::{MultiMonitor, SimpleMonitor};
use libafl_bolts::core_affinity::Cores;
use std::io::{BufRead, BufReader, Read, Write};
use std::env;
use core::time::Duration;
use libafl::executors::{HasObservers, ShadowExecutor};
use libafl::mutators::{AflppRedQueen, HavocScheduledMutator, I2SRandReplace, I2SRandReplaceBinonly, tokens_mutations};

use libafl::stages::{ColorizationStage, ConcolicTracingStage, MutationalStage, ReplayHook, ReplayRestarterMetadata, ReplayStage, ShadowTracingStage, SimpleConcolicMutationalStage, Stage, TracingStage};
use libafl::state::{HasExecutions, HasRand};

use libafl_targets::{
    AflppCmpLogMap, AflppCmpLogObserver, AflppCmplogTracingStage, CmpLogObserver, std_edges_map_observer
};
use std::{io, process};
use libafl::{
    corpus::{Corpus, InMemoryOnDiskCorpus},
    executors::{ExitKind},
    feedback_or, feedback_or_fast,
    feedbacks::{CrashFeedback, MaxMapFeedback, TimeFeedback, TimeoutFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::{BytesInput, HasTargetBytes},
    mutators::{havoc_mutations::havoc_mutations},
    observers::{CanTrack, HitcountsMapObserver, TimeObserver, VariableMapObserver, concolic::{serialization_format::{DEFAULT_ENV_NAME, DEFAULT_SIZE},ConcolicObserver}},
    schedulers::{IndexesLenTimeMinimizerScheduler, QueueScheduler},
    stages::{CalibrationStage, StdMutationalStage},
    state::{HasCorpus, StdState},Error
};
use libafl::inputs::{ResizableMutator, ValueInput};

use libafl_bolts::tuples::Handled;
use libafl_bolts::os::unix_signals::Signal;
use libafl_bolts::{AsSlice, generic_hash_std};
use libafl_bolts::{
    current_nanos,
    ownedref::OwnedMutSlice,
    rands::StdRand,
    shmem::{ShMemProvider, unix_shmem},
    tuples::{tuple_list, Merge, Handle},
    AsSliceMut
};

use libafl_qemu::modules::utils::filters::{HasAddressFilterTuple, StdAddressFilter};
use libafl_qemu::modules::{CallTracerModule, CmpLogModule};
use libafl_qemu::{
    Qemu, QemuExitReason, QemuShutdownCause
};

use libafl_qemu::{
    config, config::QemuConfig,
    elf::EasyElf, GuestPhysAddr,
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
const BOOTM_FIT_IMAGE_ADDR: u64 = 0x90000000;
pub const AFL_DEFAULT_MAP_SIZE: usize = 65536;
const SHMEM_ENV_VAR: &str = "__AFL_SHM_ID";
const TEST_CASES_LOG: &'static str = "./fuzz_campaign_log.log";
const COVERAGE_DUMP: &'static str = "./coverage_dump.cov";
const BROKER_PORT: u16 = 1336;

use libafl_targets::{MAX_EDGES_FOUND};

use crate::fit_parser::FitImage;

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct FitImageInputOffsetMeta {
    offset: usize,
}
libafl_bolts::impl_serdeany!(FitImageInputOffsetMeta);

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
    offset: usize,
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
            offset: 0,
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
    S: HasCorpus<I>,
{
    fn pre_exec(&mut self, _state: &mut S, _input: &I, _id: CorpusId) -> Result<(), Error> {
        Ok(())
    }

    fn post_exec(&mut self, state: &mut S, _input: &I, id: CorpusId) -> Result<(), Error> {
        if let Some(output_dir) = &self.output_dir {
            let map = dump_covered_lines();
            let corpus = state.corpus();
            let testcase = corpus.get(id)?.borrow();
            let old_corpus_meta: &OldCorpusMeta = testcase.metadata_map().get::<OldCorpusMeta>().unwrap();
            
            match fs::OpenOptions::new().create(true).append(true).open(PathBuf::from(output_dir).join(COVERAGE_DUMP)) {
                Ok(mut f) => {
                    let mut output_str = String::new();
                    let mut hit_sum = 0;
                    for loc in map {
                        hit_sum = hit_sum + loc.hits;
                    }
                    output_str.push_str(format!("HITS:{:?}", hit_sum).as_str());
                    let elapsed_time: Duration = match old_corpus_meta.elapsed_time {
                        Some(_el) => {
                            _el
                        },
                        None => {
                            return Ok(());
                        }
                    };
                    output_str.push_str(format!(" ELAPSED_TIME:{:?}\n", elapsed_time).as_str());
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
) -> Result<
    Emulator<C, StdCommandManager<S>, StdEmulatorDriver, ET, I, S, FastSnapshotManager>,
    QemuInitError,
>
where
    ET: EmulatorModuleTuple<I, S> + HasAddressFilterTuple,
    I: HasTargetBytes + Unpin,
    S: HasExecutions + Unpin,
{

    let uboot_path = env::var("KERNEL").expect("KERNEL env not set");
    let qemu_config = QemuConfig::builder()
        .machine("virt")
        .monitor(config::Monitor::Null)
        .raw_options(format!("-m 1024M -bios {}", uboot_path))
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

// type MFuzzerQemuExecutor = 


/// MFuzzer is the main fuzzer that bootstraps, configres and runs the fzz test
pub struct MFuzzer {
    slog: Logger,
    flog: Logger,
    input: PathBuf,
    output: PathBuf,
    fit_image: PathBuf,
    input_to_evaluate: PathBuf,
    timeout: u64,
    ok_breakpoints: HashMap<u64, String>,
    crash_breakpoints: HashMap<u64, String>
}

// type MState = StdState<InMemoryOnDiskCorpus<BytesInput>, BytesInput, StdRand, InMemoryOnDiskCorpus<BytesInput>>;

impl MFuzzer {
    // -------------------------------------------------------------------------------------------
    pub fn new_fit_fuzzer(sl: Logger, fl: Logger, output: PathBuf, input: PathBuf, fit_image: PathBuf, timeout: u64) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input,
            output,
            fit_image,
            input_to_evaluate: PathBuf::new(),
            timeout,
            ok_breakpoints: HashMap::new(),
            crash_breakpoints: HashMap::new()
        }
    }

    pub fn new_uart_fuzzer(sl: Logger, fl: Logger, output: PathBuf, input: PathBuf, timeout: u64) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input,
            output,
            fit_image: PathBuf::new(),
            input_to_evaluate: PathBuf::new(),
            timeout,
            ok_breakpoints: HashMap::new(),
            crash_breakpoints: HashMap::new()
        }
    }

    pub fn new_evaluate_uart_input(sl: Logger, fl: Logger, input_to_evaluate: PathBuf, timeout: u64) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input: PathBuf::new(),
            output: PathBuf::new(),
            fit_image: PathBuf::new(),
            input_to_evaluate,
            timeout,
            ok_breakpoints: HashMap::new(),
            crash_breakpoints: HashMap::new()
        }
    }

    pub fn new_evaluate_fit_input(sl: Logger, fl: Logger, input_to_evaluate: PathBuf, fit_image: PathBuf, timeout: u64) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input: PathBuf::new(),
            output: PathBuf::new(),
            fit_image,
            input_to_evaluate,
            timeout,
            ok_breakpoints: HashMap::new(),
            crash_breakpoints: HashMap::new()
        }
    }

    pub fn new_coverage_dump_fit(sl: Logger, fl: Logger, fit_image: PathBuf, timeout: u64) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input: PathBuf::new(),
            output: PathBuf::new(),
            fit_image,
            input_to_evaluate: PathBuf::new(),
            timeout,
            ok_breakpoints: HashMap::new(),
            crash_breakpoints: HashMap::new()
        }
    }

    pub fn new_coverage_dump_uart(sl: Logger, fl: Logger, timeout: u64) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input: PathBuf::new(),
            output: PathBuf::new(),
            fit_image: PathBuf::new(),
            input_to_evaluate: PathBuf::new(),
            timeout,
            ok_breakpoints: HashMap::new(),
            crash_breakpoints: HashMap::new()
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

    fn _qemu_break_on_symbol(&self, qemu: Qemu, stop_symbol: &str) {
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            env::var("KERNEL").expect("KERNEL env not set"),
            &mut elf_buffer,
        ).unwrap();
        let cli_loop_breakpoint = elf.resolve_symbol(stop_symbol,0,).expect(format!("Symbol or env {:?} not found", stop_symbol).as_str()) as GuestPhysAddr;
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

    fn _set_exit_ok_breakpoint(&self, qemu: Qemu, symbols_list: Vec<&str>) -> HashMap<u64, String> {
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            env::var("KERNEL").expect("KERNEL env not set"),
            &mut elf_buffer,
        ).unwrap();
        let mut breakpoints: HashMap<u64, String> = HashMap::new();
        for symbol in symbols_list {
            let breakpoint_address = elf.resolve_symbol(symbol,0).expect(format!("Symbol or env {:?} not found", symbol).as_str()) as GuestPhysAddr;
            info!(self.flog, "exit_ok_breakpoint @ {breakpoint_address:#x}");
            qemu.set_breakpoint(breakpoint_address);
            breakpoints.insert(breakpoint_address, symbol.to_string());
        }
        breakpoints
    }

    fn _set_exit_crash_breakpoint(&self, qemu: Qemu, symbols_list: Vec<&str>) -> HashMap<u64, String> {
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            env::var("KERNEL").expect("KERNEL env not set"),
            &mut elf_buffer,
        ).unwrap();
        let mut breakpoints: HashMap<u64, String> = HashMap::new();
        for symbol in symbols_list {
            let breakpoint_address = elf.resolve_symbol(symbol,0).expect(format!("Symbol or env {:?} not found", symbol).as_str()) as GuestPhysAddr;
            info!(self.flog, "crash_breakpoint @ {breakpoint_address:#x}");
            qemu.set_breakpoint(breakpoint_address);
            breakpoints.insert(breakpoint_address, symbol.to_string());
        }
        breakpoints
    }

    fn _qemu_run(qemu: Qemu, crash_breakpoints: HashMap<u64, String>, ok_breakpoints: HashMap<u64, String>) -> (ExitKind, String, u64, String) {
        let mut _ret_exit = ExitKind::Ok;
        let mut _breakpoint = 0;
        let mut _breakpoint_name = String::new();
        let mut _exit_reson = String::new();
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
                    _exit_reson = String::from("QemuExitReason::Breakpoint");
                },
                Ok(QemuExitReason::End(QemuShutdownCause::HostSignal(
                    Signal::SigInterrupt,
                ))) => process::abort(),
                Ok(QemuExitReason::Crash) => {
                    _ret_exit = ExitKind::Crash;
                    _exit_reson = String::from("QemuExitReason::Crash");
                },
                Ok(QemuExitReason::SyncExit) => {
                    _ret_exit = ExitKind::Ok;
                    _exit_reson = String::from("QemuExitReason::SyncExit");
                },
                Ok(QemuExitReason::Timeout) => {
                    _ret_exit = ExitKind::Timeout;
                    _exit_reson = String::from("QemuExitReason::Timeout");
                },
                Err(_e) => {
                    _ret_exit = ExitKind::Ok;
                    _exit_reson = String::from("QemuExitReason::Crash");
                },
                _ => {
                    _ret_exit = ExitKind::Ok;
                    _exit_reson = String::from("UNKNOWN");
                } 
            }       
            return (_ret_exit, _exit_reson, _breakpoint, _breakpoint_name)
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
            env::var("KERNEL").expect("KERNEL env not set"),
            &mut elf_buffer,
        ).unwrap();
        // Set a breakpoint to memory bugs found with KAsan
        let libafl_fuzz_input_address = GuestPhysAddr::from(elf.resolve_symbol("LIBAFL_FUZZ_INPUT_INTERNAL", 0).expect("Symbol or env LIBAFL_FUZZ_INPUT_INTERNAL not found"));
        info!(self.flog, "libafl_fuzz_input_address @ {libafl_fuzz_input_address:#x}");
        
        let mut emu_edges_observer  = create_edges_observer();

        let emulator_modules = tuple_list!(
            StdEdgeCoverageModule::builder().map_observer(emu_edges_observer.as_mut()).build().expect("Could not create modules"),
            CmpLogModule::default(),
        );
        let emu = create_emulator(emulator_modules).expect("Could not create emulator");
        let qemu = emu.qemu();
        
        self.ok_breakpoints = self._set_exit_ok_breakpoint(qemu, vec!["libafl_exit_ok", "do_reset", "reset_cpu"]);
        self.crash_breakpoints = self._set_exit_crash_breakpoint(qemu, vec!["kasan_bug_report_breakpoint"]);
        self._qemu_break_on_symbol(qemu, "cli_loop");
        let mut harness = |emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut StdState<_,_,_,_>, input: &BytesInput| {
            let qemu = emulator.qemu();
            // create a temp buffer with the input
            let mut new_byte_in = input.clone();

            let mut _ret_exit: ExitKind = ExitKind::Ok;
            new_byte_in.extend([13].iter());
            let input_bytes = new_byte_in.target_bytes();
            let buf = input_bytes.as_slice();
            match qemu.write_mem(libafl_fuzz_input_address, buf) {
                Err(_e) => {
                    process::abort();
                },
                _ => {}
            };
                        
            let (ret, _, _, _) = MFuzzer::_qemu_run(qemu, self.crash_breakpoints.clone(), self.ok_breakpoints.clone());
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
        let mut shm_provider = unix_shmem::UnixShMemProvider::new().expect("Failed to init shared memory");
        

        let mut concolic_shmem = shm_provider.new_shmem(DEFAULT_SIZE * 2).unwrap();
        



// let mut __shm_provider = unix_shmem::UnixShMemProvider::new().expect("Failed to init shared memory");
        let mut __cmplog_shmem =  shm_provider.uninit_on_shmem::<AflppCmpLogMap>().unwrap();
        // let the forkserver know the shmid
        unsafe {
            __cmplog_shmem.write_to_env(SHM_CMPLOG_ENV_VAR).unwrap();
        }
        

        










        

        // ----------------------------------------------------
        // Load the U-BOOT binary
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            env::var("KERNEL").expect("KERNEL env not set"),
            &mut elf_buffer,
        ).unwrap();

        // Set a breakpoint to memory bugs found with KAsan
        let libafl_fuzz_input_address = GuestPhysAddr::from(elf.resolve_symbol("LIBAFL_FUZZ_INPUT_INTERNAL", 0).expect("Symbol or env LIBAFL_FUZZ_INPUT_INTERNAL not found"));
        info!(self.flog, "libafl_fuzz_input_address @ {libafl_fuzz_input_address:#x}");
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
            let __cmpmap = unsafe { AflppCmpLogMap::from_shmem(&mut __cmplog_shmem) };
            let __cmplog_observer = AflppCmpLogObserver::new("aflpp_redqueen_obs", __cmpmap, true);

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
            let emu = create_emulator(emulator_modules).expect("Could not create emulator");
            let qemu = emu.qemu();
            self.ok_breakpoints = self._set_exit_ok_breakpoint(qemu, vec!["libafl_exit_ok", "do_reset", "reset_cpu", "do_poweroff", "sysreset_walk"]);
            info!(self.flog, "Ok breakpoints set: {:?}", self.ok_breakpoints);
            self.crash_breakpoints = self._set_exit_crash_breakpoint(qemu, vec!["kasan_bug_report_breakpoint"]);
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
                new_byte_in.extend([10].iter());
                let input_bytes = new_byte_in.target_bytes();
                let buf = input_bytes.as_slice();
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
                    log_message.breakpoint = _breakpoint;
                    log_message.breakpoint_name = Some(_breakpoint_name);
                    self._save_run_to_log_file(log_message, start_time, input.clone());
                    _ret_exit
                }
            };

            

            let concolic_observer = ConcolicObserver::new("concolic_obs", concolic_shmem.as_slice_mut());
           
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
            // let havoc_mutator = StdMutationalStage::new(
            //     HavocScheduledMutator::new(havoc_mutations())
            // );

            // let i2s_mutator = StdMutationalStage::new(
            //     HavocScheduledMutator::new(tuple_list!(I2SRandReplace::new()))
            // );  
            // let i2s_mutator_2 = StdMutationalStage::new(
            //     HavocScheduledMutator::new(tuple_list!(I2SRandReplaceBinonly::new()))
            // );    

            // let mut shmem_provider = UnixShMemProvider::new().unwrap();
            // let mut shmem = shmem_provider
            //     .new_shmem(AFL_DEFAULT_MAP_SIZE)
            //     .unwrap();
            // unsafe {
            //     shmem.write_to_env(SHMEM_ENV_VAR).unwrap();
            // }
            // let shmem_buf = shmem.as_slice_mut();

            // let edges_observer_2: StdMapObserver<'_, u8, false> = { unsafe { StdMapObserver::new("edges", shmem_buf) } };

            // let tracing = ShadowTracingStage::new();
            // Create an observation channel to keep track of the cmp operations
            let cmplog_observer = CmpLogObserver::new("cmplog", true);
            // let cmplog_observer = CmpLogObserver::new("cmplog_obs", true);

            
            let calibration_feedback = MaxMapFeedback::new(&edges_observer);






        
        // let __cmplog_ref = __cmplog_observer.handle();

        let mut _edges_observer = create_edges_observer();


        //     // Objectives in the LibAFL universe, is the set of conditions that make an execution a crash
            
            

            let _emulator_modules = tuple_list!(
                StdEdgeCoverageModule::builder().map_observer(_edges_observer.as_mut()).build().expect("Could not create modules"),
                CmpLogModule::default(),
            );

            let _emu = create_emulator(_emulator_modules).unwrap();


            let _qemu =  _emu.qemu();
            // let _qemu = emu.driver()
            let _snap = _qemu.create_fast_snapshot(true);
            let mut _harness = |_emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut StdState<_,_,_,_>, _input: &BytesInput| {
                let _qemu = _emulator.qemu();
                // create a temp buffer with the input
                let mut new_byte_in = _input.clone();
                new_byte_in.extend([10].iter());
                let input_bytes = new_byte_in.target_bytes();
                let buf = input_bytes.as_slice();
                // run the input
                unsafe {
                    match _qemu.write_mem(libafl_fuzz_input_address, buf) {
                        Err(_e) => {
                            process::abort();
                        },
                        _ => {}
                    };
                    let (_ret_exit, _exit_reason, _breakpoint, _breakpoint_name) = MFuzzer::_qemu_run(_qemu, self.crash_breakpoints.clone(), self.ok_breakpoints.clone());
                    _qemu.restore_fast_snapshot(_snap);
                    _ret_exit
                }
            
            };
            let _timeout = Duration::from_millis(self.timeout);
            let _time_observer = TimeObserver::new("time");
            let mut _feedback = feedback_or!(
                MaxMapFeedback::new(&_edges_observer),
                TimeFeedback::new(&_time_observer),
                // TimeoutFeedback::new()
            );
            let mut _objective = feedback_or_fast!(CrashFeedback::new());
            // let mut _feedback = ();
            // let mut _objective = ();
            
            let _scheduler =
                    IndexesLenTimeMinimizerScheduler::new(&_edges_observer, QueueScheduler::new());
            let mut _shmem_provider = unix_shmem::UnixShMemProvider::new().expect("Failed to init shared memory");
            let mut _fuzzer = StdFuzzer::new(_scheduler, _feedback, _objective);
            let _monitor = MultiMonitor::new(|s| println!("{s}"));
            
            // let _restorer = StateRestorer::new(__cmplog_shmem);
            // let mut _mgr = RestartingEventManager::new(LlmpEventManager::new(
            //     llmp, hooks, configuration, save_state));
            let mut _state = StdState::new(
                // RNG
                StdRand::with_seed(current_nanos()),
                // Corpus that will be evolved, we keep it in memory for performance
                OnDiskCorpus::new(corpus_dir.clone()).expect("No corpus dir"),
                // Corpus in which we store solutions (crashes in this example),
                // on disk so the user can get them after stopping the fuzzer
                OnDiskCorpus::new(crashes_dir.clone()).expect("No crashes dir"),
                // States of the feedbacks.
                // The feedbacks can report the data that should persist in the State.
                &mut (),
                // Same for objective feedbacks
                &mut ())
            .unwrap();
            let mut _executor = QemuExecutor::new(
                _emu,
                &mut _harness,
                tuple_list!(_edges_observer, _time_observer), // cmpredqueelog_observer
                &mut _fuzzer,
                &mut _state,
                &mut mgr,
                _timeout,
            ).expect("Failed to create QemuExecutor");
            // let _executor = ShadowExecutor::new(_executor, tuple_list!(__cmplog_observer));







        
        // Setup a basic mutator with a mutational stage
            // let havoc_mutation =
            //     HavocScheduledMutator::new(havoc_mutations());
            // let colorization = ColorizationStage::new(&edges_observer);
            
            
            // Setup a randomic Input2State stage
            // let rq: MultiMutationalStage<_, _, BytesInput, _, _, _> =
            //     MultiMutationalStage::new(AflppRedQueen::with_cmplog_options(true, true));
                
                      

            // let monitor = SimpleMonitor::new(|s| println!("{s}"));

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

            let concolic_obs_handle = concolic_observer.handle();

            let mut sh_executor1 = ShadowExecutor::new(executor, tuple_list!(cmplog_observer));
            // let sh_executor2 = ShadowExecutor::new(_executor, tuple_list!(concolic_observer));
            // let _aflpp_tracing = AflppCmplogTracingStage::new(sh_executor2, __cmplog_ref);
            // let mut executor = ShadowExecutor::new(executor, tuple_list!(cmplog_observer));
            // let concolic_tracing_stage = ;
            let mut stages = tuple_list!(
                CalibrationStage::new(&calibration_feedback),
                ConcolicTracingStage::new(TracingStage::new(_executor), concolic_obs_handle),
                // colorization,
                SimpleConcolicMutationalStage::new(),
                // _aflpp_tracing,
                // rq,
                // StdMutationalStage::new(havoc_mutation)
                // StdMutationalStage::new(token_mutator)
                // i2s_mutator,
                // i2s_mutator_2
                // havoc_mutator,
                // alfrq_mutator
            );  

            if state.must_load_initial_inputs() {
                state
                    .load_initial_inputs(&mut fuzzer, &mut sh_executor1, &mut mgr, &[self.input.clone()])
                    .unwrap_or_else(|_| {
                        println!("Failed to load initial corpus.");
                        process::exit(0);
                    });
            }

            fuzzer
                .fuzz_loop(&mut stages, &mut sh_executor1, &mut state, &mut mgr)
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

    // fn _create_aflpp_qemu_executor(&self) -> Option<impl Executor> { 
    //     // ----------------------------------------------------
    //     // Load the U-BOOT binary
    //     let mut elf_buffer = Vec::new();
    //     let elf = EasyElf::from_file(
    //         env::var("KERNEL").expect("KERNEL env not set"),
    //         &mut elf_buffer,
    //     ).unwrap();

    //     // Set a breakpoint to memory bugs found with KAsan
    //     let libafl_fuzz_input_address = GuestPhysAddr::from(elf.resolve_symbol("LIBAFL_FUZZ_INPUT_INTERNAL", 0).expect("Symbol or env LIBAFL_FUZZ_INPUT_INTERNAL not found"));
    //     info!(self.flog, "libafl_fuzz_input_address @ {libafl_fuzz_input_address:#x}");
    //     // ----------------------------------------------------
    //     let mut edges_observer = create_edges_observer();

    //     let emulator_modules = tuple_list!(
    //         StdEdgeCoverageModule::builder().map_observer(edges_observer.as_mut()).build().expect("Could not create modules"),
    //         CmpLogModule::default(),
    //     );
    //     let emu = create_emulator(emulator_modules).expect("Could not create emulator");
    //     let qemu = emu.qemu();
    //     let snap = qemu.create_fast_snapshot(true);
    //     let mut harness = |emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut StdState<_,_,_,_>, input: &BytesInput| {
    //         let qemu = emulator.qemu();
    //         // create a temp buffer with the input
    //         let mut new_byte_in = input.clone();
    //         new_byte_in.extend([10].iter());
    //         let input_bytes = new_byte_in.target_bytes();
    //         let buf = input_bytes.as_slice();
    //         // run the input
    //         unsafe {
    //             match qemu.write_mem(libafl_fuzz_input_address, buf) {
    //                 Err(_e) => {
    //                     process::abort();
    //                 },
    //                 _ => {}
    //             };
    //             let (_ret_exit, _exit_reason, _breakpoint, _breakpoint_name) = MFuzzer::_qemu_run(qemu, self.crash_breakpoints.clone(), self.ok_breakpoints.clone());
    //             qemu.restore_fast_snapshot(snap);
    //             _ret_exit
    //         }
        
    //     };
    //     let timeout = Duration::from_millis(self.timeout);
    //     let time_observer = TimeObserver::new("time");
    //     let mut feedback = ();
    //     let mut objective = ();
        
    //     let scheduler =
    //             IndexesLenTimeMinimizerScheduler::new(&edges_observer, QueueScheduler::new());
    //     let mut shmem_provider = unix_shmem::UnixShMemProvider::new().expect("Failed to init shared memory");
    //     let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);
    //     let monitor = MultiMonitor::new(|s| println!("{s}"));
    //     let (state, mut mgr) =
    //         match SimpleRestartingEventManager::launch(monitor, &mut shmem_provider, true) {
    //             // The restarting state will spawn the same process again as child, then restarted it each time it crashes.
    //             Ok(res) => res,
    //             Err(err) => match err {
    //                 Error::ShuttingDown => {
    //                     return None;
    //                 }
    //                 _ => {
    //                     panic!("Failed to setup the restarter: {err}");
    //                 }
    //             },
    //         };

    //     let mut state = StdState::new(
    //         // RNG
    //         StdRand::with_seed(current_nanos()),
    //         // Corpus that will be evolved, we keep it in memory for performance
    //         InMemoryCorpus::new(),
    //         // Corpus in which we store solutions (crashes in this example),
    //         // on disk so the user can get them after stopping the fuzzer
    //         InMemoryCorpus::new(),
    //         // States of the feedbacks.
    //         // The feedbacks can report the data that should persist in the State.
    //         &mut feedback,
    //         // Same for objective feedbacks
    //         &mut objective)
    //     .unwrap();
    //     let mut executor = QemuExecutor::new(
    //         emu,
    //         &mut harness,
    //         tuple_list!(edges_observer, time_observer), // cmpredqueelog_observer
    //         &mut fuzzer,
    //         &mut state,
    //         &mut mgr,
    //         timeout,
    //     ).expect("Failed to create QemuExecutor");
    //     Some(executor)
    // }

    pub fn coverage_dump_uart(&mut self, corpus_dir_input: PathBuf, log_file: PathBuf) {
        info!(self.flog, "Dump U-BOOT UART coverage");

        let timeout = Duration::from_millis(self.timeout);
        let corpus_dir = corpus_dir_input.clone();
        // ----------------------------------------------------

        self._remove_old_output();

        // Load the U-BOOT binary
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            env::var("KERNEL").expect("KERNEL env not set"),
            &mut elf_buffer,
        ).unwrap();

        // Set a breakpoint to memory bugs found with KAsan
        let libafl_fuzz_input_address = GuestPhysAddr::from(elf.resolve_symbol("LIBAFL_FUZZ_INPUT_INTERNAL", 0).expect("Symbol or env LIBAFL_FUZZ_INPUT_INTERNAL not found"));
        info!(self.flog, "libafl_fuzz_input_address @ {libafl_fuzz_input_address:#x}");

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
        let input_to_offsets: HashMap<u64, (usize, Option<Duration>)> = MFuzzer::find_log_input_entry(log_file.clone());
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
                            let input = BytesInput::new(buffer);
                            let mut testcase: Testcase<libafl::inputs::ValueInput<Vec<u8>>> = Testcase::new(input);
                            let filename = dir_entry_path.to_str().unwrap();
                            

                            let file_name = u64::from_str_radix(dir_entry_path.file_name().unwrap().to_str().unwrap(), 16).unwrap();
                            let offset_elapsed_time: &(usize, Option<Duration>) = input_to_offsets.get(&file_name).unwrap();
                            testcase.add_metadata(FitImageInputOffsetMeta {
                                offset: offset_elapsed_time.0
                            });
                            testcase.add_metadata(OldCorpusMeta {
                                elapsed_time: offset_elapsed_time.1
                            });

                            *testcase.filename_mut() = Some(filename.to_string());
                            info!(self.flog, "Added file: {:?}", dir_entry_path);
                            state.corpus_mut().add(testcase).unwrap();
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
        let emu = create_emulator(emulator_modules).expect("Could not create emulator");

        let qemu = emu.qemu();

        self.ok_breakpoints = self._set_exit_ok_breakpoint(qemu, vec!["libafl_exit_ok", "do_reset", "reset_cpu"]);
        self.crash_breakpoints = self._set_exit_crash_breakpoint(qemu, vec!["kasan_bug_report_breakpoint"]);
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
            let buf = input_bytes.as_slice();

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


    fn find_log_input_entry(log_file: PathBuf) -> HashMap<u64, (usize, Option<Duration>)> {
        let file = File::open(&log_file).unwrap();
        let reader = BufReader::new(file);

        let mut hm = HashMap::<u64, (usize, Option<Duration>)>::new();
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
                    hm.insert(log_message.input_hash, (log_message.offset, log_message.elapsed_time));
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

        debug!(self.slog, "Searching for input metadata in the logfile");
        let input_to_offsets: HashMap<u64, (usize, Option<Duration>)> = MFuzzer::find_log_input_entry(log_file.clone());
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
                            let input = BytesInput::new(buffer);
                            let mut testcase: Testcase<libafl::inputs::ValueInput<Vec<u8>>> = Testcase::new(input);
                            let filename = dir_entry_path.to_str().unwrap();
                            

                            let file_name = u64::from_str_radix(dir_entry_path.file_name().unwrap().to_str().unwrap(), 16).unwrap();
                            let offset_elapsed_time: &(usize, Option<Duration>) = input_to_offsets.get(&file_name).unwrap();
                            testcase.add_metadata(FitImageInputOffsetMeta {
                                offset: offset_elapsed_time.0
                            });
                            testcase.add_metadata(OldCorpusMeta {
                                elapsed_time: offset_elapsed_time.1
                            });

                            *testcase.filename_mut() = Some(filename.to_string());
                            info!(self.flog, "Added file: {:?}", dir_entry_path);
                            state.corpus_mut().add(testcase).unwrap();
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
        let emu = create_emulator(emulator_modules).expect("Could not create emulator");

        let qemu = emu.qemu();
        self.ok_breakpoints = self._set_exit_ok_breakpoint(qemu, vec!["successful_image_verification_breakpoint", "do_reset", "reset_cpu", "bootm_disable_interrupts"]);
        self.crash_breakpoints = self._set_exit_crash_breakpoint(qemu, vec!["kasan_bug_report_breakpoint"]);
        
        self._qemu_break_on_symbol(qemu, "do_bootm");

        info!(self.flog, "Loading FIT image to emulator");
        qemu.write_mem(BOOTM_FIT_IMAGE_ADDR, fit_image_buff.as_slice()).unwrap();
        let fit_image: FitImage = FitImage::new(fit_image_buff).unwrap();

        let snap = qemu.create_fast_snapshot(true);
        let mut harness =
            |emulator: &mut Emulator<_, _, _, _, _, _, _>, state: &mut StdState<_,_,_,_>, input: &BytesInput| {
            let qemu = emulator.qemu();
            let new_byte_in = input.clone();

            let target = new_byte_in.target_bytes();
            let buf = target.as_slice();

            let fit_offset = match state.metadata_map().get::<FitImageInputOffsetMeta>() {
                Some(_o) => {
                    _o.offset
                },
                None => {
                    let mut rand_instance: RomuDuoJrRand = *state.rand_mut();
                    let random_offset = rand_instance.choose(fit_image.get_offs()).unwrap();

                    let _meta = state.add_metadata(FitImageInputOffsetMeta {
                        offset:random_offset
                    });

                    random_offset
                }                            
            };

            debug!(self.flog, "Input buf: {:?} at offset {:?}", String::from_utf8_lossy(buf), fit_offset);
            // let ftbfs = File::open(self.fit_image.clone()).unwrap();
            // let mut fit_image_buff: Vec<u8> = Vec::new();
            // let mut buf_reads = BufReader::new(ftbfs);
            // buf_reads.read_to_end(&mut fit_image_buff).unwrap();
            unsafe {
                // Overwrite Image bytes by the input bytes     
                // fit_image_buff.splice(fit_offset..(fit_offset + buf.len()), buf.to_vec());

                // Shift Image bytes to fit input without overwriting any 
                // fit_image_buff.splice(fit_offset..fit_offset, buf.to_vec());
                // fit_image_buff.splice(fit_offset..fit_offset, buf.to_vec());
                // match qemu.write_mem(BOOTM_FIT_IMAGE_ADDR , fit_offset.as_slice()) {
                
                // Write the input to the address that U-BOOT is going to load the kernel image from
                match qemu.write_mem(BOOTM_FIT_IMAGE_ADDR + (fit_offset as u64), buf) {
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
                TimeoutFeedback::new()
            );
            // A feedback to choose if an input is a solution or not
            let mut objective = feedback_or_fast!(CrashFeedback::new());

            let emu = create_emulator(emulator_modules).expect("Could not create emulator");

            let qemu = emu.qemu();
            self.ok_breakpoints = self._set_exit_ok_breakpoint(qemu, vec!["successful_image_verification_breakpoint", "do_reset", "reset_cpu", "bootm_disable_interrupts"]);
            self.crash_breakpoints = self._set_exit_crash_breakpoint(qemu, vec!["kasan_bug_report_breakpoint"]);
            
            self._qemu_break_on_symbol(qemu, "do_bootm");
            // -----------------------------------------------------------------------------------------
            // Load the image in the emulator memory
            let ftbfs = File::open(self.fit_image.clone()).unwrap();
            let mut fit_image_buff: Vec<u8> = Vec::new();
            let mut buf_reads = BufReader::new(ftbfs);
            buf_reads.read_to_end(&mut fit_image_buff).unwrap();

            qemu.write_mem(BOOTM_FIT_IMAGE_ADDR, fit_image_buff.as_slice()).unwrap();
            let fit_image: FitImage = FitImage::new(fit_image_buff).unwrap();
            // -----------------------------------------------------------------------------------------

            let snap = qemu.create_fast_snapshot(true);

            let mut harness =
                |emulator: &mut Emulator<_, _, _, _, _, _, _>, state: &mut StdState<_,_,_,_>, input: &BytesInput| {
                let qemu = emulator.qemu();
                let new_byte_in = input.clone();

                let target = new_byte_in.target_bytes();
                let buf = target.as_slice();

                let mut log_message: LogMessage = LogMessage::default();
                let fit_offset = match state.metadata_map().get::<FitImageInputOffsetMeta>() {
                    Some(_o) => {
                        log_message.offset = _o.offset;
                        _o.offset
                    },
                    None => {
                        let mut rand_instance: RomuDuoJrRand = *state.rand_mut();
                        let random_offset = rand_instance.choose(fit_image.get_offs()).unwrap();

                        let _meta = state.add_metadata(FitImageInputOffsetMeta {
                            offset:random_offset
                        });
                        log_message.offset = random_offset;

                        random_offset
                    }                            
                };

                // let ftbfs = File::open(self.fit_image.clone()).unwrap();
                // let mut fit_image_buff: Vec<u8> = Vec::new();
                // let mut buf_reads = BufReader::new(ftbfs);
                // buf_reads.read_to_end(&mut fit_image_buff).unwrap();
                unsafe {
                    // Overwrite Image bytes by the input bytes 
                    // fit_image_buff.splice(fit_offset..(fit_offset + buf.len()), buf.to_vec());

                    // Shift Image bytes to fit input without overwriting any 
                    // fit_image_buff.splice(fit_offset..fit_offset, buf.to_vec());
                    // fit_image_buff.splice(fit_offset..fit_offset, buf.to_vec());
                    // match qemu.write_mem(BOOTM_FIT_IMAGE_ADDR , fit_offset.as_slice()) {
                    
                    // Write the input to the address that U-BOOT is going to load the kernel image from
                    match qemu.write_mem(BOOTM_FIT_IMAGE_ADDR + (fit_offset as u64), buf) {
                        Err(_e) => {
                            process::abort();
                        },
                        _ => {}
                    };
                    let (_ret_exit, _exit_reason, _breakpoint, _breakpoint_name) = MFuzzer::_qemu_run(qemu, self.crash_breakpoints.clone(), self.ok_breakpoints.clone());
                    
                    qemu.restore_fast_snapshot(snap);
                    log_message.result = _ret_exit;
                    log_message.exit_reason = Some(_exit_reason);
                    log_message.breakpoint = _breakpoint;
                    log_message.breakpoint_name = Some(_breakpoint_name);
                    self._save_run_to_log_file(log_message, start_time, input.clone());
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

            // Setup an havoc mutator with a mutational stage
            // let havoc_mutator = StdMutationalStage::new(HavocScheduledMutator::new(havoc_mutations()));
            // let redqueen_mut = MultiMutationalStage::new(AflppRedQueen::new());
            // let colorization = ColorizationStage::new(&edges_observer);
            let i2s_mutator = StdMutationalStage::new(HavocScheduledMutator::new(tuple_list!(
                I2SRandReplace::new()
            )));

            let mut concolic_shmem = unix_shmem::UnixShMemProvider::new()
                .unwrap()
                .new_shmem(DEFAULT_SIZE * 2)
                .unwrap();
            // # Safety
            // The only place we access this env from
            unsafe {
                concolic_shmem.write_to_env(DEFAULT_ENV_NAME).unwrap();
            }
            let concolic_observer = ConcolicObserver::new("concolic_obs", concolic_shmem.as_slice_mut());
            
            let tracing = ShadowTracingStage::new();
            
            let calibration_feedback = MaxMapFeedback::new(&edges_observer);
            let mut stages = tuple_list!(
                CalibrationStage::new(&calibration_feedback),
                tracing,
                SimpleConcolicMutationalStage::new(),
                i2s_mutator,
                // havoc_mutator,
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
                tuple_list!(cmplog_observer, concolic_observer));
            // let mut executor = ShadowExecutor::new(
            //     executor,
            //     tuple_list!(cmplog_observer));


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


    pub fn evaluate_fit_input(&mut self, offset: usize) {
        let timeout = Duration::from_millis(self.timeout);
        let input_to_evaluate = PathBuf::from(self.input_to_evaluate.clone());

        // --------------------------------------------------------------------------------------------------------
        let mut emu_edges_observer = create_edges_observer();
        // Modules to be laoded in the emulator
        let emulator_modules = tuple_list!(
            StdEdgeCoverageModule::builder().map_observer(emu_edges_observer.as_mut()).build().expect("Could not create modules"),
            CmpLogModule::default(),
        );
        let emu = create_emulator(emulator_modules).expect("Could not create emulator");
        let qemu = emu.qemu();
        self.ok_breakpoints = self._set_exit_ok_breakpoint(qemu, vec!["successful_image_verification_breakpoint", "do_reset", "reset_cpu", "bootm_disable_interrupts"]);
        self.crash_breakpoints = self._set_exit_crash_breakpoint(qemu, vec!["kasan_bug_report_breakpoint"]);
        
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
        let _fit_image: FitImage = FitImage::new(fit_image_buff).unwrap();
        // -----------------------------------------------------------------------------------------
        let mut harness =
            |emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut StdState<_,_,_,_>, input: &BytesInput| {
            let qemu = emulator.qemu();
            let new_byte_in = input.clone();
            let mut _ret_exit: ExitKind = ExitKind::Ok;
            let target = new_byte_in.target_bytes();
            let buf = target.as_slice();
            match qemu.write_mem(BOOTM_FIT_IMAGE_ADDR + (offset as u64), buf) {
                Err(_e) => {
                    process::abort();
                },
                _ => {}
            };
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
