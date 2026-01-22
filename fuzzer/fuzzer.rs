use fast_rands::{Rand, RomuDuoJrRand};
use libafl::corpus::ondisk::OnDiskMetadataFormat;
use libafl::feedbacks::DiffExitKindFeedback;
use libafl::observers::ExplicitTracking;
use serde_json;
use serde_hex::{SerHex,StrictPfx};
use libafl::{Evaluator, HasMetadata};
use shmem_providers::UnixShMemProvider;
use shmem_providers::{ShMem};
use slog::Logger;
use std::collections::HashMap;
use std::path::PathBuf;
use std::fs::{self, DirEntry, File};
use slog::{warn};
use serde::{Serialize, Deserialize};
use std::time::Instant;

use libafl::corpus::{CorpusId, HasCurrentCorpusId, InMemoryCorpus, Testcase};
use libafl::events::{EventConfig, Launcher, LlmpRestartingEventManager, NopEventManager, SendExiting, SimpleEventManager};
use libafl::monitors::{MultiMonitor, SimpleMonitor};
use libafl_bolts::core_affinity::Cores;
use std::io::{BufRead, BufReader, Read, Write};
use std::env;
use core::time::Duration;
use libafl::executors::{ShadowExecutor};
use libafl::mutators::{HavocScheduledMutator, I2SRandReplace};

use libafl::stages::{ReplayHook, ReplayRestarterMetadata, ReplayStage, ShadowTracingStage, SimpleConcolicMutationalStage, Stage};
use libafl::state::{HasCurrentTestcase, HasExecutions, HasRand};

use libafl_targets::{
    CmpLogObserver, std_edges_map_observer,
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
use libafl::inputs::{ResizableMutator};

use libafl_bolts::os::unix_signals::Signal;
use libafl_bolts::{AsSlice, generic_hash_std};
use libafl_bolts::{
    current_nanos,
    ownedref::OwnedMutSlice,
    rands::StdRand,
    shmem::{ShMemProvider, unix_shmem},
    tuples::{tuple_list},
    AsSliceMut
};

use libafl_qemu::modules::utils::filters::{HasAddressFilterTuple, StdAddressFilter};
use libafl_qemu::modules::{CallTracerModule, CmpLogModule};
use libafl_qemu::{
    QemuExitReason, QemuRWError, QemuShutdownCause, Regs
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

const MAX_INPUT_SIZE: usize = 1024 * 1024 * 1024 * 10;

/// On U-BOOT FIT parser methodology, the inputs are all on the BOOTM_FIT_IMAGE_ADDR.
/// That address then is used by U-BOOT to load the booting image (test input) on every execution
const BOOTM_FIT_IMAGE_ADDR: u64 = 0x90000000;
const TEST_CASES_LOG: &'static str = "./fuzz_campaign_log.log";
const COVERAGE_DUMP: &'static str = "./coverage_dump.cov";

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
            result: ExitKind::Ok,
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

/// MFuzzer is the main fuzzer that bootstraps, configres and runs the fzz test
pub struct MFuzzer {
    slog: Logger,
    flog: Logger,
    input: PathBuf,
    output: PathBuf,
    fit_image: PathBuf,
    input_to_evaluate: PathBuf,
}

// type MState = StdState<InMemoryOnDiskCorpus<BytesInput>, BytesInput, StdRand, InMemoryOnDiskCorpus<BytesInput>>;

impl MFuzzer {
    // -------------------------------------------------------------------------------------------
    pub fn new_fit_fuzzer(sl: Logger, fl: Logger, output: PathBuf, input: PathBuf, fit_image: PathBuf) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input,
            output,
            fit_image,
            input_to_evaluate: PathBuf::new(),
        }
    }

    pub fn new_uart_fuzzer(sl: Logger, fl: Logger, output: PathBuf, input: PathBuf) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input,
            output,
            fit_image: PathBuf::new(),
            input_to_evaluate: PathBuf::new(),
        }
    }

    pub fn new_evaluate_uart_input(sl: Logger, fl: Logger, input_to_evaluate: PathBuf) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input: PathBuf::new(),
            output: PathBuf::new(),
            fit_image: PathBuf::new(),
            input_to_evaluate,
        }
    }

    pub fn new_evaluate_fit_input(sl: Logger, fl: Logger, input_to_evaluate: PathBuf, fit_image: PathBuf) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input: PathBuf::new(),
            output: PathBuf::new(),
            fit_image,
            input_to_evaluate,
        }
    }

    pub fn new_coverage_dump_fit(sl: Logger, fl: Logger, fit_image: PathBuf) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input: PathBuf::new(),
            output: PathBuf::new(),
            fit_image,
            input_to_evaluate: PathBuf::new()
        }
    }

    pub fn new_coverage_dump_uart(sl: Logger, fl: Logger) -> MFuzzer {
        Self {
            slog: sl,
            flog: fl,
            input: PathBuf::new(),
            output: PathBuf::new(),
            fit_image: PathBuf::new(),
            input_to_evaluate: PathBuf::new()
        }
    }

    fn remove_old_output(&self) {
        // Configure the filesystem (files and folders)
        info!(self.flog, "Removing previous objectives directory"); 
        let _ = fs::remove_dir_all(self.output.clone()).or_else(|_| {
            warn!(self.flog, "Corpus directory did not exist");
            Err("no worries")
        });
        let _ = fs::remove_dir_all(self.output.clone()).or_else(|_| {
            warn!(self.flog, "Crashes directory did not exist");
            Err("no worries")
        });
    }

    pub fn evaluate_uart_input(&self) {
        info!(self.flog, "Fuzzing U-BOOT UART parser"); 
        // ----------------------------------------------------
        let timeout = Duration::from_millis(2000);
        let input_to_evaluate = PathBuf::from(self.input_to_evaluate.clone());

        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            env::var("KERNEL").expect("KERNEL env not set"),
            &mut elf_buffer,
        ).unwrap();
        // Set a breakpoint to memory bugs found with KAsan
        let libafl_fuzz_input_address = elf.resolve_symbol("LIBAFL_FUZZ_INPUT_INTERNAL", 0).expect("Symbol or env LIBAFL_FUZZ_INPUT_INTERNAL not found") as GuestPhysAddr;
        info!(self.flog, "libafl_fuzz_input_address @ {libafl_fuzz_input_address:#x}");
        let cli_loop_breakpoint = elf.resolve_symbol("cli_loop",0,).expect("Symbol or env cli_loop not found") as GuestPhysAddr;
        info!(self.flog, "cli_loop @ {cli_loop_breakpoint:#x}");
        let kasan_bug_report_breakpoint = elf.resolve_symbol("kasan_bug_report_breakpoint",0).expect("Symbol or env kasan_bug_report not found") as GuestPhysAddr;
        info!(self.flog, "kasan_bug_report_breakpoint @ {kasan_bug_report_breakpoint:#x}");
        let libafl_exit_ok_breakpoint = elf.resolve_symbol("libafl_exit_ok",0).expect("Symbol or env libafl_exit_ok not found") as GuestPhysAddr;
        info!(self.flog, "libafl_exit_ok_breakpoint @ {libafl_exit_ok_breakpoint:#x}");

        let mut emu_edges_observer = create_edges_observer();
        // Modules to be laoded in the emulator
        let emulator_modules = tuple_list!(
            StdEdgeCoverageModule::builder().map_observer(emu_edges_observer.as_mut()).build().expect("Could not create modules"),
            CmpLogModule::default(),
        );
        let emu = create_emulator(emulator_modules).expect("Could not create emulator");
        let qemu = emu.qemu();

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
        qemu.set_breakpoint(kasan_bug_report_breakpoint);
        qemu.set_breakpoint(libafl_exit_ok_breakpoint);
        let mut harness = |emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut StdState<_,_,_,_>, input: &BytesInput| {
            let qemu = emulator.qemu();
            // create a temp buffer with the input
            let mut new_byte_in = input.clone();

            let mut _ret_exit: ExitKind = ExitKind::Ok;
            new_byte_in.extend([13].iter());
            let input_bytes = new_byte_in.target_bytes();
            let buf = input_bytes.as_slice();
            unsafe {
                match qemu.write_mem(libafl_fuzz_input_address, buf) {
                    Err(_e) => {
                        process::abort();
                    },
                    _ => {}
                };
                match qemu.run() {
                    Ok(QemuExitReason::Breakpoint(_breakpoint)) => {
                        warn!(self.flog, "Breakpoint hit: {:?}", _breakpoint); 
                        if kasan_bug_report_breakpoint == _breakpoint {
                            _ret_exit = ExitKind::Crash;
                        } else if libafl_exit_ok_breakpoint == _breakpoint {
                            _ret_exit = ExitKind::Ok;
                        } else {
                            _ret_exit = ExitKind::Ok;
                        }
                    },
                    Ok(_r) => {
                        _ret_exit = ExitKind::Ok
                    },
                    _ => {

                        _ret_exit = ExitKind::Ok
                    }
                }
            }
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

    // -------------------------------------------------------------------------------------------
    pub fn fuzz_uart(&self) {
        info!(self.flog, "Fuzzing U-BOOT UART parser"); 
        // ----------------------------------------------------
        // Prepare the files and folders that will be needed later
        let timeout = Duration::from_millis(2000);
        let corpus_dirs = [PathBuf::from(self.input.clone())];
        let mut crashes_dir = self.output.clone();
        crashes_dir.push("crashes");
        let objective_dir = PathBuf::from(crashes_dir);
        let cores = Cores::from_cmdline("1-2").unwrap();
        // ----------------------------------------------------

        self.remove_old_output();

        // ----------------------------------------------------
        // Load the U-BOOT binary
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            env::var("KERNEL").expect("KERNEL env not set"),
            &mut elf_buffer,
        ).unwrap();

        // Set a breakpoint to memory bugs found with KAsan
        let libafl_fuzz_input_address = elf.resolve_symbol("LIBAFL_FUZZ_INPUT_INTERNAL", 0).expect("Symbol or env LIBAFL_FUZZ_INPUT_INTERNAL not found") as GuestPhysAddr;
        info!(self.flog, "libafl_fuzz_input_address @ {libafl_fuzz_input_address:#x}");

        let libafl_exit_ok_breakpoint = elf.resolve_symbol("libafl_exit_ok",0).expect("Symbol or env libafl_exit_ok not found") as GuestPhysAddr;
        info!(self.flog, "libafl_exit_ok_breakpoint @ {libafl_exit_ok_breakpoint:#x}");

        let cli_loop_breakpoint = elf.resolve_symbol("cli_loop",0,).expect("Symbol or env cli_loop not found") as GuestPhysAddr;
        info!(self.flog, "cli_loop @ {cli_loop_breakpoint:#x}");

        let kasan_bug_report_breakpoint = elf.resolve_symbol("kasan_bug_report_breakpoint",0).expect("Symbol or env kasan_bug_report not found") as GuestPhysAddr;
        info!(self.flog, "kasan_bug_report_breakpoint @ {kasan_bug_report_breakpoint:#x}");
        // ----------------------------------------------------
        
        let mut counter = 0;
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
            // Create an observation channel to keep track of the cmp operations
            let cmplog_observer = CmpLogObserver::new("cmplog", true);
            
            // Feedback in the universe of LibAFL, is the set of conditions that make an execution interesting
            let mut feedback = feedback_or!(
                MaxMapFeedback::new(&edges_observer),
                TimeFeedback::new(&time_observer),
                TimeoutFeedback::new()
            );

            // Objectives in the LibAFL universe, is th set of conditions that make an execution a crash
            let mut objective = feedback_or_fast!(DiffExitKindFeedback::new());

            // create the emulator
            let emu = create_emulator(emulator_modules).expect("Could not create emulator");
            let qemu = emu.qemu();
            // Set the breakpoint and immidiatelly run the first execution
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

            qemu.set_breakpoint(kasan_bug_report_breakpoint);
            // qemu.set_breakpoint(bootbreakpointbreakpoint);
            qemu.set_breakpoint(libafl_exit_ok_breakpoint);

            let snap = qemu.create_fast_snapshot(true);

            // Save the snapshot
            // qemu.save_snapshot("uboot_snapshot", true);
            // Here is the harness, the code that will handle the input for every execution
            let mut harness = |emulator: &mut Emulator<_, _, _, _, _, _, _>, state: &mut StdState<_,_,_,_>, input: &BytesInput| {
                let qemu = emulator.qemu();
                // create a temp buffer with the input
                let mut new_byte_in = input.clone();

                let mut _ret_exit: ExitKind = ExitKind::Ok;
                let mut log_message: LogMessage = LogMessage::default();
                let current_testcase: Option<Testcase<BytesInput>> = match state.current_testcase()  {
                    Ok(t) => {
                        Some(t.to_owned())
                    },
                    Err(e) => {
                        error!(self.flog, "error getting test case: {:?}", e);
                        None
                    }
                };
                // add the next line (\n) character at the end of the input. This is combined with the 
                // libafl code that was added to U-BOOt to handle the input:
                // Here is the code itself that handles the input. It check s whether the previous character 
                // is a new line. If it is a new line and the program does not have crashed, then the execution
                // is considered ok and we finally exit.
                //
                //        int libafl_get_next_buffer_char(void)
                //        {
                //            char _r = LIBAFL_FUZZ_INPUT_INTERNAL[LIBAFL_FUZZ_INPUT_INTERNAL_COUNTER++];
                //            if(LIBAFL_PREVIOUS_CHAR == '\n') {
                //                libafl_exit_ok();
                //                return -1;
                //            }
                //            LIBAFL_PREVIOUS_CHAR = _r;
                //            return (int)_r;
                //        }
                //
                new_byte_in.extend([13].iter());
                let input_bytes = new_byte_in.target_bytes();
                let buf = input_bytes.as_slice();
                let mut _pc_reg: u64 = 0;
                // run the input
                unsafe {
                    match qemu.write_mem(libafl_fuzz_input_address, buf) {
                            Err(_e) => {
                                process::abort();
                            },
                            _ => {}
                        };
                    match qemu.run() {
                        Ok(QemuExitReason::Breakpoint(_breakpoint)) => {
                            warn!(self.flog, "Breakpoint hit: {:?}", _breakpoint); 
                            log_message.breakpoint = _breakpoint;
                            if kasan_bug_report_breakpoint == _breakpoint {
                                log_message.breakpoint_name = Some("kasan_bug_report_breakpoint".to_string());
                                _ret_exit = ExitKind::Crash;
                            } else if libafl_exit_ok_breakpoint == _breakpoint {
                                log_message.breakpoint_name = Some("libafl_exit_ok_breakpoint".to_string());
                                _ret_exit = ExitKind::Ok;
                            } else {
                                _ret_exit = ExitKind::Ok;
                            }
                        },
                        Ok(QemuExitReason::End(QemuShutdownCause::HostSignal(
                            Signal::SigInterrupt,
                        ))) => process::abort(),
                        Ok(QemuExitReason::Crash) => {
                            warn!(self.flog, "Crash crashed!");
                            log_message.exit_reason = Some("QemuExitReason::Crash".to_string());
                            _ret_exit = ExitKind::Crash;
                        },
                        Ok(QemuExitReason::SyncExit) => {
                            warn!(self.flog, "SyncExit crashed!");
                            log_message.exit_reason = Some("QemuExitReason::SyncExit".to_string());
                            _ret_exit = ExitKind::Ok;
                        },
                        Ok(QemuExitReason::Timeout) => {
                            warn!(self.flog, "Timeout crashed!");
                            log_message.exit_reason = Some("QemuExitReason::Timeout".to_string());
                            _ret_exit = ExitKind::Ok;
                        },
                        Err(_e) => {
                            log_message.exit_reason = Some(format!("{:?}", _e).to_string());
                            _ret_exit = ExitKind::Ok;
                        },
                        _ => {
                            log_message.exit_reason = Some("UNKNOWN".to_string());
                            debug!(self.flog, "something not caught");
                            _ret_exit = ExitKind::Ok;
                        } 
                    };
                    // _pc_reg = qemu.read_reg(Regs::Pc).unwrap();
                    debug!(self.flog, "restoring snapshot...");

                    qemu.restore_fast_snapshot(snap);
                    
                    debug!(self.flog, "result: {:?}", _ret_exit);
                    
                    counter = counter + 1;
                    let test_campaign_log: PathBuf = [self.output.clone(), PathBuf::from(TEST_CASES_LOG)].iter().collect();
                    match fs::OpenOptions::new().create(true).append(true).open(test_campaign_log) {
                        Ok(mut f) => {
                            match current_testcase {
                                Some(_) => {
                                    match state.current_corpus_id() {
                                        Ok(_) => {
                                            let elapsed_time = start_time.elapsed();
                                            let input_hash = generic_hash_std(input);
                                            log_message.pc = _pc_reg;
                                            log_message.result = _ret_exit;
                                            log_message.elapsed_time = Some(elapsed_time);
                                            log_message.input_hash = input_hash;

                                            let mut log_json_string = serde_json::to_string(&log_message).unwrap();
                                            log_json_string.push('\n');

                                            match f.write(log_json_string.as_bytes()) {
                                                Ok(r) => {
                                                    debug!(self.flog, "new interesting test case saved. Saved {} bytes", r);
                                                },
                                                Err(r) => {
                                                    error!(self.flog, "error saving input offset to file: {:?}", r);
                                                }
                                            }
                                        },
                                        Err(e) => {
                                            error!(self.flog, "error current corpus: {:?}", e);
                                        }
                                    }
                                },
                                None => {
                                    error!(self.flog, "there is no current testcase");
                                }
                            }
                        },
                        Err(e) => {
                            error!(self.flog, "could not open file: {:?}", e);
                        }
                    };

                    return _ret_exit;
                }
            };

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
           
            let mut corpus_dir = self.output.clone();
            corpus_dir.push("corpus");
            // The execution estate
            let mut state = StdState::new(
                    // RNG
                    StdRand::with_seed(current_nanos()),
                    // Corpus that will be evolved, we keep it in memory for performance
                    InMemoryOnDiskCorpus::new(corpus_dir).expect("Shiet not corpus_gen"),
                    // Corpus in which we store solutions (crashes in this example),
                    // on disk so the user can get them after stopping the fuzzer
                    InMemoryOnDiskCorpus::with_meta_format(objective_dir.clone(), Some(OnDiskMetadataFormat::Json)).expect("Shiet not crashes"),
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
                HavocScheduledMutator::new(tuple_list!(I2SRandReplace::new()))
            );    

            let tracing = ShadowTracingStage::new();

            let calibration_feedback = MaxMapFeedback::new(&edges_observer);
            let mut stages = tuple_list!(
                CalibrationStage::new(&calibration_feedback),
                tracing,
                // colorization,
                SimpleConcolicMutationalStage::new(),
                i2s_mutator,
                havoc_mutator,
                // alfrq_mutator
            );            
            info!(self.flog, "Initializing monitor");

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

            let mut executor = ShadowExecutor::new(executor, tuple_list!(cmplog_observer, concolic_observer));

            if state.must_load_initial_inputs() {
                state
                    .load_initial_inputs(&mut fuzzer, &mut executor, &mut mgr, &corpus_dirs)
                    .unwrap_or_else(|_| {
                        println!("Failed to load initial corpus at {:?}", &corpus_dirs);
                        process::exit(0);
                    });
                error!(self.flog, "We imported {} inputs from disk.", state.corpus().count());
            }

            fuzzer
                .fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)
                .expect("Oh shit");               
            
            Ok(())
        };
        // Shared memort provider
        let shmem_provider = unix_shmem::UnixShMemProvider::new().expect("Failed to init shared memory");

        let monitor = MultiMonitor::new(|s| debug!(self.flog, "{s}"));

        let broker_port = 1337;

        match Launcher::builder()
            .shmem_provider(shmem_provider)
            .broker_port(broker_port)
            .configuration(EventConfig::from_build_id())
            .monitor(monitor)
            .run_client(&mut run_client)
            .cores(&cores)
            .build()
            .launch() {

            Ok(()) => (),

            Err(Error::ShuttingDown) => debug!(self.flog, "Fuzzing stopped by user. Good bye."),

            Err(err) => panic!("Failed to run launcher: {err:?}"),
        }
    }

    pub fn coverage_dump_uart(&self, corpus_dir_input: PathBuf, log_file: PathBuf) {
        info!(self.flog, "Dump U-BOOT UART coverage");

        let timeout = Duration::from_millis(500);
        let corpus_dir = corpus_dir_input.clone();
        // ----------------------------------------------------

        self.remove_old_output();

        // ----------------------------------------------------
        // Load the U-BOOT binary
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            env::var("KERNEL").expect("KERNEL env not set"),
            &mut elf_buffer,
        ).unwrap();

        // Set a breakpoint to memory bugs found with KAsan
        let libafl_fuzz_input_address = elf.resolve_symbol("LIBAFL_FUZZ_INPUT_INTERNAL", 0).expect("Symbol or env LIBAFL_FUZZ_INPUT_INTERNAL not found") as GuestPhysAddr;
        info!(self.flog, "libafl_fuzz_input_address @ {libafl_fuzz_input_address:#x}");

        let libafl_exit_ok_breakpoint = elf.resolve_symbol("libafl_exit_ok",0).expect("Symbol or env libafl_exit_ok not found") as GuestPhysAddr;
        info!(self.flog, "libafl_exit_ok_breakpoint @ {libafl_exit_ok_breakpoint:#x}");

        let cli_loop_breakpoint = elf.resolve_symbol("cli_loop",0,).expect("Symbol or env cli_loop not found") as GuestPhysAddr;
        info!(self.flog, "cli_loop @ {cli_loop_breakpoint:#x}");

        let kasan_bug_report_breakpoint = elf.resolve_symbol("kasan_bug_report_breakpoint",0).expect("Symbol or env kasan_bug_report not found") as GuestPhysAddr;
        info!(self.flog, "kasan_bug_report_breakpoint @ {kasan_bug_report_breakpoint:#x}");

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

        let mut edges_observer = create_edges_observer();
        // Modules to be laoded in the emulator
        let emulator_modules = tuple_list!(
            StdEdgeCoverageModule::builder().map_observer(edges_observer.as_mut()).build().expect("Could not create modules"),
            CallTracerModule::new(StdAddressFilter::default(), ())
        );
        let emu = create_emulator(emulator_modules).expect("Could not create emulator");

        let qemu = emu.qemu();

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
        // Remove now the breakpoint to avoid hitting in the next executions
        qemu.remove_breakpoint(cli_loop_breakpoint);

        qemu.set_breakpoint(kasan_bug_report_breakpoint);
        // qemu.set_breakpoint(bootbreakpointbreakpoint);
        qemu.set_breakpoint(libafl_exit_ok_breakpoint);

        let snap = qemu.create_fast_snapshot(true);

        // Save the snapshot
        qemu.save_snapshot("uboot_snapshot", true);
        
        let mut harness =
            |emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut StdState<_,_,_,_>, input: &BytesInput| {
            let qemu = emulator.qemu();
                // create a temp buffer with the input
            let mut new_byte_in = input.clone();

            let mut _ret_exit: ExitKind = ExitKind::Ok;
            // let mut log_message: LogMessage = LogMessage::default();
            // let current_testcase: Option<Testcase<BytesInput>> = match state.current_testcase()  {
            //     Ok(t) => {
            //         Some(t.to_owned())
            //     },
            //     Err(e) => {
            //         error!(self.flog, "error getting test case: {:?}", e);
            //         None
            //     }
            // };

            new_byte_in.extend([13].iter());
            let input_bytes = new_byte_in.target_bytes();
            let buf = input_bytes.as_slice();
            let mut _pc_reg: u64 = 0;

            debug!(self.flog, "Input buf: {:?}", String::from_utf8_lossy(buf));
            // let ftbfs = File::open(self.fit_image.clone()).unwrap();
            // let mut fit_image_buff: Vec<u8> = Vec::new();
            // let mut buf_reads = BufReader::new(ftbfs);
            // buf_reads.read_to_end(&mut fit_image_buff).unwrap();
            unsafe {
                match qemu.write_mem(libafl_fuzz_input_address, buf) {
                    Err(_e) => {
                        process::abort();
                    },
                    _ => {}
                };
                match qemu.run() {
                    Ok(QemuExitReason::Breakpoint(_b)) => {
                        warn!(self.flog, "Breakpoint hit: {:#x?}", _b); 
                    },
                    Ok(QemuExitReason::End(QemuShutdownCause::HostSignal(
                        Signal::SigInterrupt,
                    ))) => process::abort(),
                    Ok(QemuExitReason::Crash) => {
                        warn!(self.flog, "Crash crashed!");
                    },
                    Ok(QemuExitReason::SyncExit) => {
                        warn!(self.flog, "SyncExit crashed!");
                    },
                    Ok(QemuExitReason::Timeout) => {
                        warn!(self.flog, "Timeout crashed!");
                    },
                    Err(_e) => {
                        panic!("QEMU unexpected error: {:?}", _e);
                    },
                    _ => {
                        debug!(self.flog, "something not caught");
                    } 
                }
            
                debug!(self.flog, "Restoring snapshot...");
                qemu.restore_fast_snapshot(snap);
                debug!(self.flog, "Returning OK");
                ExitKind::Ok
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

    pub fn coverage_dump_fit(&self, corpus_dir_input: PathBuf, log_file: PathBuf) {
        info!(self.flog, "Dump U-BOOT FIT coverage");

        let timeout = Duration::from_millis(500);
        let corpus_dir = corpus_dir_input.clone();

        // ----------------------------------------------------
        // Load the U-BOOT binary
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            env::var("KERNEL").expect("KERNEL env not set"),
            &mut elf_buffer,
        ).unwrap();

        // --------------------------------------------------------------------------------------------------------
        // Setup breakpoints
        let do_bootm_breakpoint = elf.resolve_symbol("do_bootm",0).expect("Symbol or env do_bootm not found") as GuestPhysAddr;
        info!(self.flog, "do_bootm @ {do_bootm_breakpoint:#x}");
        
        let kasan_bug_report_breakpoint = elf.resolve_symbol("kasan_bug_report_breakpoint",0).expect("Symbol or env kasan_bug_report not found") as GuestPhysAddr;
        info!(self.flog, "kasan_bug_report_breakpoint @ {kasan_bug_report_breakpoint:#x}");

        let do_reset_breakpoint = elf.resolve_symbol("do_reset",0).expect("Symbol or env do_reset not found") as GuestPhysAddr;
        info!(self.flog, "do_reset @ {do_reset_breakpoint:#x}");

        let reset_cpu_breakpoint = elf.resolve_symbol("reset_cpu",0).expect("Symbol or env reset_cpu not found") as GuestPhysAddr;
        info!(self.flog, "reset_cpu @ {reset_cpu_breakpoint:#x}");

        let image_verified_breakpoint = elf.resolve_symbol("successful_image_verification_breakpoint",0).expect("Symbol or env image_verified_breakpoint not found") as GuestPhysAddr;
        info!(self.flog, "image_verified @ {image_verified_breakpoint:#x}");

        let bootm_disable_interrupts_breakpoint = elf.resolve_symbol("bootm_disable_interrupts",0).expect("Symbol or env bootm_disable_interrupts_breakpoint not found") as GuestPhysAddr;
        info!(self.flog, "do_bootm @ {bootm_disable_interrupts_breakpoint:#x}");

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

        qemu.set_breakpoint(do_bootm_breakpoint);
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
        // Remove now the breakpoint to avoid hitting in the next executions
        qemu.remove_breakpoint(do_bootm_breakpoint);

        info!(self.flog, "Loading FIT image to emulator");
        qemu.write_mem(BOOTM_FIT_IMAGE_ADDR, fit_image_buff.as_slice()).unwrap();
        let fit_image: FitImage = FitImage::new(fit_image_buff).unwrap();

        qemu.set_breakpoint(kasan_bug_report_breakpoint);
        qemu.set_breakpoint(reset_cpu_breakpoint);
        qemu.set_breakpoint(do_reset_breakpoint);
        qemu.set_breakpoint(image_verified_breakpoint);
        qemu.set_breakpoint(bootm_disable_interrupts_breakpoint);

        let snap = qemu.create_fast_snapshot(true);

        // Save the snapshot
        qemu.save_snapshot("uboot_snapshot", true);
        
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
                match qemu.run() {
                    Ok(QemuExitReason::Breakpoint(_b)) => {
                        warn!(self.flog, "Breakpoint hit: {:#x?}", _b); 
                    },
                    Ok(QemuExitReason::End(QemuShutdownCause::HostSignal(
                        Signal::SigInterrupt,
                    ))) => process::abort(),
                    Ok(QemuExitReason::Crash) => {
                        warn!(self.flog, "Crash crashed!");
                    },
                    Ok(QemuExitReason::SyncExit) => {
                        warn!(self.flog, "SyncExit crashed!");
                    },
                    Ok(QemuExitReason::Timeout) => {
                        warn!(self.flog, "Timeout crashed!");
                    },
                    Err(_e) => {
                        panic!("QEMU unexpected error: {:?}", _e);
                    },
                    _ => {
                        debug!(self.flog, "something not caught");
                    } 
                }
            
                debug!(self.flog, "Restoring snapshot...");
                qemu.restore_fast_snapshot(snap);
                debug!(self.flog, "Returning OK");
                ExitKind::Ok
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
    pub fn fuzz_fit_image(&self) {   
        info!(self.flog, "Fuzzing U-BOOT FIT"); 
        // ---------------------------------------------------------------
        let timeout = Duration::from_millis(1000);
        let corpus_dirs = PathBuf::from(self.input.clone());
        let mut crashes_dir = self.output.clone();
        crashes_dir.push("crashes");
        let objective_dir = PathBuf::from(crashes_dir);
        let cores = Cores::from_cmdline("1-2").unwrap();
        // ---------------------------------------------------------------

        self.remove_old_output();

        let corpus_files = corpus_dirs
            .read_dir()
            .expect("Failed to read corpus dir")
            .collect::<Result<Vec<DirEntry>, io::Error>>()
            .expect("Failed to read dir entry");

        let num_files = corpus_files.len();
        let num_cores = cores.ids.len();
        let files_per_core = (num_files as f64 / num_cores as f64).ceil() as usize;

        info!(self.flog, "corpus_dirs: {:?}", corpus_dirs); 
        info!(self.flog, "objective_dir: {:?}", objective_dir);
        info!(self.flog, "MAX_INPUT_SIZE: {:?}", MAX_INPUT_SIZE);

        // ----------------------------------------------------
        // Load the U-BOOT binary
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            env::var("KERNEL").expect("KERNEL env not set"),
            &mut elf_buffer,
        ).unwrap();

        // --------------------------------------------------------------------------------------------------------
        // Setup breakpoints
        let do_bootm_breakpoint = elf.resolve_symbol("do_bootm",0).expect("Symbol or env do_bootm not found") as GuestPhysAddr;
        info!(self.flog, "do_bootm @ {do_bootm_breakpoint:#x}");
        
        let kasan_bug_report_breakpoint = elf.resolve_symbol("kasan_bug_report_breakpoint",0).expect("Symbol or env kasan_bug_report not found") as GuestPhysAddr;
        info!(self.flog, "kasan_bug_report_breakpoint @ {kasan_bug_report_breakpoint:#x}");

        let do_reset_breakpoint = elf.resolve_symbol("do_reset",0).expect("Symbol or env do_reset not found") as GuestPhysAddr;
        info!(self.flog, "do_reset @ {do_reset_breakpoint:#x}");

        let reset_cpu_breakpoint = elf.resolve_symbol("reset_cpu",0).expect("Symbol or env reset_cpu not found") as GuestPhysAddr;
        info!(self.flog, "reset_cpu @ {reset_cpu_breakpoint:#x}");

        let image_verified_breakpoint = elf.resolve_symbol("successful_image_verification_breakpoint",0).expect("Symbol or env image_verified_breakpoint not found") as GuestPhysAddr;
        info!(self.flog, "image_verified @ {image_verified_breakpoint:#x}");

        let bootm_disable_interrupts_breakpoint = elf.resolve_symbol("bootm_disable_interrupts",0).expect("Symbol or env bootm_disable_interrupts_breakpoint not found") as GuestPhysAddr;
        info!(self.flog, "do_bootm @ {bootm_disable_interrupts_breakpoint:#x}");
        // --------------------------------------------------------------------------------------------------------
        let start_time = Instant::now();
        // Create the execution client
        let mut run_client = |_: Option<_>, mut mgr: LlmpRestartingEventManager<_, _, _, _, _>, _client_description: libafl::events::ClientDescription| {
            // Observes the code block limits of the current fuzzing state. The more code blocks are run the more
            // edges have been observed
            let mut edges_observer = unsafe {
                HitcountsMapObserver::new(VariableMapObserver::from_mut_slice(
                    "edges",
                    OwnedMutSlice::from_raw_parts_mut(edges_map_mut_ptr(), EDGES_MAP_DEFAULT_SIZE),
                    &raw mut MAX_EDGES_FOUND,
                ))
                .track_indices()
            };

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
            // Set the breakpoint and immidiatelly run the first execution
            qemu.set_breakpoint(do_bootm_breakpoint);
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
            // Remove now the breakpoint to avoid hitting in the next executions
            qemu.remove_breakpoint(do_bootm_breakpoint);

            // -----------------------------------------------------------------------------------------
            // Load the image in the emulator memory
            let ftbfs = File::open(self.fit_image.clone()).unwrap();
            let mut fit_image_buff: Vec<u8> = Vec::new();
            let mut buf_reads = BufReader::new(ftbfs);
            buf_reads.read_to_end(&mut fit_image_buff).unwrap();

            info!(self.flog, "Loading FIT image to emulator");
            qemu.write_mem(BOOTM_FIT_IMAGE_ADDR, fit_image_buff.as_slice()).unwrap();
            info!(self.flog, "Loading FIT image node offsets");
            let fit_image: FitImage = FitImage::new(fit_image_buff).unwrap();
            // -----------------------------------------------------------------------------------------

            // Set the rest of the breakpoints that will catch potential crashes
            // qemu.set_breakpoint(ret_addr);
            qemu.set_breakpoint(kasan_bug_report_breakpoint);
            qemu.set_breakpoint(reset_cpu_breakpoint);
            qemu.set_breakpoint(do_reset_breakpoint);
            qemu.set_breakpoint(image_verified_breakpoint);
            qemu.set_breakpoint(bootm_disable_interrupts_breakpoint);

            let mut counter = 0;
            let snap = qemu.create_fast_snapshot(true);

            // Save the snapshot
            qemu.save_snapshot("uboot_snapshot", true);
            let mut harness =
                |emulator: &mut Emulator<_, _, _, _, _, _, _>, state: &mut StdState<_,_,_,_>, input: &BytesInput| {
                let qemu = emulator.qemu();
                let new_byte_in = input.clone();

                let target = new_byte_in.target_bytes();
                let buf = target.as_slice();

                let mut log_message: LogMessage = LogMessage::default();
                let mut breakpoint_hit = false;

                let mut ret: ExitKind = ExitKind::Ok;
                let current_testcase: Option<Testcase<BytesInput>> = match state.current_testcase()  {
                    Ok(t) => {
                        Some(t.to_owned())
                    },
                    Err(e) => {
                        error!(self.flog, "error getting test case: {:?}", e);
                        None
                    }
                };                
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

                debug!(self.flog, "input buf: {:?}", String::from_utf8_lossy(buf));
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
                    match qemu.run() {
                        Ok(QemuExitReason::Breakpoint(_b)) => {
                            warn!(self.flog, "Breakpoint hit: {:?}", _b); 
                            log_message.breakpoint = _b;
                            breakpoint_hit = true;
                        },
                        Ok(QemuExitReason::End(QemuShutdownCause::HostSignal(
                            Signal::SigInterrupt,
                        ))) => process::abort(),
                        Ok(QemuExitReason::Crash) => {
                            warn!(self.flog, "Crash crashed!");
                            log_message.exit_reason = Some("QemuExitReason::Crash".to_string());
                            ret = ExitKind::Ok;
                        },
                        Ok(QemuExitReason::SyncExit) => {
                            warn!(self.flog, "SyncExit crashed!");
                            log_message.exit_reason = Some("QemuExitReason::SyncExit".to_string());
                            ret = ExitKind::Ok;
                        },
                        Ok(QemuExitReason::Timeout) => {
                            warn!(self.flog, "Timeout crashed!");
                            log_message.exit_reason = Some("QemuExitReason::Timeout".to_string());
                            ret = ExitKind::Ok;
                        },
                        Err(_e) => {
                            log_message.exit_reason = Some(format!("{:?}", _e).to_string());
                            panic!("QEMU unexpected error: {:?}", _e);
                        },
                        _ => {
                            log_message.exit_reason = Some("UNKNOWN".to_string());
                            debug!(self.flog, "something not caught");
                            ret = ExitKind::Ok;
                        } 
                    }
                    debug!(self.flog, "cpu nums: {:?}", qemu.num_cpus());
                    let mut _pc_reg: u64 = 0;

                    let mut pcs = (0..qemu.num_cpus())
                        .map(|i| qemu.cpu_from_index(i).unwrap())
                        .map(|cpu| -> Result<u64, QemuRWError> { 
                            debug!(self.flog, "core: {:?}", cpu.index());
                            cpu.read_reg(Regs::Pc)
                        });

                    // If breakpoint was hit let's find which was this breakpoint
                    if breakpoint_hit {     
                        ret = match pcs
                            .find(|pc| {
                                debug!(self.flog, "program counter: {:#x}", pc.clone().unwrap());
                                if kasan_bug_report_breakpoint == pc.clone().unwrap() {
                                    log_message.breakpoint_name = Some("kasan_bug_report_breakpoint".to_string());
                                    true
                                } else if bootm_disable_interrupts_breakpoint == pc.clone().unwrap() {
                                    log_message.breakpoint_name = Some("bootm_disable_interrupts_breakpoint".to_string());
                                    true
                                } else if reset_cpu_breakpoint == pc.clone().unwrap() {
                                    log_message.breakpoint_name = Some("reset_cpu_breakpoint".to_string());
                                    true
                                } else if do_reset_breakpoint == pc.clone().unwrap() {
                                    log_message.breakpoint_name = Some("do_reset_breakpoint".to_string());
                                    true
                                } else if image_verified_breakpoint == pc.clone().unwrap() {
                                    log_message.breakpoint_name = Some("image_verified_breakpoint".to_string());
                                    true
                                } 
                                else {
                                    false 
                                }
                            })
                        {
                            Some(_addr) => {
                                let addr = _addr.unwrap(); 
                                
                                if addr == kasan_bug_report_breakpoint {
                                    ExitKind::Crash
                                } else if addr == reset_cpu_breakpoint {
                                    ExitKind::Ok
                                } else if addr == bootm_disable_interrupts_breakpoint {
                                    ExitKind::Ok
                                } else if addr == do_reset_breakpoint {
                                    ExitKind::Ok
                                } else if addr == image_verified_breakpoint {
                                    ExitKind::Ok
                                } 
                                else {
                                    debug!(self.flog, "No breakpoint was hit");
                                    ExitKind::Ok
                                }
                            },
                            None => {
                                debug!(self.flog, "None of the set breakpoints was hit. Exit ok");
                                ExitKind::Ok
                            },
                        };
                    }
                    debug!(self.flog, "restoring snapshot...");
                    _pc_reg = qemu.read_reg(Regs::Pc).unwrap();
                    qemu.restore_fast_snapshot(snap);
                    

                    debug!(self.flog, "result: {:?}", ret);

                    // Write a single line of the events taht took place in the current executioin to the file testcase_to_offsets.txt
                    // TODO: make the file name dynamic, specified by the user
                    let test_campaign_log: PathBuf = [self.output.clone(), PathBuf::from(TEST_CASES_LOG)].iter().collect();
                    match fs::OpenOptions::new().create(true).append(true).open(test_campaign_log) {
                        Ok(mut f) => {
                            match current_testcase {
                                Some(_) => {
                                    match state.current_corpus_id() {
                                        Ok(_) => {
                                            let elapsed_time = start_time.elapsed();
                                            let input_hash = generic_hash_std(input);
                                            log_message.pc = _pc_reg;
                                            log_message.result = ret;
                                            log_message.elapsed_time = Some(elapsed_time);
                                            log_message.input_hash = input_hash;

                                            let mut log_json_string = serde_json::to_string(&log_message).unwrap();
                                            log_json_string.push('\n');

                                            match f.write(log_json_string.as_bytes()) {
                                                Ok(r) => {
                                                    debug!(self.flog, "new interesting test case saved. Saved {} bytes", r);
                                                },
                                                Err(r) => {
                                                    error!(self.flog, "error saving input offset to file: {:?}", r);
                                                }
                                            }
                                        },
                                        Err(e) => {
                                            error!(self.flog, "error current corpus: {:?}", e);
                                        }
                                    }
                                },
                                None => {
                                    error!(self.flog, "there is no current testcase");
                                }
                            }
                        },
                        Err(e) => {
                            error!(self.flog, "could not open file: {:?}", e);
                        }
                    };
                    counter = counter + 1;
                    ret
                }
            };

            let core_id = _client_description.core_id();
            let core_idx = cores
                .position(core_id)
                .expect("Failed to get core index");

            let files: Vec<PathBuf> = corpus_files
                .iter()
                .skip(files_per_core * core_idx)
                .take(files_per_core)
                .map(|x| x.path())
                .collect::<Vec<PathBuf>>();

            if files.is_empty() {
                mgr.send_exiting().unwrap();
                Err(Error::ShuttingDown)?
            }

            let mut corpus_dir = self.output.clone();
            corpus_dir.push("corpus");
            // If not restarting, create a State from scratch
            let mut state = StdState::new(
                    // RNG
                    StdRand::with_seed(current_nanos()),
                    // Corpus that will be evolved, we keep it in memory for performance
                    InMemoryOnDiskCorpus::new(corpus_dir).expect("Shiet not corpus_gen"),
                    // Corpus in which we store solutions (crashes in this example),
                    // on disk so the user can get them after stopping the fuzzer
                    InMemoryOnDiskCorpus::with_meta_format(objective_dir.clone(), Some(OnDiskMetadataFormat::Json)).expect("Shiet not crashes"),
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
            let havoc_mutator = StdMutationalStage::new(HavocScheduledMutator::new(havoc_mutations()));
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
                tuple_list!(cmplog_observer, concolic_observer));


            if state.must_load_initial_inputs() {
                state
                    .load_initial_inputs(&mut fuzzer, &mut executor, &mut mgr, &files)
                    .unwrap_or_else(|_| {
                        debug!(self.flog, "Failed to load initial corpus at {:?}", &files);
                        process::abort();
                    });
                debug!(self.flog, "We imported {} inputs from disk.", state.corpus().count());
            }

            fuzzer
                .fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)
                .expect("Oh shit");
            Ok(())

        };
        let shmem_provider = UnixShMemProvider::new().expect("Failed to init shared memory");

        let monitor = MultiMonitor::new(|s| debug!(self.flog, "{s}"));

        let broker_port = 1337;

        match Launcher::builder()
            .shmem_provider(shmem_provider)
            .broker_port(broker_port)
            .configuration(EventConfig::from_build_id())
            .monitor(monitor)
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


    pub fn evaluate_fit_input(&self, offset: usize) {
        let timeout = Duration::from_millis(1000);
        let input_to_evaluate = PathBuf::from(self.input_to_evaluate.clone());
        // ----------------------------------------------------
        // Load the U-BOOT binary
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(
            env::var("KERNEL").expect("KERNEL env not set"),
            &mut elf_buffer,
        ).unwrap();
        // --------------------------------------------------------------------------------------------------------
        // Setup breakpoints
        let do_bootm_breakpoint = elf.resolve_symbol("do_bootm",0).expect("Symbol or env do_bootm not found") as GuestPhysAddr;
        info!(self.flog, "do_bootm @ {do_bootm_breakpoint:#x}");
        
        let kasan_bug_report_breakpoint = elf.resolve_symbol("kasan_bug_report_breakpoint",0).expect("Symbol or env kasan_bug_report not found") as GuestPhysAddr;
        info!(self.flog, "kasan_bug_report_breakpoint @ {kasan_bug_report_breakpoint:#x}");

        let do_reset_breakpoint = elf.resolve_symbol("do_reset",0).expect("Symbol or env do_reset not found") as GuestPhysAddr;
        info!(self.flog, "do_reset @ {do_reset_breakpoint:#x}");

        let reset_cpu_breakpoint = elf.resolve_symbol("reset_cpu",0).expect("Symbol or env reset_cpu not found") as GuestPhysAddr;
        info!(self.flog, "reset_cpu @ {reset_cpu_breakpoint:#x}");

        let image_verified_breakpoint = elf.resolve_symbol("successful_image_verification_breakpoint",0).expect("Symbol or env image_verified_breakpoint not found") as GuestPhysAddr;
        info!(self.flog, "image_verified @ {image_verified_breakpoint:#x}");

        let cli_loop_breakpoint = elf.resolve_symbol("cli_loop",0).expect("Symbol or env cli_loop_breakpoint not found") as GuestPhysAddr;
        info!(self.flog, "cli_loop @ {cli_loop_breakpoint:#x}");

        let bootm_disable_interrupts_breakpoint = elf.resolve_symbol("bootm_disable_interrupts",0).expect("Symbol or env bootm_disable_interrupts_breakpoint not found") as GuestPhysAddr;
        info!(self.flog, "bootm_disable_interrupts @ {bootm_disable_interrupts_breakpoint:#x}");
        // --------------------------------------------------------------------------------------------------------
        let mut emu_edges_observer = create_edges_observer();
        // Modules to be laoded in the emulator
        let emulator_modules = tuple_list!(
            StdEdgeCoverageModule::builder().map_observer(emu_edges_observer.as_mut()).build().expect("Could not create modules"),
            CmpLogModule::default(),
        );
        let emu = create_emulator(emulator_modules).expect("Could not create emulator");
        let qemu = emu.qemu();
        qemu.set_breakpoint(do_bootm_breakpoint);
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
        // Remove now the breakpoint to avoid hitting in the next executions
        qemu.remove_breakpoint(do_bootm_breakpoint);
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

        // Set the rest of the breakpoints that will catch potential crashes
        // qemu.set_breakpoint(ret_addr);
        qemu.set_breakpoint(kasan_bug_report_breakpoint);
        qemu.set_breakpoint(reset_cpu_breakpoint);
        qemu.set_breakpoint(do_reset_breakpoint);
        qemu.set_breakpoint(image_verified_breakpoint);
        qemu.set_breakpoint(bootm_disable_interrupts_breakpoint);
        qemu.set_breakpoint(cli_loop_breakpoint);
        let mut harness =
            |emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut StdState<_,_,_,_>, input: &BytesInput| {
            let qemu = emulator.qemu();
            let new_byte_in = input.clone();
            let mut _ret_exit: ExitKind = ExitKind::Ok;
            let target = new_byte_in.target_bytes();
            let buf = target.as_slice();
            unsafe {
                match qemu.write_mem(BOOTM_FIT_IMAGE_ADDR + (offset as u64), buf) {
                    Err(_e) => {
                        process::abort();
                    },
                    _ => {}
                };
                match qemu.run() {
                    Ok(QemuExitReason::Breakpoint(_b)) => {
                        warn!(self.flog, "Breakpoint hit: {:?}", _b); 
                        if kasan_bug_report_breakpoint == _b {
                            _ret_exit = ExitKind::Crash;
                        } else if image_verified_breakpoint == _b {
                            _ret_exit = ExitKind::Ok;
                        } else {
                            _ret_exit = ExitKind::Ok;
                        }
                    },
                    Ok(QemuExitReason::End(QemuShutdownCause::HostSignal(
                        Signal::SigInterrupt,
                    ))) => process::abort(),
                    Ok(QemuExitReason::Crash) => {
                        _ret_exit = ExitKind::Ok;
                    },
                    Ok(QemuExitReason::SyncExit) => {
                        _ret_exit = ExitKind::Ok;
                    },
                    Ok(QemuExitReason::Timeout) => {
                        _ret_exit = ExitKind::Ok;
                    },
                    Err(_e) => {
                        panic!("QEMU unexpected error: {:?}", _e);
                    },
                    _ => {
                        _ret_exit = ExitKind::Ok;
                    } 
                }

            }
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
