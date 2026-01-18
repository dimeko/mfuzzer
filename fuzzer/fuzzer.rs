use fast_rands::{Rand, RomuDuoJrRand};
use libafl::corpus::ondisk::OnDiskMetadataFormat;
use libafl::feedbacks::DiffExitKindFeedback;
use libafl::observers::ExplicitTracking;
use serde_json;
use libafl::{Evaluator, HasMetadata};
use shmem_providers::UnixShMemProvider;
use shmem_providers::{ShMem};
use slog::Logger;
use std::path::PathBuf;
use std::fs::{self, DirEntry, File};
use slog::{warn};
use serde::{Serialize, Deserialize};
use std::time::Instant;

use libafl::corpus::{HasCurrentCorpusId, InMemoryCorpus, Testcase};
use libafl::events::{EventConfig, Launcher, LlmpRestartingEventManager, NopEventManager, SendExiting, SimpleEventManager};
use libafl::monitors::{MultiMonitor, SimpleMonitor};
use libafl_bolts::core_affinity::Cores;
use std::io::{BufReader, Read, Write};
use std::{env};
use core::time::Duration;
use libafl::executors::{ShadowExecutor};
// use libafl::mutators::{HavocScheduledMutator, I2SRandReplaceBinonly};
use libafl::mutators::{HavocScheduledMutator, I2SRandReplace};
use libafl_targets::sancov_pcguard_dump_cov::{
    pcguard_enable_coverage_collection, CoverageDumpHook,
};

use libafl::stages::{ReplayRestarterMetadata, ReplayStage, ShadowTracingStage, SimpleConcolicMutationalStage, Stage};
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

use libafl_qemu::modules::utils::filters::{HasAddressFilterTuple};
use libafl_qemu::modules::{CmpLogModule};
use libafl_qemu::{
    ArchExtras, GuestAddr, GuestReg, QemuExitReason, QemuRWError, QemuShutdownCause, Regs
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

use libafl_targets::{MAX_EDGES_FOUND};

use crate::fit_parser::FitImage;

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct FitImageInputOffsetMeta {
    offset: usize,
}
libafl_bolts::impl_serdeany!(FitImageInputOffsetMeta);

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

fn format_execution_output_message(inhash: String, inoff: &str, execution_msg: String) -> String {
    format!("{}: {:?}, {:?}\n",
        inhash,
        inoff,
        execution_msg
    )
}

/// MFuzzer is the main fuzzer that bootstraps, configres and runs the fzz tests
pub struct MFuzzer {
    _slog: Logger,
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
            _slog: sl,
            flog: fl,
            input,
            output,
            fit_image,
            input_to_evaluate: PathBuf::new(),
        }
    }

    pub fn new_uart_fuzzer(sl: Logger, fl: Logger, output: PathBuf, input: PathBuf) -> MFuzzer {
        Self {
            _slog: sl,
            flog: fl,
            input,
            output,
            fit_image: PathBuf::new(),
            input_to_evaluate: PathBuf::new(),
        }
    }

    pub fn new_evaluate_uart_input(sl: Logger, fl: Logger, input_to_evaluate: PathBuf) -> MFuzzer {
        Self {
            _slog: sl,
            flog: fl,
            input: PathBuf::new(),
            output: PathBuf::new(),
            fit_image: PathBuf::new(),
            input_to_evaluate,
        }
    }

    pub fn new_evaluate_fit_input(sl: Logger, fl: Logger, input_to_evaluate: PathBuf, fit_image: PathBuf) -> MFuzzer {
        Self {
            _slog: sl,
            flog: fl,
            input: PathBuf::new(),
            output: PathBuf::new(),
            fit_image,
            input_to_evaluate,
        }
    }

    pub fn new_coverage_dump(sl: Logger, fl: Logger, fit_image: PathBuf) -> MFuzzer {
        Self {
            _slog: sl,
            flog: fl,
            input: PathBuf::new(),
            output: PathBuf::new(),
            fit_image,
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

        // let edges_json = serde_json::to_string(edges_observer.as_ref()).unwrap();
        // println!("Edges Map: {:?}", edges_json);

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
        // emu.modules().edges(generation_hook, execution_hook)
        // let edge_cov_var = StdEdgeCoverageFullModuleBuilder::default();
        // edge_cov_var.hitcounts(true);
        let edges_obs = HitcountsMapObserver::new(unsafe { std_edges_map_observer("edges") }).track_indices();

        let edges_json = serde_json::to_string(&edges_obs).unwrap();
        println!("edges_json: {:?}", edges_json);
    }

    pub fn evaluate_fit_input(&self, offset: usize) {
        println!("offset: {:?}", offset);
        return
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
        let cores = Cores::from_cmdline("1").unwrap();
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

        // let bootbreakpointbreakpoint = elf.resolve_symbol(&env::var("bootbreakpoint").unwrap(),0).expect("Symbol or env bootbreakpoint not found") as GuestPhysAddr;
        // info!(self.flog, "bootbreakpointbreakpoint @ {bootbreakpointbreakpoint:#x}");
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
                let mut execution_output_message = String::new();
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
                                execution_output_message.push_str(" -> panic ");
                                process::abort();
                            },
                            _ => {}
                        };
                    match qemu.run() {
                        Ok(QemuExitReason::Breakpoint(_breakpoint)) => {
                            warn!(self.flog, "Breakpoint hit: {:?}", _breakpoint); 
                            execution_output_message.push_str(format!(" -> breakpoint address {:>10?}", _breakpoint).as_str());
                            if kasan_bug_report_breakpoint == _breakpoint {
                                execution_output_message.push_str(format!(" -> kasan_bug_report_breakpoint crash").as_str());
                                _ret_exit = ExitKind::Crash;
                            // } else if bootbreakpointbreakpoint == _breakpoint {
                            //     execution_output_message.push_str(format!(" -> bootbreakpointbreakpoint crash").as_str());
                            //     _ret_exit = ExitKind::Crash;
                            } else if libafl_exit_ok_breakpoint == _breakpoint {
                                execution_output_message.push_str(format!(" -> libafl_exit_ok_breakpoint ok").as_str());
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
                            execution_output_message.push_str(" -> crash ");
                            _ret_exit = ExitKind::Crash;
                        },
                        Ok(QemuExitReason::SyncExit) => {
                            warn!(self.flog, "SyncExit crashed!");
                            execution_output_message.push_str(" -> sync_exit ");
                            _ret_exit = ExitKind::Ok;
                        },
                        Ok(QemuExitReason::Timeout) => {
                            warn!(self.flog, "Timeout crashed!");
                            execution_output_message.push_str(" -> timeout ");
                            _ret_exit = ExitKind::Ok;
                        },
                        Err(_e) => {
                            execution_output_message.push_str(" -> panic ");
                            // panic!("QEMU unexpected error: {:?}", _e);
                            _ret_exit = ExitKind::Ok;
                        },
                        _ => {
                            execution_output_message.push_str(" -> not caught ");
                            debug!(self.flog, "something not caught");
                            _ret_exit = ExitKind::Ok;
                        } 
                    };
                    debug!(self.flog, "restoring snapshot...");
                    _pc_reg = qemu.read_reg(Regs::Pc).unwrap();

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
                                            execution_output_message.push_str(format!(" -> PC {:#x}", _pc_reg).as_str());
                                            execution_output_message.push_str(format!(" -> result {:?}", _ret_exit).as_str());
                                            execution_output_message.push_str(format!(" -> corpus {}", counter).as_str());
                                            execution_output_message.push_str(format!(" -> elapsed time {:?}", elapsed_time).as_str());
                                            
                                            // if _ret_exit == ExitKind::Crash {
                                                debug!(self.flog, "metadata file name: {:#x}", input_hash);
                                                let final_dbg_string = format_execution_output_message(
                                                    format!("{:#x}",input_hash),
                                                    format!("{:?}", "--").as_str(),
                                                    execution_output_message
                                                );
                                                match f.write(final_dbg_string.as_bytes()) {
                                                    Ok(r) => {
                                                        debug!(self.flog, "new interesting test case saved. Saved {} bytes", r);
                                                    },
                                                    Err(r) => {
                                                        error!(self.flog, "error saving input offset to file: {:?}", r);
                                                    }
                                                }
                                            // }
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

    pub fn coverage_dump_fit(&self, corpus_dir_input: PathBuf) {
        info!(self.flog, "Dump U-BOOT FIT coverage");

        let timeout = Duration::from_millis(1000);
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

        let mut state = StdState::new(
            StdRand::new(),
            InMemoryCorpus::new(),
            InMemoryCorpus::new(),
            &mut feedback,
            &mut objective,
        )
        .unwrap();

        let paths = fs::read_dir(&corpus_dir).unwrap();

        for path in paths {
            match path {
                Ok(_f) => {
                    
                    let dir_entry_path = _f.path();
                    if dir_entry_path.is_file() {
                        if !dir_entry_path.starts_with(".") && !dir_entry_path.ends_with("metadata"){
                            let mut file = File::open(&dir_entry_path).expect("No file found");
                            let mut buffer = vec![];
                            file.read_to_end(&mut buffer).expect("Buffer overflow");
                            let input = BytesInput::new(buffer);
                            let mut testcase: Testcase<libafl::inputs::ValueInput<Vec<u8>>> = Testcase::new(input);
                            let filename = dir_entry_path.to_str().unwrap();
                            *testcase.filename_mut() = Some(filename.to_string());
                            state.corpus_mut().add(testcase).unwrap();
                        }
                    }

                    state.add_metadata(ReplayRestarterMetadata::new());
                    let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), feedback, objective);
                    
                    // Load the image in the emulator memory
                    let ftbfs = File::open(self.fit_image.clone()).unwrap();
                    let mut fit_image_buff: Vec<u8> = Vec::new();
                    let mut buf_reads = BufReader::new(ftbfs);
                    buf_reads.read_to_end(&mut fit_image_buff).unwrap();

                    let emulator_modules = ();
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
                    info!(self.flog, "Loading FIT image node offsets");
                    let fit_image: FitImage = FitImage::new(fit_image_buff).unwrap();

                    // Set the rest of the breakpoints that will catch potential crashes
                    let pc: GuestReg = qemu.read_reg(Regs::Pc).unwrap();
                    info!(self.flog, "Break at {pc:#x}");
                    let ret_addr: GuestAddr = qemu.read_return_address().unwrap();
                    info!(self.flog, "Return address = {ret_addr:#x}");

                    // qemu.set_breakpoint(ret_addr);
                    qemu.set_breakpoint(kasan_bug_report_breakpoint);
                    qemu.set_breakpoint(reset_cpu_breakpoint);
                    qemu.set_breakpoint(do_reset_breakpoint);
                    qemu.set_breakpoint(image_verified_breakpoint);
                    qemu.set_breakpoint(bootm_disable_interrupts_breakpoint);

                    // let snap = qemu.create_fast_snapshot(true);

                    // // Save the snapshot
                    // qemu.save_snapshot("uboot_snapshot", true);
                    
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
                        
                            // debug!(self.flog, "restoring snapshot...");
                            // qemu.restore_fast_snapshot(snap);
                            return ExitKind::Ok;
                        }
                    };
                    let mut mgr = NopEventManager::new();
                    let mut executor = QemuExecutor::new(
                        emu,
                        &mut harness,
                        (),
                        &mut fuzzer,
                        &mut state,
                        &mut mgr,
                        timeout,
                    )
                    .expect("Failed to create QemuExecutor");
                    executor.break_on_timeout();
                    let mut executor = ShadowExecutor::new(executor,());
                    let _f = fs::create_dir("./dump_coverage_dir").unwrap();
                    let _dump_coverage_dir = Some(PathBuf::from("./dump_coverage_dir"));

                    let mut stage = ReplayStage::with_hook(CoverageDumpHook::new(_dump_coverage_dir));
                    stage
                        .perform(&mut fuzzer, &mut executor, &mut state, &mut mgr)
                        .unwrap();
                },
                Err(_e) =>{
                    error!(self.flog, "Could not parse directory: {:?}", corpus_dir);
                    return
                }
            }
        }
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
        let cores = Cores::from_cmdline("1").unwrap();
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

        // let bootbreakpointbreakpoint = elf
        //     .resolve_symbol(
        //         &env::var("bootbreakpoint").unwrap_or_else(|_| "bootbreakpoint".to_owned()),
        //         0,
        //     )
        //     .expect("Symbol or env bootbreakpointbreakpoint not found") as GuestPhysAddr;
        // info!(self.flog, "bootbreakpointbreakpoint @ {bootbreakpointbreakpoint:#x}");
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
            let pc: GuestReg = qemu.read_reg(Regs::Pc).unwrap();
            info!(self.flog, "Break at {pc:#x}");
            let ret_addr: GuestAddr = qemu.read_return_address().unwrap();
            info!(self.flog, "Return address = {ret_addr:#x}");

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

                let mut execution_output_message = String::new();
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
                let input_hash = generic_hash_std(input);
                
                let fit_offset = match state.metadata_map().get::<FitImageInputOffsetMeta>() {
                    Some(_o) => {
                        execution_output_message.push_str(format!(" -> found offset {:>10?}", _o.offset).as_str());
                        _o.offset
                    },
                    None => {
                        let mut rand_instance: RomuDuoJrRand = *state.rand_mut();
                        let random_offset = rand_instance.choose(fit_image.get_offs()).unwrap();

                        let _meta = state.add_metadata(FitImageInputOffsetMeta {
                            offset:random_offset
                        });
                        execution_output_message.push_str(format!(" -> generated offset {:>10?}", random_offset).as_str());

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
                            execution_output_message.push_str(" -> panic ");
                            process::abort();
                        },
                        _ => {}
                    };
                    match qemu.run() {
                        Ok(QemuExitReason::Breakpoint(_b)) => {
                            warn!(self.flog, "Breakpoint hit: {:?}", _b); 
                            execution_output_message.push_str(format!(" -> Breakpoint hit: {:#x}", _b).as_str());
                            breakpoint_hit = true;
                        },
                        Ok(QemuExitReason::End(QemuShutdownCause::HostSignal(
                            Signal::SigInterrupt,
                        ))) => process::abort(),
                        Ok(QemuExitReason::Crash) => {
                            warn!(self.flog, "Crash crashed!");
                            execution_output_message.push_str(" -> crash ");
                            ret = ExitKind::Ok;
                        },
                        Ok(QemuExitReason::SyncExit) => {
                            warn!(self.flog, "SyncExit crashed!");
                            execution_output_message.push_str(" -> sync_exit ");
                            ret = ExitKind::Ok;
                        },
                        Ok(QemuExitReason::Timeout) => {
                            warn!(self.flog, "Timeout crashed!");
                            execution_output_message.push_str(" -> timeout ");
                            ret = ExitKind::Ok;
                        },
                        Err(_e) => {
                            execution_output_message.push_str(" -> panic ");
                            panic!("QEMU unexpected error: {:?}", _e);
                        },
                        _ => {
                            execution_output_message.push_str(" -> not caught ");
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
                                    warn!(self.flog, "kasan_bug_report_bp, input {}", input_hash);
                                    execution_output_message.push_str(format!(" -> kasan_bug_report_bp: {:#x}", kasan_bug_report_breakpoint).as_str());
                                    true
                                } else if bootm_disable_interrupts_breakpoint == pc.clone().unwrap() {
                                    execution_output_message.push_str(format!(" -> bootm_disable_interrupts_breakpoint: {:#x}", bootm_disable_interrupts_breakpoint).as_str());
                                    true
                                } else if reset_cpu_breakpoint == pc.clone().unwrap() {
                                    warn!(self.flog, "reset_cpu_breakpoint, input {}", input_hash);
                                    execution_output_message.push_str(format!(" -> reset_cpu_breakpoint: {:#x}", reset_cpu_breakpoint).as_str());
                                    true
                                } else if ret_addr == pc.clone().unwrap() {
                                    warn!(self.flog, "ret_addr, input {}", input_hash);
                                    execution_output_message.push_str(format!(" -> ret_addr: {:#x}", ret_addr).as_str());
                                    true
                                } else if do_reset_breakpoint == pc.clone().unwrap() {
                                    warn!(self.flog, "do_reset_breakpoint, input {}", input_hash);
                                    execution_output_message.push_str(format!(" -> do_reset_breakpoint: {:#x}", do_reset_breakpoint).as_str());
                                    true
                                } else if image_verified_breakpoint == pc.clone().unwrap() {
                                    warn!(self.flog, "image_verified_breakpoint, input {}", input_hash);
                                    execution_output_message.push_str(format!(" -> image_verified_breakpoint: {:#x}", image_verified_breakpoint).as_str());
                                    true
                                } 
                                // else if bootbreakpointbreakpoint == pc.clone().unwrap() {
                                //     warn!(self.flog, "bootbreakpointbreakpoint, input {}", input_hash);
                                //     execution_output_message.push_str(format!(" -> bootbreakpointbreakpoint: {:#x}", bootbreakpointbreakpoint).as_str());
                                //     true
                                // } 
                                else {
                                    false 
                                }
                            })
                        {
                            Some(_addr) => {
                                let addr = _addr.unwrap(); 
                                
                                if addr == kasan_bug_report_breakpoint {
                                    warn!(self.flog, "Memory corruption bug found: {:#x}", addr);
                                    warn!(self.flog, "Memory corruption bug found: {:#x} and input {}", addr, input_hash);
                                    execution_output_message.push_str(" -> memory corruption bug ");
                                    ExitKind::Crash
                                } else if addr == reset_cpu_breakpoint {
                                    debug!(self.flog, "Reached until reset_cpu return: {:#x}", addr);
                                    warn!(self.flog, "Reached until reset_cpu return: {:#x} and input {}", addr, input_hash);
                                    execution_output_message.push_str(" -> memory reset_cpu ");
                                    ExitKind::Ok
                                } else if addr == bootm_disable_interrupts_breakpoint {
                                    debug!(self.flog, "Reached until bootm_disable_interrupts_breakpoint return: {:#x}", addr);
                                    execution_output_message.push_str(" -> memory bootm_disable_interrupts_breakpoint return ");
                                    ExitKind::Ok
                                } else if addr == ret_addr {
                                    debug!(self.flog, "Reached until bootm return: {:#x}", addr);
                                    execution_output_message.push_str(" -> memory bootm return ");
                                    ExitKind::Ok
                                } else if addr == do_reset_breakpoint {
                                    debug!(self.flog, "Reached until do_reset return: {:#x}", addr);
                                    warn!(self.flog, "Reached until do_reset return: {:#x} and input {}", addr, input_hash);
                                    execution_output_message.push_str(" -> memory do_reset ");
                                    ExitKind::Ok
                                } else if addr == image_verified_breakpoint {
                                    debug!(self.flog, "Reached until do_reset return: {:#x}", addr);
                                    warn!(self.flog, "Reached until do_reset return: {:#x} and input {}", addr, input_hash);
                                    execution_output_message.push_str(" -> memory image_verified_breakpoint ");
                                    ExitKind::Ok
                                } 
                                // else if addr == bootbreakpointbreakpoint{
                                //     debug!(self.flog, "Reached until kernel load: {:#x}", addr);
                                //     warn!(self.flog, "Reached until kernel load: {:#x} and input {}", addr, input_hash);
                                //     execution_output_message.push_str(" -> memory bootbreakpointbreakpoint ");
                                //     ExitKind::Ok
                                // }
                                else {
                                    execution_output_message.push_str(" -> should not reach here, no bp was hit ");
                                    debug!(self.flog, "No breakpoint was hit");
                                    ExitKind::Ok
                                }
                            },
                            None => {
                                debug!(self.flog, "None of the set breakpoints was hit. Exit ok");
                                execution_output_message.push_str(" -> no breakpoint hit ");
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
                                            execution_output_message.push_str(format!(" -> PC {:#x}", _pc_reg).as_str());

                                            execution_output_message.push_str(format!(" -> result {:?}", ret).as_str());
                                            execution_output_message.push_str(format!(" -> corpus {}", counter).as_str());
                                            execution_output_message.push_str(format!(" -> elapsed time {:?}", elapsed_time).as_str());

                                            debug!(self.flog, "metadata file name: {:#x}", input_hash);
                                            let final_dbg_string = format_execution_output_message(
                                            format!("{:#x}",input_hash),
                                            format!("{:#x}", BOOTM_FIT_IMAGE_ADDR).as_str(),
                                            execution_output_message
                                            );
                                            match f.write(final_dbg_string.as_bytes()) {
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

                    // }

                    // let m = state.metadata_or_insert_with(|| {RegionOffsetMetadata::new(region.0, rand_region_offset)});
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

            // let mut concolic_shmem = StdShMemProvider::new()
            //     .unwrap()
            //     .new_shmem(DEFAULT_SIZE)
            //     .unwrap();
            // // # Safety
            // // The only place we access this env from
            // let concolic_observer = ConcolicObserver::new("concolic", concolic_shmem.as_slice_mut());
            // let concolic_ref = concolic_observer.handle();


            
            // let mut stages = tuple_list!(
            // // Create a concolic trace
            //     ConcolicTracingStage::new(
            //         TracingStage::new(executor),
            //         concolic_ref,
            //     ),
            //     // Use the concolic trace for z3-based solving
            //     SimpleConcolicMutationalStage::new(),
            // );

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

}
