
use std::fs::OpenOptions;
use slog::Drain;

use std::fs::{self, DirEntry, File};
use env_logger::Builder;
use libafl::corpus::{HasCurrentCorpusId, Testcase};
use libafl::events::{EventConfig, Launcher, LlmpRestartingEventManager, SendExiting};
use libafl::monitors::MultiMonitor;
use libafl::{HasMetadata};
use libafl_bolts::core_affinity::Cores;
use libafl_bolts::shmem::StdShMemProvider;
use std::io::{BufReader, Read, Write};
use std::{env, path::PathBuf};
use core::time::Duration;
use libafl::executors::ShadowExecutor;
use libafl::mutators::{HavocScheduledMutator, I2SRandReplaceBinonly};
use libafl::stages::ShadowTracingStage;
use libafl::state::{HasCurrentTestcase, HasExecutions};
use serde::{Deserialize, Serialize};
use binwalk::Binwalk;
use std::{io, process};

use libafl::{
    corpus::{Corpus, InMemoryOnDiskCorpus},
    executors::ExitKind,
    feedback_or, feedback_or_fast,
    feedbacks::{CrashFeedback, MaxMapFeedback, TimeFeedback, TimeoutFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::{BytesInput, HasTargetBytes},
    mutators::{havoc_mutations::havoc_mutations},
    observers::{CanTrack, HitcountsMapObserver, TimeObserver, VariableMapObserver},
    schedulers::{IndexesLenTimeMinimizerScheduler, QueueScheduler},
    stages::{CalibrationStage, StdMutationalStage},
    state::{HasCorpus, StdState},Error
};
use libafl_bolts::os::unix_signals::Signal;
use libafl_bolts::{generic_hash_std, AsSlice};
use libafl_bolts::{
    current_nanos,
    ownedref::OwnedMutSlice,
    rands::StdRand,
    shmem::{ShMemProvider},tuples::tuple_list,
};

use libafl_qemu::modules::utils::filters::{HasAddressFilterTuple};
use libafl_qemu::modules::CmpLogModule;
use libafl_qemu::{ArchExtras, GuestAddr, GuestReg, QemuExitReason, QemuRWError, QemuShutdownCause, Regs};
use libafl_qemu::{
    elf::EasyElf, GuestPhysAddr,
    command::{StdCommandManager},
    emu::Emulator,
    executor::QemuExecutor,
    modules::{edges::StdEdgeCoverageModule, EmulatorModuleTuple},
    FastSnapshotManager, QemuInitError, StdEmulatorDriver
};

// use libafl_qemu::func_backdoor_hook_wrapper
const MAX_INPUT_SIZE: usize = 1024 * 1024 * 1024 * 10;
const BOOTM_FIT_IMAGE_ADDR: u64 = 0x90000000;


// const INITIAL_IMAGE_TO_LOAD: &'static str = "./booti_corpus/ffa.itb";
// const CORPUS_DIR: &'static str = "./corpus"; 
const INITIAL_IMAGE_TO_LOAD: &'static str = "./simple_booti_corpus/ffa2_header";
const CORPUS_DIR: &'static str = "./simple_corpus"; 
const CRASHES_DIR: &'static str = "./results/crashes";

use libafl_targets::{edges_map_mut_ptr, CmpLogObserver, EDGES_MAP_DEFAULT_SIZE, MAX_EDGES_FOUND};

// -------------------------------------------- Start of Metadata --------------------------------------------
#[derive(Debug, Serialize, Deserialize, Clone)]
#[expect(clippy::unsafe_derive_deserialize)] // for SerdeAny
struct RegionOffsetMetadata {
    // initial_image_regions: Vec<ImageRegionDetails>,
    // inputs_to_image_region_details: HashMap<String, Vec<ImageRegionDetails>> 
    region: usize,
    region_offset: usize
}

impl RegionOffsetMetadata {
    fn new(region: usize, region_offset: usize) -> Self {
        RegionOffsetMetadata { region, region_offset }
    }
}

libafl_bolts::impl_serdeany!(RegionOffsetMetadata);

#[derive(Debug, Serialize, Deserialize, Clone)]
struct ImageRegionDetails {
    offset: usize,
    /// A UUID uniquely identifying this signature result; auto-populated
    // id: String,
    // /// Size of the signature data, 0 if unknown
    size: usize,
    /// A unique name for this signature type, auto-populated from the signature definition in Signature.name
    name: String,
    suboffsets: Vec<ImageRegionDetails> // This field is not currently in use! Create probably different ImageRegionTypes for PE, Signature and generally, different types of files
}
#[derive(Debug, Serialize, Deserialize, Clone)]
#[expect(clippy::unsafe_derive_deserialize)] // for SerdeAny
struct ByteOffsetsOfInterestMetadata {
    // initial_image_regions: Vec<ImageRegionDetails>,
    // inputs_to_image_region_details: HashMap<String, Vec<ImageRegionDetails>> 
    pub image_region_details: Vec<ImageRegionDetails> 
}

impl ImageRegionDetails {
    fn new(offset: usize, size: usize, name: String) -> Self {
        ImageRegionDetails { offset, size, name, suboffsets: Vec::new() }
    }
}


libafl_bolts::impl_serdeany!(ByteOffsetsOfInterestMetadata);
impl ByteOffsetsOfInterestMetadata {
    /// Creates a new [`struct@ByteOffsetsOfInterestMetadata`].
    #[must_use]
    fn new(imgr: Vec<ImageRegionDetails>) -> Self {
        Self { 
            // initial_image_regions: imgr,
            image_region_details: imgr }
    }

    fn binwalk_to_image_regions(bw: Binwalk, fdata: &[u8]) -> Vec<ImageRegionDetails> {
        let mut image_regions: Vec<ImageRegionDetails> = Vec::new();
        for section in bw.scan(&fdata) {
            image_regions.push(ImageRegionDetails::new( 
                    section.clone().offset, 
                    section.clone().size, 
                    section.clone().name, 
                ));
            // self.set_image_regions_by_hash(i.clone(), image_region.clone());
            // log::debug!("section: {:?}", image_region);
        }
        image_regions
    }
    

    // fn shift_offsets(&mut self, idx: usize, length: usize) {
    //     for i in idx..self.image_region_details.len() {
    //         self.image_region_details[i].offset = self.image_region_details[i].offset + length
    //     }
    // }
}

// --------------------------------------------- End of Metadata --------------------------------------------
fn get_emulator<C, ET, I, S>(
    args: Vec<String>,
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
    // // Allow linux process address space addresses as feedback
    // modules.allow_address_range_all(LINUX_PROCESS_ADDRESS_RANGE);
    Emulator::builder()
        .qemu_parameters(args)
        .modules(modules)
        .build()
}

fn format_execution_output_message(inhash: String, inoff: &str, execution_msg: String) -> String {
    format!("{}: {:?}, {:?}\n",
        inhash,
        inoff,
        execution_msg
    )
}

pub fn fuzz() {      
    let mut builder = Builder::from_default_env();
    
    let log_level: log::LevelFilter = log::LevelFilter::Info;
    
    builder
        .filter(None, log_level)
        .init();
    
    let timeout = Duration::from_millis(2200);
    let corpus_dirs = PathBuf::from(CORPUS_DIR);
    let objective_dir = PathBuf::from(CRASHES_DIR);
    let cores = Cores::from_cmdline("1-3").unwrap();

    let corpus_files = corpus_dirs
        .read_dir()
        .expect("Failed to read corpus dir")
        .collect::<Result<Vec<DirEntry>, io::Error>>()
        .expect("Failed to read dir entry");

    let num_files = corpus_files.len();
    let num_cores = cores.ids.len();
    let files_per_core = (num_files as f64 / num_cores as f64).ceil() as usize;

    log::info!("corpus_dirs: {:?}", corpus_dirs);
    log::info!("objective_dir: {:?}", objective_dir);
    log::info!("MAX_INPUT_SIZE: {:?}", MAX_INPUT_SIZE);
    let mut elf_buffer = Vec::new();
    let elf = EasyElf::from_file(
        env::var("KERNEL").expect("KERNEL env not set"),
        &mut elf_buffer,
    )
    .unwrap();

    let do_bootm_breakpoint = elf
        .resolve_symbol(
            &env::var("do_bootm").unwrap_or_else(|_| "do_bootm".to_owned()),
            0,
        )
        .expect("Symbol or env do_bootm not found") as GuestPhysAddr;
    log::info!("do_bootm @ {do_bootm_breakpoint:#x}");
    
    let kasan_bug_report_breakpoint = elf
        .resolve_symbol(
                &env::var("kasan_bug_report").unwrap_or_else(|_| "kasan_bug_report".to_owned()),
                0,
            )
            .expect("Symbol or env kasan_bug_report not found") as GuestPhysAddr;
    log::info!("kasan_bug_report @ {kasan_bug_report_breakpoint:#x}");

    let do_reset_breakpoint = elf
        .resolve_symbol(
            &env::var("do_reset").unwrap_or_else(|_| "do_reset".to_owned()),
            0,
        )
        .expect("Symbol or env do_reset not found") as GuestPhysAddr;
    log::info!("do_reset @ {do_reset_breakpoint:#x}");

    let reset_cpu_breakpoint = elf
        .resolve_symbol(
            &env::var("reset_cpu").unwrap_or_else(|_| "reset_cpu".to_owned()),
            0,
        )
        .expect("Symbol or env reset_cpu not found") as GuestPhysAddr;
    log::info!("reset_cpu @ {reset_cpu_breakpoint:#x}");

   let mut run_client = |_: Option<_>, mut mgr: LlmpRestartingEventManager<_, _, _, _, _>, _client_description: libafl::events::ClientDescription| {

        let mut edges_observer = unsafe {
            HitcountsMapObserver::new(VariableMapObserver::from_mut_slice(
                "edges",
                OwnedMutSlice::from_raw_parts_mut(edges_map_mut_ptr(), EDGES_MAP_DEFAULT_SIZE),
                &raw mut MAX_EDGES_FOUND,
            ))
            .track_indices()
        };
                // Choose modules to use
        let modules = tuple_list!(StdEdgeCoverageModule::builder()
            .map_observer(edges_observer.as_mut())
            .build().expect("Could not create modules"),
            CmpLogModule::default(),
        );
        let args: Vec<String> = env::args().collect();

        let emu = get_emulator(args, modules).expect("Could not create emulator");
        let devices = emu.list_devices();
            log::info!("Devices = {:?}", devices);
        let qemu = emu.qemu();
        qemu.set_breakpoint(do_bootm_breakpoint);
        unsafe {
            match qemu.run() {
                Ok(QemuExitReason::Breakpoint(addr)) => {
                    log::info!("Breakpoint hit: {:?}", addr);
                }
                _ => panic!("Unexpected QEMU exit."),
            }
        }
        qemu.remove_breakpoint(do_bootm_breakpoint);
        // qemu.entry_break();

        let ftbfs = File::open(INITIAL_IMAGE_TO_LOAD).unwrap();

        let mut fit_image_buff: Vec<u8> = Vec::new();

        let mut buf_reads = BufReader::new(ftbfs);
        buf_reads.read_to_end(&mut fit_image_buff).unwrap();
        // loading initial FIT image in memory
        qemu.write_mem(BOOTM_FIT_IMAGE_ADDR, fit_image_buff.as_slice()).unwrap();

        let pc: GuestReg = qemu.read_reg(Regs::Pc).unwrap();
        log::info!("Break at {pc:#x}");

        let ret_addr: GuestAddr = qemu.read_return_address().unwrap();
        log::info!("Return address = {ret_addr:#x}");

        qemu.set_breakpoint(ret_addr);
        qemu.set_breakpoint(kasan_bug_report_breakpoint);
        qemu.set_breakpoint(reset_cpu_breakpoint);
        qemu.set_breakpoint(do_reset_breakpoint);

        let mut counter = 0;
        let mut region: (usize, usize) = (0,0);
        let snap = qemu.create_fast_snapshot(true);
        qemu.save_snapshot("uboot_snapshot", true);
        
        let mut harness =
            |emulator: &mut Emulator<_, _, _, _, _, _, _>, state: &mut StdState<_,_,_,_>, input: &BytesInput| {

                let log_path = "mfuzzer_loggings.log";
                let file = OpenOptions::new()
                .create(false)
                .append(true)
                .write(true)
                .truncate(false)
                .open(log_path)
                .unwrap();

                let decorator = slog_term::PlainDecorator::new(file);
                let drain = slog_term::FullFormat::new(decorator).build().fuse();
                let drain = slog_async::Async::new(drain).build().fuse();

                let _log = slog::Logger::root(drain, o!());

                let qemu = emulator.qemu();
                let new_byte_in = input.clone();
                let target = new_byte_in.target_bytes();
                let buf = target.as_slice();
                // let len = buf.len();
                let mut execution_output_message = String::new();
                let mut breakpoint_hit = false;

                let mut ret: ExitKind = ExitKind::Ok;

                let bydm = match state.metadata_map().get::<ByteOffsetsOfInterestMetadata>() {
                    Some(r) => {
                        r.to_owned()
                    },
                    None => {
                        log::debug!("image metadata not found ...");
                        return ExitKind::Ok
                    }
                };

                let mut region_index = 0;
                let rand_index = 0; //rand::random_range(0..bydm.image_region_details.len());
                // let rand_index = 0;
                let mut rand_region_offset = 0;
                for off in bydm.clone().image_region_details {
                    if region_index == rand_index {
                        region.0 = off.offset;
                        log::info!("region start: {:#x}", BOOTM_FIT_IMAGE_ADDR + (region.0 as u64));
                        region.1 = off.offset + off.size;
                        log::info!("region end: {:#x}", BOOTM_FIT_IMAGE_ADDR + (region.1 as u64));
                        rand_region_offset = rand::random_range(region.0..region.1);
                        log::info!("putting input in {:?} region at {:#x}", off.name, BOOTM_FIT_IMAGE_ADDR + (rand_region_offset as u64));
                        execution_output_message.push_str(format!(" -> region: {:?} ", off.name).as_str());
                        break;
                    }
                    region_index = region_index + 1;
                }
                
                // if len > region.1 - rand_region_offset {
                //     buf = &buf[0..(region.1 - rand_region_offset)];
                // }
                let current_testcase: Option<Testcase<BytesInput>> = match state.current_testcase()  {
                    Ok(t) => {
                        // t.clone().add_metadata(RegionOffsetMetadata::new(region.0, rand_region_offset));
                        // t.clone().metadata_map_mut().insert(RegionOffsetMetadata::new(region.0, rand_region_offset));

                        Some(t.to_owned())
                    },
                    Err(e) => {
                        log::error!("error getting test case: {:?}", e);
                        None
                    }
                };
                let input_hash = generic_hash_std(input);
                // }
                // let mut ct = state.current_testcase_mut().unwrap();
                //     ct.metadata_map_mut().insert(RegionOffsetMetadata::new(region.0, rand_region_offset));
                log::debug!("input buf: {:?}", String::from_utf8_lossy(buf));
                unsafe {
                    qemu.write_mem(BOOTM_FIT_IMAGE_ADDR  + (rand_region_offset as u64), buf).unwrap();
                    match qemu.run() {
                        Ok(QemuExitReason::Breakpoint(_)) => {
                            breakpoint_hit = true;
                        },
                        Ok(QemuExitReason::End(QemuShutdownCause::HostSignal(
                            Signal::SigInterrupt,
                        ))) => process::exit(0),
                        Ok(QemuExitReason::Crash) => {
                            log::debug!("Crash crashed!");
                            warn!(_log, "Crash crashed!");
                            execution_output_message.push_str(" -> crash ");
                            ret = ExitKind::Crash;
                        },
                        Ok(QemuExitReason::SyncExit) => {
                            log::debug!("SyncExit crashed!");
                            warn!(_log, "SyncExit crashed!");
                            execution_output_message.push_str(" -> sync_exit ");
                            ret = ExitKind::Crash;
                        },
                        Ok(QemuExitReason::Timeout) => {
                            log::debug!("Timeout crashed!");
                            warn!(_log, "Timeout crashed!");
                            execution_output_message.push_str(" -> timeout ");
                            ret = ExitKind::Ok;
                        },
                        Err(_e) => {
                            execution_output_message.push_str(" -> panic ");
                            panic!("QEMU unexpected error: {:?}", _e);
                        },
                        _ => {
                            execution_output_message.push_str(" -> not caught ");
                            log::debug!("something not caught");
                            ret = ExitKind::Ok;
                        } 
                    }

                    log::debug!("cpu nums: {:?}", qemu.num_cpus());
                    let mut pcs = (0..qemu.num_cpus())
                        .map(|i| qemu.cpu_from_index(i).unwrap())
                        .map(|cpu| -> Result<u64, QemuRWError> { 
                            log::debug!("core: {:?}", cpu.index());
                            cpu.read_reg(Regs::Pc)
                        });

                    if breakpoint_hit {        
                        ret = match pcs
                            .find(|pc| {
                                log::debug!("program counter: {:#x}", pc.clone().unwrap());
                                if (kasan_bug_report_breakpoint-9..kasan_bug_report_breakpoint+9).contains(pc.as_ref().unwrap_or(&0)) {
                                    warn!(_log, "kasan_bug_report_bp, input {}", input_hash);
                                    execution_output_message.push_str(" -> kasan_bug_report_bp ");
                                    true
                                } else if (ret_addr-9..ret_addr+9).contains(pc.as_ref().unwrap_or(&0))  {
                                    execution_output_message.push_str(" -> ret_addr ");
                                    true
                                } else if (reset_cpu_breakpoint-9..reset_cpu_breakpoint+9).contains(pc.as_ref().unwrap_or(&0))  {
                                    warn!(_log, "reset_cpu_breakpoint, input {}", input_hash);
                                    execution_output_message.push_str(" -> reset_cpu_breakpoint ");
                                    true
                                } else if (do_reset_breakpoint-9..do_reset_breakpoint+9).contains(pc.as_ref().unwrap_or(&0))  {
                                    warn!(_log, "do_reset_breakpoint, input {}", input_hash);
                                    execution_output_message.push_str(" -> do_reset_breakpoint ");
                                    true
                                } else {
                                    false
                                }
                            })
                        {
                            Some(_addr) => {
                                let addr = _addr.unwrap();
                                
                                if addr == kasan_bug_report_breakpoint {
                                    log::warn!("Memory corruption bug found: {:#x}", addr);
                                    
                                    warn!(_log, "Memory corruption bug found: {:#x} and input {}", addr, input_hash);
                                    execution_output_message.push_str(" -> memory corruption bug ");
                                    ExitKind::Crash
                                } else if addr == ret_addr {
                                    log::debug!("Reached until bootm return: {:#x}", addr);
                                    execution_output_message.push_str(" -> memory bootm return ");
                                    ExitKind::Ok
                                } else if addr == reset_cpu_breakpoint {
                                    log::debug!("Reached until reset_cpu return: {:#x}", addr);
                                    warn!(_log, "Reached until reset_cpu return: {:#x} and input {}", addr, input_hash);
                                    execution_output_message.push_str(" -> memory reset_cpu ");
                                    ExitKind::Ok
                                } else if addr == do_reset_breakpoint {
                                    log::debug!("Reached until do_reset return: {:#x}", addr);
                                    warn!(_log, "Reached until do_reset return: {:#x} and input {}", addr, input_hash);
                                    execution_output_message.push_str(" -> memory do_reset ");
                                    ExitKind::Ok
                                } else {
                                    execution_output_message.push_str(" -> should not reach here, no bp was hit ");
                                    log::debug!("No breakpoint was hit");
                                    ExitKind::Ok
                                }
                            },
                            None => {
                                log::debug!("None of the set breakpoints was hit. Exit ok");
                                execution_output_message.push_str(" -> no breakpoint hit ");
                                ExitKind::Ok
                            },
                        };
                    }
                    log::debug!("restoring snapshot...");
                    qemu.restore_fast_snapshot(snap);
                    // qemu.load_snapshot("uboot_snapshot", true);
                    log::debug!("result: {:?}", ret);

                    // if ret == ExitKind::Crash {
                    match fs::OpenOptions::new().create(true).append(true).open("./results/testcase_to_offsets.txt") {
                        Ok(mut f) => {
                            // let s = current_testcase.
                            // state.current_input_cloned()
                            match current_testcase {
                                Some(_) => {
                                    match state.current_corpus_id() {
                                        Ok(_) => {
                                            let input_hash = generic_hash_std(input);
                                            execution_output_message.push_str(format!(" -> result {:?}", ret).as_str());
                                            execution_output_message.push_str(format!(" -> execution {}", counter).as_str());

                                            log::debug!("metadata file name: {:#x}", input_hash);
                                            let bbbuf = format_execution_output_message(
                                            format!("{:#x}",input_hash),
                                            format!("{:#x}", BOOTM_FIT_IMAGE_ADDR  + (rand_region_offset as u64)).as_str(),
                                            execution_output_message
                                            );
                                            match f.write(bbbuf.as_bytes()) {
                                                Ok(r) => {
                                                    log::debug!("new interesting test case saved. Saved {} bytes", r);
                                                },
                                                Err(r) => {
                                                    log::error!("error saving input offset to file: {:?}", r);
                                                }
                                            }
                                        },
                                        Err(e) => {
                                            log::error!("error current corpus: {:?}", e);
                                        }
                                    }
                                },
                                None => {
                                    log::error!("there is no current testcase");
                                }
                            }
                        },
                        Err(e) => {
                            log::error!("could not open file: {:?}", e);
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

        // Create an observation channel to keep track of the execution time
        let time_observer = TimeObserver::new("time");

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

        // If not restarting, create a State from scratch
        let mut state = StdState::new(
                // RNG
                StdRand::with_seed(current_nanos()),
                // Corpus that will be evolved, we keep it in memory for performance
                InMemoryOnDiskCorpus::new("results/corpus_gen").expect("Shiet not corpus_gen"),
                // Corpus in which we store solutions (crashes in this example),
                // on disk so the user can get them after stopping the fuzzer
                InMemoryOnDiskCorpus::new(objective_dir.clone()).expect("Shiet not crashes"),
                // States of the feedbacks.
                // The feedbacks can report the data that should persist in the State.
                &mut feedback,
                // Same for objective feedbacks
                &mut objective,
            )
            .unwrap();


        // A minimization+queue policy to get testcasess from the corpus
        let scheduler =
            IndexesLenTimeMinimizerScheduler::new(&edges_observer, QueueScheduler::new());

        // A fuzzer with feedbacks and a corpus scheduler
        let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

        // Setup an havoc mutator with a mutational stage
        let mutator = HavocScheduledMutator::new(havoc_mutations());
        let i2s = StdMutationalStage::new(HavocScheduledMutator::new(tuple_list!(
            I2SRandReplaceBinonly::new()
        )));

        let cmplog_observer = CmpLogObserver::new("cmplog", true);
        let tracing = ShadowTracingStage::new();

        let calibration_feedback = MaxMapFeedback::new(&edges_observer);
        let mut stages = tuple_list!(
            CalibrationStage::new(&calibration_feedback),
            tracing,
            // StdMutationalStage::new(token_mutator)
            i2s,
            StdMutationalStage::new(mutator),
        );
        log::debug!("Initializing monitor");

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
        // let mut executor = ShadowExecutor::new(executor, tuple_list!(cmplog_observer));
        let mut executor = ShadowExecutor::new(executor, tuple_list!(cmplog_observer));

        // Instead of calling the timeout handler and restart the process, trigger a breakpoint ASAP

        if state.must_load_initial_inputs() {
            state
                .load_initial_inputs_forced(&mut fuzzer, &mut executor, &mut mgr, &files)
                .unwrap_or_else(|_| {
                    log::debug!("Failed to load initial corpus at {:?}", &files);
                    process::exit(0);
                });
            log::debug!("We imported {} inputs from disk.", state.corpus().count());
        }

        let _ = match state.metadata_map().get::<ByteOffsetsOfInterestMetadata>() {
            Some(r) => {
                // log::warn!("got ByteOffsetsOfInterestMetadata metadata while on corpus {:?}: {:?}", corpus, r.clone().image_region_details);    
                r.to_owned()
            },
            None => {
                let binwalker = Binwalk::new();
                log::debug!("binwalking stored image ...");

                let byd = ByteOffsetsOfInterestMetadata::new(
                    ByteOffsetsOfInterestMetadata::binwalk_to_image_regions(binwalker, &fit_image_buff)
                );
                // log::warn!("created NEW ByteOffsetsOfInterestMetadata metadata while on corpus {:?}: {:?}", corpus, byd.clone().image_region_details);    
                state.metadata_map_mut().insert(byd.clone());
                byd.to_owned()
            }
        };

        fuzzer
            .fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)
            .expect("Oh shit");
        Ok(())

    };
    let shmem_provider = StdShMemProvider::new().expect("Failed to init shared memory");

    let monitor = MultiMonitor::new(|s| log::debug!("{s}"));

    let broker_port = 1337;

    match Launcher::builder()
        .shmem_provider(shmem_provider)
        .broker_port(broker_port)
        .configuration(EventConfig::from_build_id())
        .monitor(monitor)
        .run_client(&mut run_client)
        .cores(&cores)
        // .stdout_file(Some("/dev/null"))
        .build()
        .launch()
    {
        Ok(()) => (),
        Err(Error::ShuttingDown) => log::debug!("Fuzzing stopped by user. Good bye."),
        Err(err) => panic!("Failed to run launcher: {err:?}"),
    }
}
