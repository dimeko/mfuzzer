use std::fs::{DirEntry, File};
use env_logger::Builder;
use libafl::corpus::HasCurrentCorpusId;
use libafl::events::{EventConfig, Launcher, LlmpRestartingEventManager, SendExiting};
use libafl::monitors::MultiMonitor;
use libafl::HasMetadata;
use libafl_bolts::core_affinity::Cores;
use libafl_bolts::shmem::StdShMemProvider;
use log::SetLoggerError;
use std::io::{BufReader, Read};
use std::{env, path::PathBuf, process};
use core::time::Duration;
use libafl::executors::ShadowExecutor;
use libafl::mutators::{HavocScheduledMutator, I2SRandReplaceBinonly};
use libafl::stages::ShadowTracingStage;
use libafl::state::HasExecutions;
use serde::{Deserialize, Serialize};
use binwalk::Binwalk;
use std::io;
use std::collections::HashMap;

use libafl::{
    corpus::{Corpus, InMemoryOnDiskCorpus, OnDiskCorpus},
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
use libafl_bolts::{AsSlice};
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

use libafl_targets::{edges_map_mut_ptr, CmpLogObserver, EDGES_MAP_DEFAULT_SIZE, MAX_EDGES_FOUND};

// -------------------------------------------- Start of Metadata --------------------------------------------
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
    initial_image_regions: Vec<ImageRegionDetails>,
    inputs_to_image_region_details: HashMap<String, Vec<ImageRegionDetails>> 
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
            initial_image_regions: imgr,
            inputs_to_image_region_details: HashMap::new() }
    }

    fn get_image_regions_by_hash(&self, h: String) -> Option<&Vec<ImageRegionDetails>> {
        self.inputs_to_image_region_details.get(&h).to_owned()
    }

    fn set_image_regions_by_hash(&mut self, i: String, d: ImageRegionDetails) {
        if self.inputs_to_image_region_details.contains_key(&i) {
            self.inputs_to_image_region_details.entry(i.clone()).and_modify(|r| r.push(d));
        } else {
            self.inputs_to_image_region_details.insert(i, vec![d]);
        }
    }

    fn get_initial_image_regions(self) -> Vec<ImageRegionDetails> {
        self.initial_image_regions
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
            // log::info!("section: {:?}", image_region);
        }
        image_regions
    }

    // fn shift_offsets(&mut self, idx: usize, length: usize) {
    //     for i in idx..self.offsets.len() {
    //         self.offsets[i].offset = self.offsets[i].offset + length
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

pub fn fuzz() {      
    let mut builder = Builder::from_default_env();

    let log_level: log::LevelFilter = log::LevelFilter::Debug;
    
    builder
        .filter(None, log_level)
        .init();
    
    let timeout = Duration::from_millis(500);
    let corpus_dirs = PathBuf::from("./corpus");
    let objective_dir = PathBuf::from("./crashes");
    let cores = Cores::from_cmdline("1,2,3,4").unwrap();

    let corpus_files = corpus_dirs
        .read_dir()
        .expect("Failed to read corpus dir")
        .collect::<Result<Vec<DirEntry>, io::Error>>()
        .expect("Failed to read dir entry");

    let num_files = corpus_files.len();
    let num_cores = cores.ids.len();
    let files_per_core = (num_files as f64 / num_cores as f64).ceil() as usize;

    println!("corpus_dirs: {:?}", corpus_dirs);
    println!("objective_dir: {:?}", objective_dir);
    println!("MAX_INPUT_SIZE: {:?}", MAX_INPUT_SIZE);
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
    println!("do_bootm @ {do_bootm_breakpoint:#x}");
    
    let kasan_bug_report_breakpoint = elf
        .resolve_symbol(
            &env::var("kasan_bug_report").unwrap_or_else(|_| "kasan_bug_report".to_owned()),
            0,
        )
        .expect("Symbol or env kasan_bug_report not found") as GuestPhysAddr;
    println!("kasan_bug_report @ {kasan_bug_report_breakpoint:#x}");

    let do_reset_breakpoint = elf
        .resolve_symbol(
            &env::var("do_reset").unwrap_or_else(|_| "do_reset".to_owned()),
            0,
        )
        .expect("Symbol or env do_reset not found") as GuestPhysAddr;
    println!("do_reset @ {do_reset_breakpoint:#x}");

    let reset_cpu_breakpoint = elf
        .resolve_symbol(
            &env::var("reset_cpu").unwrap_or_else(|_| "reset_cpu".to_owned()),
            0,
        )
        .expect("Symbol or env reset_cpu not found") as GuestPhysAddr;
    println!("reset_cpu @ {reset_cpu_breakpoint:#x}");

   let mut run_client = |state: Option<_>, mut mgr: LlmpRestartingEventManager<_, _, _, _, _>, _client_description: libafl::events::ClientDescription| {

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
            println!("Devices = {:?}", devices);
        let qemu = emu.qemu();
        qemu.set_breakpoint(do_bootm_breakpoint);
        unsafe {
            match qemu.run() {
                Ok(QemuExitReason::Breakpoint(addr)) => {
                    println!("Breakpoint hit: {:?}", addr);
                }
                _ => panic!("Unexpected QEMU exit."),
            }
        }
        qemu.remove_breakpoint(do_bootm_breakpoint);
        // qemu.entry_break();

        let ftbfs = File::open("./booti_corpus/ffa.itb").unwrap();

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
        // qemu.save_snapshot("uboot_snapshot", true);
        
        let mut harness =
            |emulator: &mut Emulator<_, _, _, _, _, _, _>, state: &mut StdState<_,_,_,_>, input: &BytesInput| {
                let qemu = emulator.qemu();
                let new_byte_in = input.clone();
                let target = new_byte_in.target_bytes();
                let mut buf = target.as_slice();
                let len = buf.len();

                let mut ret: ExitKind = ExitKind::Ok;
                let corpus: &InMemoryOnDiskCorpus<libafl::inputs::ValueInput<Vec<u8>>> = state.corpus();
                let offsets = match state.metadata_map().get::<ByteOffsetsOfInterestMetadata>() {
                    Some(m) => {
                        let offsets = match state.current_corpus_id().unwrap() {
                            Some(r) => {
                                let pci = match corpus.prev(r) {
                                    Some(rr) => {
                                        m.get_image_regions_by_hash(rr.to_string()).unwrap().clone()
                                    },
                                    None => {
                                        Vec::new()
                                    }
                                };
                                pci
                            },
                            None => {
                                let initial_image_regions = m.clone().get_initial_image_regions();
                                initial_image_regions
                            }
                        };
                        offsets
                    },
                    None => {
                        Vec::new()
                    }
                };

                
                for off in offsets {
                    if off.name.contains("SHA256") {
                        log::info!("found SHA256 signature section");
                        region.0 = off.offset;
                        region.1 = off.offset + off.size;
                    }
                }
                
                if len > region.1 - region.0 {
                    buf = &buf[0..(region.1 - region.0)];
                    // len = region.1 - region.0;
                }

                // meta.set_image_regions_by_hash(current_corpus_id.to_string(), )
                // state.add_metadata(ByteOffsetsOfInterestMetadata::new());
                unsafe {
                    qemu.write_mem(BOOTM_FIT_IMAGE_ADDR + (region.0 as u64), buf).unwrap();

                    match qemu.run() {
                        Ok(QemuExitReason::Breakpoint(_)) => {}
                        Ok(QemuExitReason::End(QemuShutdownCause::HostSignal(
                            Signal::SigInterrupt,
                        ))) => process::exit(0),
                        Ok(QemuExitReason::Crash) => {
                            println!("Crash crashed!");
                            ret = ExitKind::Crash;
                        },
                        Ok(QemuExitReason::SyncExit) => {
                            println!("SyncExit crashed!");
                            ret = ExitKind::Crash;
                        },
                        Ok(QemuExitReason::Timeout) => {
                            println!("Timeout crashed!");
                            ret = ExitKind::Ok;
                        },
                        Err(_e) => {
                            panic!("QEMU unexpected error: {:?}", _e);
                        },
                        _ => {
                            println!("something not caught");
                            ret = ExitKind::Ok;
                        } 
                    }

                    log::info!("cpu nums: {:?}", qemu.num_cpus());
                    let mut pcs = (0..qemu.num_cpus())
                        .map(|i| qemu.cpu_from_index(i).unwrap())
                        .map(|cpu| -> Result<u64, QemuRWError> { 
                            log::info!("core: {:?}", cpu.index());
                            cpu.read_reg(Regs::Pc)
                        });

                    if ret == ExitKind::Ok {        
                        ret = match pcs
                            .find(|pc| {
                                if (kasan_bug_report_breakpoint..kasan_bug_report_breakpoint+9).contains(pc.as_ref().unwrap_or(&0)) {
                                    true
                                } else if (ret_addr..ret_addr+9).contains(pc.as_ref().unwrap_or(&0))  {
                                    true
                                } else if (reset_cpu_breakpoint..reset_cpu_breakpoint+9).contains(pc.as_ref().unwrap_or(&0))  {
                                    true
                                } else if (do_reset_breakpoint..do_reset_breakpoint+9).contains(pc.as_ref().unwrap_or(&0))  {
                                    true
                                } else {
                                    false
                                }
                            })
                        {
                            Some(_addr) => {
                                let addr = _addr.unwrap();
                                if addr == kasan_bug_report_breakpoint {
                                    println!("Memory corruption bug found: {:#x}", addr);
                                    ExitKind::Crash
                                } else if addr == ret_addr {
                                    println!("Reached until bootm return: {:#x}", addr);
                                    ExitKind::Ok
                                } else if addr == reset_cpu_breakpoint {
                                    println!("Reached until reset_cpu return: {:#x}", addr);
                                    ExitKind::Ok
                                } else if addr == do_reset_breakpoint {
                                    println!("Reached until do_reset return: {:#x}", addr);
                                    ExitKind::Ok
                                } else {
                                    ExitKind::Ok
                                }
                            },
                            None => ExitKind::Crash,
                        };
                    }
                    println!("restoring snapshot...");
                    qemu.restore_fast_snapshot(snap);
                    // qemu.load_snapshot("uboot_snapshot", true);
                    println!("result: {:?}", ret);
                    counter = counter + 1;

                    // If we decide to keep the new (mutated) image across executions then
                    // we will need to use shift_offsets at some point in order to update
                    // the image details       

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
                InMemoryOnDiskCorpus::new("corpus_gen").expect("Shiet not corpus_gen"),
                // Corpus in which we store solutions (crashes in this example),
                // on disk so the user can get them after stopping the fuzzer
                OnDiskCorpus::new(objective_dir.clone()).unwrap(),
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
        println!("Initializing monitor");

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
                    println!("Failed to load initial corpus at {:?}", &files);
                    process::exit(0);
                });
            println!("We imported {} inputs from disk.", state.corpus().count());
        }

        let binwalker = Binwalk::new();
        let mut byd = ByteOffsetsOfInterestMetadata::new(
            ByteOffsetsOfInterestMetadata::binwalk_to_image_regions(binwalker, &fit_image_buff)
        );

        state.add_metadata(byd);

        fuzzer
            .fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)
            .expect("Oh shit");
        Ok(())

    };
    let shmem_provider = StdShMemProvider::new().expect("Failed to init shared memory");

    let monitor = MultiMonitor::new(|s| println!("{s}"));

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
        Err(Error::ShuttingDown) => println!("Fuzzing stopped by user. Good bye."),
        Err(err) => panic!("Failed to run launcher: {err:?}"),
    }
}
