use std::fs::File;
use rand::{Rng};
use std::io::{BufReader, Read};
use std::{env, path::PathBuf, process};
use core::time::Duration;
use libafl::executors::ShadowExecutor;
use libafl::inputs::ResizableMutator;
use libafl::mutators::{HavocScheduledMutator, I2SRandReplaceBinonly};
use libafl::stages::ShadowTracingStage;
use libafl::state::HasExecutions;

use libafl::{
    corpus::{Corpus, InMemoryOnDiskCorpus,InMemoryCorpus, OnDiskCorpus},
    events::{SimpleEventManager},
    executors::ExitKind,
    feedback_or, feedback_or_fast,
    feedbacks::{CrashFeedback, MaxMapFeedback, TimeFeedback, TimeoutFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::{BytesInput, HasTargetBytes},
    monitors::SimpleMonitor,
    mutators::{havoc_mutations::havoc_mutations},
    observers::{CanTrack, HitcountsMapObserver, TimeObserver, VariableMapObserver},
    schedulers::{IndexesLenTimeMinimizerScheduler, QueueScheduler},
    stages::{CalibrationStage, StdMutationalStage},
    state::{HasCorpus, StdState},
};
use libafl_bolts::os::unix_signals::Signal;
use libafl_bolts::{AsSlice, HasLen};
use libafl_bolts::{
    current_nanos,
    ownedref::OwnedMutSlice,
    rands::StdRand,
    tuples::tuple_list,
};

use libafl_qemu::command::{InputCommand, StartCommand};
use libafl_qemu::modules::utils::filters::{HasAddressFilter, HasAddressFilterTuple};
use libafl_qemu::modules::CmpLogModule;
use libafl_qemu::{ArchExtras, GuestAddr, GuestReg, MmapPerms, QemuExitReason, QemuMemoryChunk, QemuShutdownCause, Regs};
use libafl_qemu::{
    breakpoint::Breakpoint,
    elf::EasyElf, GuestPhysAddr,
    command::{StdCommandManager, EndCommand},
    emu::Emulator,
    executor::QemuExecutor,
    modules::{edges::StdEdgeCoverageModule, EmulatorModuleTuple},
    EmulatorDriverResult, FastSnapshotManager, QemuInitError, StdEmulatorDriver
};

// use libafl_qemu::func_backdoor_hook_wrapper
const MAX_INPUT_SIZE: usize = 1024 * 1024 * 1024 * 10;
const BOOTM_FIT_IMAGE_ADDR: u64 = 0x90000000;

use libafl_targets::{edges_map_mut_ptr, CmpLogObserver, EDGES_MAP_DEFAULT_SIZE, MAX_EDGES_FOUND};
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
// const MAX_INPUT_SIZE: i32 = 50;
pub fn fuzz() {
    // Hardcoded parameters
    let timeout = Duration::from_secs(1);
    let corpus_dirs = [PathBuf::from("./booti_corpus")];
    let objective_dir = PathBuf::from("./crashes");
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

    // let libafl_input_breakpoint = elf
    //     .resolve_symbol(
    //         &env::var("LIBAFL_FUZZ_INPUT_INTERNAL").unwrap_or_else(|_| "LIBAFL_FUZZ_INPUT_INTERNAL".to_owned()),
    //         0,
    //     )
    //     .expect("Symbol or env LIBAFL_FUZZ_INPUT_INTERNAL not found") as GuestPhysAddr;
    // println!("LIBAFL_FUZZ_INPUT_INTERNAL @ {libafl_input_breakpoint:#x}");

    // let args: Vec<String> = env::args().collect();

    // let do_bootm_breakpoint = elf
    //     .resolve_symbol(
    //         &env::var("do_bootm").unwrap_or_else(|_| "do_bootm".to_owned()),
    //         0,
    //     )
    //     .expect("Symbol or env do_bootm not found") as GuestPhysAddr;
    // println!("do_bootm @ {do_bootm_breakpoint:#x}");
    
    let kasan_bug_report_breakpoint = elf
        .resolve_symbol(
            &env::var("kasan_bug_report").unwrap_or_else(|_| "kasan_bug_report".to_owned()),
            0,
        )
        .expect("Symbol or env kasan_bug_report not found") as GuestPhysAddr;
    println!("kasan_bug_report @ {kasan_bug_report_breakpoint:#x}");

    // let libafl_manual_breakpoint_breakpoint = elf
    //     .resolve_symbol(
    //         &env::var("libafl_manual_breakpoint").unwrap_or_else(|_| "libafl_manual_breakpoint".to_owned()),
    //         0,
    //     )
    //     .expect("Symbol or env libafl_manual_breakpoint not found") as GuestPhysAddr;
    // println!("libafl_manual_breakpoint @ {libafl_manual_breakpoint_breakpoint:#x}");

    let args: Vec<String> = env::args().collect();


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

    // let emu = Emulator::<_, StdCommandManager<_>, StdEmulatorDriver, (), _, _, FastSnapshotManager>::builder().qemu_parameters(args)
    //     .modules(modules)
    //     .build()?;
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

    let pc: GuestReg = qemu.read_reg(Regs::Pc).unwrap();
    log::info!("Break at {pc:#x}");

    let ret_addr: GuestAddr = qemu.read_return_address().unwrap();
    log::info!("Return address = {ret_addr:#x}");

    qemu.set_breakpoint(ret_addr);
    qemu.set_breakpoint(kasan_bug_report_breakpoint);

    let ftbfs = File::open("./linux/fitinit.itb").unwrap();

    let mut buff: Vec<u8> = Vec::new();

    let mut buf_reads = BufReader::new(ftbfs);
    buf_reads.read_to_end(&mut buff).unwrap();

    qemu.write_mem(BOOTM_FIT_IMAGE_ADDR, buff.as_slice()).unwrap();

    // let input_addr = qemu
    //     .map_private(0, MAX_INPUT_SIZE, MmapPerms::ReadWrite)
    //     .unwrap();
    // log::info!("Placing input at {input_addr:#x}");

    // qemu.

    // let stack_ptr: GuestAddr = qemu.read_reg(Regs::Sp).unwrap();

        // The wrapped harness function, calling out to the LLVM-style harness
    // let mut harness = |emulator: &mut Emulator<_, _, _, _, _, _, _>,
    //                     state: &mut _,
    //                     input: &BytesInput| unsafe {
    //     // println!("input: {:?}", input);

    //     // let mut _in = input.as_ref();
    //     // _in.as_mut_ptr();
    //     let new_byte_in = input.clone();
    //     // new_byte_in.extend([13].iter());
    //     // _in.extend([13].iter());
    //     emulator.run(state, &new_byte_in).unwrap().try_into().unwrap()
    // };
    let snap = qemu.create_fast_snapshot(true);

    let mut harness =
        |emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut _, input: &BytesInput| {
            let qemu = emulator.qemu();
            let mut new_byte_in = input.clone();
            new_byte_in.extend([13].iter());
            let target = new_byte_in.target_bytes();
            let mut buf = target.as_slice();
            let mut len = buf.len();

            if len > MAX_INPUT_SIZE {
                buf = &buf[0..MAX_INPUT_SIZE];
                len = MAX_INPUT_SIZE;
            }
            // let len = len as GuestReg;
            // let num: f64 = rand::random_range((BOOTM_FIT_IMAGE_ADDR as f64)..(BOOTM_FIT_IMAGE_ADDR as f64 + (buff.len() as u64) as f64 - (input.len() as u64) as f64));
            unsafe {
                // qemu.write_mem(BOOTM_FIT_IMAGE_ADDR, buf).unwrap();
                // qemu.write_return_address(ret_addr).unwrap();
                // qemu.write_function_argument(0, input_addr).unwrap();
                // qemu.write_function_argument(1, len).unwrap();

                match qemu.run() {
                    Ok(QemuExitReason::Breakpoint(addr)) => {
                        if addr == kasan_bug_report_breakpoint {
                            println!("Memory corruption bug found: {:#x}", addr);
                            return ExitKind::Crash;
                        } else if addr == ret_addr {
                            println!("Reached until bootm return: {:#x}", addr);
                        }
                    }
                    Ok(QemuExitReason::End(QemuShutdownCause::HostSignal(
                        Signal::SigInterrupt,
                    ))) => process::exit(0),
                    Ok(QemuExitReason::Crash) => {
                        println!("Crash crashed!");
                    },
                    Ok(QemuExitReason::SyncExit) => {
                        println!("SyncExit crashed!");
                    },
                    Ok(QemuExitReason::Timeout) => {
                        println!("Timeout crashed!");
                    },
                    Err(_e) => {
                        panic!("QEMU unexpected error: {:?}", _e)
                    },
                    _ => {
                        println!("something not caught");
                    } 
                    // _ => panic!("Unexpected QEMU exit."),
                }
                qemu.restore_fast_snapshot(snap);

            }


            ExitKind::Ok
        };

    // Create an observation channel to keep track of the execution time
    let time_observer = TimeObserver::new("time");

    // emu.add_breakpoint(
    //     Breakpoint::with_command(
    //         do_bootm_breakpoint,
    //         EndCommand::new(Some(ExitKind::Ok)).into(),
    //         false,
    //     ),
    //     true,
    // );
    // // Initialize QEMU Emulator
    // let emu = Emulator::builder()
    //     .qemu_parameters(args)
    //     .prepend_module(
    //         StdEdgeCoverageModule::builder()
    //             .map_observer(edges_observer.as_mut())
    //             .build()?,
    //     )
    //     .build()?;
    // let dt_load_address: u64 = BOOTM_FIT_IMAGE_ADDR; //BOOTM_FIT_IMAGE_ADDR;
    // let kernel_address: u64 = 0x83008000;
    // emu.add_breakpoint(
    //     Breakpoint::with_command(
    //         do_bootm_breakpoint,
    //         StartCommand::new(QemuMemoryChunk::phys(
    //             dt_load_address,
    //             { MAX_INPUT_SIZE } as GuestReg,
    //             None,
    //         ))
    //         .into(),
    //         true,
    //     ),
    //     true,
    // );

    // emu.add_breakpoint(
    //     Breakpoint::with_command(
    //         kasan_bug_report_breakpoint,
    //         EndCommand::new(Some(ExitKind::Crash)).into(),
    //         false,
    //     ),
    //     true,
    // );

    // emu.add_breakpoint(Breakpoint::, enable)

    // emu.add_breakpoint(
    //     Breakpoint::with_command(
    //         do_bootm_breakpoint, InputCommand::new(
    //             QemuMemoryChunk::new(

    //             )
    //         ), disable_on_trigger), true)

    // emu.add_breakpoint(
    //     Breakpoint::with_command(
    //         libafl_manual_breakpoint_breakpoint,
    //         EndCommand::new(Some(ExitKind::Ok)).into(),
    //         false,
    //     ),
    //     true,
    // );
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

    let monitor = SimpleMonitor::new(|s| println!("{s}"));

    let mut mgr = SimpleEventManager::new(monitor);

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
            .load_initial_inputs(&mut fuzzer, &mut executor, &mut mgr, &corpus_dirs)
            .unwrap_or_else(|_| {
                println!("Failed to load initial corpus at {:?}", &corpus_dirs);
                process::exit(0);
            });
        println!("We imported {} inputs from disk.", state.corpus().count());
    }

    fuzzer
        .fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)
        .expect("Oh shit");
}
