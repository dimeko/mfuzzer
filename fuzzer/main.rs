#[macro_use]
extern crate slog;
extern crate slog_term;
extern crate slog_async;

#[warn(unreachable_patterns)]

use clap::{Args, Parser, Subcommand};
use slog::{o, Drain, Logger};
use std::{fs::OpenOptions, path::{Path, PathBuf}};

mod config;
mod fuzzer;
mod fit_parser;
mod mutator;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Logging levels. The same logging level is used for both std and file loggers
#[derive(Clone, clap::ValueEnum)]
enum LoggingLevels {
    Debug,
    Info,
    Warning,
    Error
}

#[derive(Parser)]
// the below line just takes the author, the version and the description (about) from the Cargo.toml
#[command(author, version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// logging level
    #[arg(short, long)]
    log_level: LoggingLevels,

    /// Fuzzer's timeout
    #[arg(short, long, default_value_t = 50)]
    timeout: u64,

    /// The U-Boot ELF to boot and resolve symbols from
    #[arg(long, env = "KERNEL")]
    kernel: PathBuf,

    /// Configuration file (breakpoints etc.)
    #[arg(long, default_value = config::DEFAULT_CONFIG_PATH)]
    config: PathBuf
}

#[derive(Subcommand)]
enum Commands {
    /// Run FIT image fuzzer
    FuzzFIT(FuzzFIT),

    /// Run UART fuzzer
    FuzzUART(FuzzUART),

    /// Evaluate one input on UART
    EvaluateUART(EvaluateUART),

    /// Evaluate one input on FIt parser
    EvaluateFIT(EvaluateFIT),

    /// Dump coverage map of FIT tests
    DumpCoverageFIT(DumpCoverageFIT),

    /// Dump coverage map of UART tests
    DumpCoverageUART(DumpCoverageUART),
}

#[derive(Args)] 
struct FuzzFIT {
    /// The FIT image to load to the emulator
    #[arg(long, required=false)]
    fit_image: PathBuf,

    /// The Kernel image to load to the emulator
    #[arg(short, long, required=false)]
    kernel_image: PathBuf,

    /// The FDT image to load to the emulator
    #[arg(long, required=false)]
    fdt_image: PathBuf,

    /// The initial corpus directory
    #[arg(short, long, required=true)]
    input: PathBuf,

    /// The output directory
    #[arg(short, long, required=true)]
    output: PathBuf,
}

#[derive(Args)]
struct FuzzUART {
    /// The initial corpus directory
    #[arg(short, long, required=true)]
    input: PathBuf,

    /// The output directory
    #[arg(short, long, required=true)]
    output: PathBuf,
}

#[derive(Args)]
struct EvaluateUART {
    /// Input file path to evaluate
    #[arg(short, long, required=true)]
    input: PathBuf
}

#[derive(Args)]
struct EvaluateFIT {
    /// The FIT image to load to the emulator
    #[arg(long, required=false)]
    fit_image: PathBuf,

    /// The Kernel image to load to the emulator
    #[arg(short, long, required=false)]
    kernel_image: PathBuf,

    /// The FDT image to load to the emulator
    #[arg(long, required=false)]
    fdt_image: PathBuf,

    /// Input file path to evaluate
    #[arg(short, long, required=true)]
    input: PathBuf,

    /// FIT image offset to set input to
    #[arg(short, long, required=true)]
    offset: usize,

    /// FIT image input length to set input to
    #[arg(short, long, required=true)]
    length: usize
}

#[derive(Args)]
struct DumpCoverageFIT {
    /// The FIT image to load to the emulator
    #[arg(long, required=false)]
    fit_image: PathBuf,

    /// The Kernel image to load to the emulator
    #[arg(short, long, required=false)]
    kernel_image: PathBuf,

    /// The FDT image to load to the emulator
    #[arg(long, required=false)]
    fdt_image: PathBuf,

    /// The folder containing the corpus files
    #[arg(short, long, required=true)]
    corpus_folder: PathBuf,
}

#[derive(Args)]
struct DumpCoverageUART {
    /// The folder containing the corpus files
    #[arg(short, long, required=true)]
    corpus_folder: PathBuf,
}

/// Create the file logger for the fuzzer
fn create_file_logger() -> Logger {
    const PKG_NAME: &str = env!("CARGO_PKG_NAME");
    let mut log_file_name: String = String::new();
    log_file_name.push_str(PKG_NAME);
    log_file_name.push_str(".log");

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(Path::new(&log_file_name))
        .unwrap();
    let decorator = slog_term::PlainDecorator::new(file);
    let drain = slog_term::FullFormat::new(decorator).build().fuse();
    let drain = slog_async::Async::new(drain).build().fuse();
    let log = slog::Logger::root(drain, o!("version" => VERSION, "build" => "debug"));
    return log
}

/// Create the stdout logger for the fuzzer
fn create_stdout_logger() -> Logger {
    let decorator = slog_term::TermDecorator::new().build();
    let drain = slog_term::CompactFormat::new(decorator).build().fuse();
    let drain = slog_async::Async::new(drain).build().fuse();
    let log = slog::Logger::root(drain, o!("version" => VERSION, "build" => "debug"));

    return log
}

pub fn main() {
    let cli = Cli::parse();

    let flogger = create_file_logger();
    let slogger = create_stdout_logger();    
    let config = config::Config::load(&cli.config).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });
    let breakpoints = config.breakpoints;
    match &cli.command {
        Commands::FuzzFIT(_args) => {
            let mut mfuzzer = fuzzer::MFuzzer::new_fit_fuzzer(
                slogger, 
                flogger,
                _args.output.clone(),
                _args.input.clone(),
                _args.fit_image.clone(),
                _args.kernel_image.clone(),
                _args.fdt_image.clone(),
                cli.timeout.clone(),
                cli.kernel.clone(),
                breakpoints.fuzz_fit
                
            );
            mfuzzer.fuzz_fit_image();
        },
        Commands::FuzzUART(_args) => {
            let mut mfuzzer = fuzzer::MFuzzer::new_uart_fuzzer(
                slogger, 
                flogger,
                _args.output.clone(),
                _args.input.clone(),
                cli.timeout.clone(),
                cli.kernel.clone(),
                breakpoints.fuzz_uart
            );
            mfuzzer.fuzz_uart();
        },
        Commands::EvaluateUART(_args) => {
            let mut mfuzzer = fuzzer::MFuzzer::new_evaluate_uart_input(
                slogger, 
                flogger,
                _args.input.clone(),
                cli.timeout.clone(),
                cli.kernel.clone(),
                breakpoints.evaluate_uart
            );
            mfuzzer.evaluate_uart_input();
        },
        Commands::EvaluateFIT(_args) => {
            let mut mfuzzer = fuzzer::MFuzzer::new_evaluate_fit_input(
                slogger, 
                flogger,
                _args.input.clone(),
                _args.fit_image.clone(),
                _args.kernel_image.clone(),
                _args.fdt_image.clone(),
                cli.timeout.clone(),
                cli.kernel.clone(),
                breakpoints.evaluate_fit
            );
            mfuzzer.evaluate_fit_input(_args.offset.clone(), _args.length.clone());
        },
        Commands::DumpCoverageFIT(_args) => {
            let mut mfuzzer = fuzzer::MFuzzer::new_coverage_dump_fit(
                slogger, 
                flogger,
                _args.fit_image.clone(),
                _args.kernel_image.clone(),
                _args.fdt_image.clone(),
                cli.timeout.clone(),
                cli.kernel.clone(),
                breakpoints.dump_coverage_fit
            );
            mfuzzer.coverage_dump_fit(_args.corpus_folder.clone());
        },
        Commands::DumpCoverageUART(_args) => {
            let mut mfuzzer = fuzzer::MFuzzer::new_coverage_dump_uart(
                slogger, 
                flogger,
                cli.timeout.clone(),
                cli.kernel.clone(),
                breakpoints.dump_coverage_uart
            );
            mfuzzer.coverage_dump_uart(_args.corpus_folder.clone());
        }
    };
}
