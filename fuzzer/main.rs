#[macro_use]
extern crate slog;
extern crate slog_term;
extern crate slog_async;

#[warn(unreachable_patterns)]

use clap::{Args, Parser, Subcommand};
use slog::{o, Drain, Logger};
use std::{fs::OpenOptions, path::{Path, PathBuf}};

mod fuzzer;
mod fit_parser;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Logging levels. The same logging level is used for both std and file loggers
#[derive(Clone, clap::ValueEnum)]
enum LoggingLevels {
    Debug,
    Info,
    Warning,
    Error
}

/// Currently supported fuzzing targets. Both targets are described in the paper
#[derive(Clone, clap::ValueEnum)]
enum FuzzingTargets {
    FuzzFITParser,
    FuzzUART,
    EvaluateUart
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

    /// log more than usual
    #[arg(short, long)]
    verbose: bool
}

#[derive(Subcommand)]
enum Commands {
    /// Adds files to myapp
    FuzzFITParser(FuzzFITParser),
    FuzzUART(FuzzUART),
    EvaluateUART(EvaluateUART),
}

#[derive(Args)] 
struct FuzzFITParser {
    /// What file to add
    #[arg(short, long, required=false)]
    fit_image: PathBuf,

    /// initial corpus directory
    #[arg(short, long, required=true)]
    initial_corpus_dir: PathBuf,

    /// corpus directory
    #[arg(long, required=true)]
    corpus_dir: PathBuf,

    /// crashes directory
    #[arg(long, required=true)]
    crashes_dir: PathBuf,
}

#[derive(Args)]
struct FuzzUART {
    /// initial corpus directory
    #[arg(short, long, required=true)]
    initial_corpus_dir: PathBuf,

    /// corpus directory
    #[arg(long, required=true)]
    corpus_dir: PathBuf,

    /// crashes directory
    #[arg(long, required=true)]
    crashes_dir: PathBuf,
}

#[derive(Args)]
struct EvaluateUART {
    /// input file path to evaluate
    #[arg(long, required=true)]
    input_to_evaluate: PathBuf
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
    match &cli.command {
        Commands::FuzzFITParser(_args) => {
            let mfuzzer = fuzzer::MFuzzer::new_fit_fuzzer(
                slogger, 
                flogger,
                _args.corpus_dir.clone(),
                _args.crashes_dir.clone(),
                _args.initial_corpus_dir.clone(),
                _args.fit_image.clone()
            );
            mfuzzer.fuzz_fit_image();
        },
        Commands::FuzzUART(_args) => {
            let mfuzzer = fuzzer::MFuzzer::new_uart_fuzzer(
                slogger, 
                flogger,
                _args.corpus_dir.clone(),
                _args.crashes_dir.clone(),
                _args.initial_corpus_dir.clone(),
            );
            mfuzzer.fuzz_uart();
        },
        Commands::EvaluateUART(_args) => {
            let mfuzzer = fuzzer::MFuzzer::new_evaluate_uart_input(
                slogger, 
                flogger,
                _args.input_to_evaluate.clone()
            );
            mfuzzer.evaluate_uart_input();
        }
    };
}
