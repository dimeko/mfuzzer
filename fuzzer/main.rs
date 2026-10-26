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
    FuzzFIT {
        #[command(flatten)]
        fit: FitImages,
        /// The initial corpus directory
        #[arg(short, long)]
        input: PathBuf,
        /// The output directory
        #[arg(short, long)]
        output: PathBuf,
    },

    /// Run UART fuzzer
    FuzzUART {
        /// The initial corpus directory
        #[arg(short, long)]
        input: PathBuf,
        /// The output directory
        #[arg(short, long)]
        output: PathBuf,
    },

    /// Evaluate one input on UART
    EvaluateUART {
        /// Input file path to evaluate
        #[arg(short, long)]
        input: PathBuf,
    },

    /// Evaluate one input on FIt parser
    EvaluateFIT {
        #[command(flatten)]
        fit: FitImages,
        /// Input file path to evaluate
        #[arg(short, long)]
        input: PathBuf,
        /// FIT image offset to set input to
        #[arg(short, long)]
        offset: usize,
        /// FIT image input length to set input to
        #[arg(short, long)]
        length: usize,
    },

    /// Dump coverage map of FIT tests
    DumpCoverageFIT {
        #[command(flatten)]
        fit: FitImages,
        /// The folder containing the corpus files
        #[arg(short, long)]
        corpus_folder: PathBuf,
    },

    /// Dump coverage map of UART tests
    DumpCoverageUART {
        /// The folder containing the corpus files
        #[arg(short, long)]
        corpus_folder: PathBuf,
    },
}

/// The images loaded to the emulator by the FIT commands
#[derive(Args)]
pub struct FitImages {
    /// The FIT image to load to the emulator
    #[arg(long)]
    pub fit_image: PathBuf,

    /// The Kernel image to load to the emulator, for a FIT with external data
    #[arg(short, long)]
    pub kernel_image: Option<PathBuf>,

    /// The FDT image to load to the emulator, for a FIT with external data
    #[arg(long)]
    pub fdt_image: Option<PathBuf>,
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
    let bp = config.breakpoints;
    let mfuzzer = |breakpoints| fuzzer::MFuzzer::new(slogger, flogger, cli.timeout, cli.kernel, breakpoints);
    match cli.command {
        Commands::FuzzFIT { fit, input, output } => mfuzzer(bp.fuzz_fit).fuzz(Some(&fit), &input, &output),
        Commands::FuzzUART { input, output } => mfuzzer(bp.fuzz_uart).fuzz(None, &input, &output),
        Commands::EvaluateUART { input } => mfuzzer(bp.evaluate_uart).evaluate(None, &input),
        Commands::EvaluateFIT { fit, input, offset, length } => mfuzzer(bp.evaluate_fit).evaluate(Some((&fit, offset, length)), &input),
        Commands::DumpCoverageFIT { fit, corpus_folder } => mfuzzer(bp.dump_coverage_fit).coverage_dump(Some(&fit), &corpus_folder),
        Commands::DumpCoverageUART { corpus_folder } => mfuzzer(bp.dump_coverage_uart).coverage_dump(None, &corpus_folder),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_evaluate_fit() {
        let cli = Cli::try_parse_from([
            "mfuzzer", "--log-level", "debug", "--kernel", "u-boot/u-boot",
            "evaluate-fit", "--input", "in", "--offset", "16", "--length", "4", "--fit-image", "fit.itb",
        ]).unwrap();
        assert_eq!(cli.timeout, 50);
        assert_eq!(cli.config, PathBuf::from(config::DEFAULT_CONFIG_PATH));
        let Commands::EvaluateFIT { fit, input, offset, length } = cli.command else { panic!("not evaluate-fit") };
        assert_eq!((input, offset, length), (PathBuf::from("in"), 16, 4));
        assert_eq!(fit.fit_image, PathBuf::from("fit.itb"));
        assert!(fit.kernel_image.is_none() && fit.fdt_image.is_none());
    }

    #[test]
    fn fit_commands_require_a_fit_image() {
        let args = ["mfuzzer", "--log-level", "info", "--kernel", "u-boot", "fuzz-fit", "--input", "in", "--output", "out"];
        assert!(Cli::try_parse_from(args).is_err());
    }
}
