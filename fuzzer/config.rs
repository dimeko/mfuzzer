use serde::Deserialize;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// Default location of the fuzzer's configuration file
pub const DEFAULT_CONFIG_PATH: &'static str = "./config.yaml";

/// The fuzzer's configuration, loaded from a YAML file
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub breakpoints: Breakpoints,
}

/// One set of breakpoints for every fuzzer command
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Breakpoints {
    pub fuzz_uart: BreakpointSet,
    pub evaluate_uart: BreakpointSet,
    pub dump_coverage_uart: BreakpointSet,
    pub fuzz_fit: BreakpointSet,
    pub evaluate_fit: BreakpointSet,
    pub dump_coverage_fit: BreakpointSet,
}

/// U-Boot symbols that end an execution. Hitting an `exit_ok` symbol is a normal exit (ExitKind::Ok),
/// hitting a `crash` symbol is reported as a crash (ExitKind::Crash)
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BreakpointSet {
    #[serde(default)]
    pub exit_ok: Vec<String>,
    #[serde(default)]
    pub crash: Vec<String>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("Could not read config file {}: {e}", path.display()))?;
        let config: Config = serde_yaml::from_str(&content)
            .map_err(|e| format!("Could not parse config file {}: {e}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        let b = &self.breakpoints;
        for (command, set) in [
            ("fuzz_uart", &b.fuzz_uart),
            ("evaluate_uart", &b.evaluate_uart),
            ("dump_coverage_uart", &b.dump_coverage_uart),
            ("fuzz_fit", &b.fuzz_fit),
            ("evaluate_fit", &b.evaluate_fit),
            ("dump_coverage_fit", &b.dump_coverage_fit),
        ] {
            set.validate().map_err(|e| format!("breakpoints.{command}: {e}"))?;
        }
        Ok(())
    }
}

impl BreakpointSet {
    fn validate(&self) -> Result<(), String> {
        let mut seen = HashSet::new();
        for symbol in self.exit_ok.iter().chain(self.crash.iter()) {
            if symbol.trim().is_empty() {
                return Err(String::from("empty symbol name"));
            }
            // The same address can not be both an ok and a crash exit
            if !seen.insert(symbol) {
                return Err(format!("symbol {symbol:?} is listed more than once"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"
breakpoints:
  fuzz_uart:      { exit_ok: [do_reset], crash: [kasan_bug_report_breakpoint] }
  evaluate_uart:  { exit_ok: [do_reset] }
  dump_coverage_uart: {}
  fuzz_fit:       { crash: [kasan_bug_report_breakpoint] }
  evaluate_fit:   { exit_ok: [], crash: [] }
  dump_coverage_fit: { exit_ok: [reset_cpu] }
"#;

    fn parse(yaml: &str) -> Result<Config, String> {
        let config: Config = serde_yaml::from_str(yaml).map_err(|e| e.to_string())?;
        config.validate()?;
        Ok(config)
    }

    #[test]
    fn parses_valid_config() {
        let config = parse(VALID).unwrap();
        assert_eq!(config.breakpoints.fuzz_uart.exit_ok, vec!["do_reset"]);
        assert_eq!(config.breakpoints.fuzz_uart.crash, vec!["kasan_bug_report_breakpoint"]);
        assert!(config.breakpoints.evaluate_uart.crash.is_empty());
        assert!(config.breakpoints.dump_coverage_uart.exit_ok.is_empty());
    }

    #[test]
    fn rejects_symbol_in_both_lists() {
        let yaml = VALID.replace("evaluate_uart:  { exit_ok: [do_reset] }", "evaluate_uart: { exit_ok: [do_reset], crash: [do_reset] }");
        assert!(parse(&yaml).unwrap_err().contains("evaluate_uart"));
    }

    #[test]
    fn rejects_unknown_and_missing_keys() {
        assert!(parse(&VALID.replace("exit_ok: [reset_cpu]", "exit_okk: [reset_cpu]")).is_err());
        assert!(parse(&VALID.replace("  dump_coverage_fit: { exit_ok: [reset_cpu] }\n", "")).is_err());
    }

    #[test]
    fn rejects_empty_and_repeated_symbols() {
        assert!(parse(&VALID.replace("exit_ok: [reset_cpu]", "exit_ok: [\" \"]")).unwrap_err().contains("dump_coverage_fit"));
        // Listed twice in the same list
        assert!(parse(&VALID.replace("exit_ok: [reset_cpu]", "exit_ok: [reset_cpu, reset_cpu]")).unwrap_err().contains("more than once"));
    }

    #[test]
    fn load_reports_the_config_path() {
        let path = Path::new("./does/not/exist.yaml");
        assert!(Config::load(path).unwrap_err().contains("does/not/exist.yaml"));
    }

    #[test]
    fn repo_config_is_valid() {
        Config::load(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/config.yaml"))).unwrap();
    }
}
