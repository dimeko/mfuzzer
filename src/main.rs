#[macro_use]
extern crate slog;
extern crate slog_term;
extern crate slog_async;

mod fuzzer;

pub fn main() {
    let _ = fuzzer::fuzz();
}