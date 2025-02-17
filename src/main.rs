mod fuzzer;

pub fn main() {
    let _ = fuzzer::fuzz();
}