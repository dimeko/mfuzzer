Crashing breakpoint supposed to have been set with relocation rtaken into account:

```text
Device 0: unknown device
starting USB...
No USB controllers found
No ethernet found.
No ethernet found.
Before setting input
breakpoint hit!
Devices = ["timer", "cpu_common", "cpu", "riscv_mtimer", "riscv_sifive_plic", "fw_cfg", "0000:00:00.0/gpex_root", "PCIHost", "PCIBUS", "serial", "goldfish_rtc", "pflash_cfi01", "pflash_cfi01", "virt_acpi_build"]
input: [98, 100, 105, 110, 102, 111]
LIBAFL_FUZZ_INPUT_CONTROLLED at 0x800a125c
do_reset at 0x8002a1c4
writing to physical memory
[Objective #0] run time: 0s, clients: 1, corpus: 0, objectives: 1, executions: 1, exec/sec: 0.000
input: [112, 114, 105, 110, 116, 101, 110, 118]
LIBAFL_FUZZ_INPUT_CONTROLLED at 0x800a125c
do_reset at 0x8002a1c4
writing to physical memory
[Objective #0] run time: 1s, clients: 1, corpus: 0, objectives: 2, executions: 2, exec/sec: 0.000
We imported 0 inputs from disk.

thread 'main' panicked at src/fuzzer.rs:390:14:
called `Result::unwrap()` on an `Err` value: Empty("No entries in corpus. This often implies the target is not properly instrumented.",    0: libafl_bolts::Error::empty
             at /home/dimeko/thesis-papei/LibAFL/libafl_bolts/src/lib.rs:403:34

```
