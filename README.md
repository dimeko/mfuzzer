#### mfuzzer (fuzzing U-Boot)

`mfuzzer` currently uses the `sync_exit` `LibAFL` api. We have instrumented U-Boot (manually) and manage the fuzzing lifecycle through the target application itself.

Ideally we would manage the target with breakpoints set from the fuzzer but U-Boot performs the relocation stage and the symbols are being moved to higher addresses. As a result we find a difficult time in resolving the correct symbol addresses even if we know `relcaddr` and `reloc_offset`.

TODO:
- (try to) switch to the breakpoints technique, where we are going to set the breakpoints from the fuzzer without having to instrument the target manually.
- Fuzz commands (bootz, booti, bootm etc)

#### Build u-boot
```bash
make qemu-riscv64_defconfig
make CC=clang-19 HOSTCC=clang-19 CROSS_COMPILE=riscv64-unknown-linux-gnu- GCC_TOOLCHAIN_DIR=/opt/riscv/bin/
```

### How to create a dummy image for snapshots

LibAFL/fuzzers/full_system/qemu_baremetal/Justfile: 
```Makefile
image: target_dir
    qemu-img create -f qcow2 {{DUMMY_IMG}} 32M
```

### UART crash analysis

First crash with havoc mutation log:
```
0xb990524713ee443e: "0x90000000", " -> breakpoint address 2147625554 -> kasan_bug_report_breakpoint crash -> result Crash -> execution 105 -> elapsed time 248.036074865s"
```

Crash file: `cat final-results/uart_2h_mutators:ht/crashes/40248ed57d8a8bf6`

### Commands to reproduce inputs with U-Boot

Patch U-Boot
```bash
UBOOT_PATH=../u-boot-original/u-boot/ cargo make patch_uboot_uart
```

Set the autoboot command to:
```
CONFIG_BOOTCOMMAND="?.��	��;;�������N�I	���s���c4�"
```

The above input, in a KASan patched U-Boot, triggers kasan_bug_report.

Run U-Boot and gdb-multiarch to debug:
```bash
qemu-system-riscv64 -nographic -M virt -m 1280M -bios u-boot-debug/u-boot -s -S
``` 

```bash
cd <u-boot_binary_folder>
gdb-multiarch -f u-boot -ex "target extended-remote :1234" -ex "b autoboot_command" -ex "b kasan_bug_report" -ex "b done_word"
```