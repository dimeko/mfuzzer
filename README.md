## mfuzzer (fuzzing U-Boot)

`mfuzzer` is a fuzzer dedicated to to fuzzing U-Boot. Currently it is focused on testing the UART and the FIT image parser. Other testing areas of the bootloader can be added in the future.

The fuzzer is based on LibAFL meaning, the feedback, the executor, the testing harness and of course Qemu, are all part of the [LibAFL](https://github.com/aflplusplus/libafl) universe. The fuzzer is built to fuzz UART and FIT parser with each using a distinct and specialized method.

Below is the process each technique follows:

UART: 
1. Patch the `getchar` U-Boot function which gets input from UART
2. Build the patched U-Boot.
3. Run the fuzzer and stop on the breakpoint set on U-Boot's `cli_loop` function.
4. Load the input in a buffer inside U-Boot, which the patched `getchar` asks for input
5. Continue U-Boot execution and let it pull bytes from the buffer
6. Monitor if there are breakpoints hit and report a crash if the `KASan` breakpoint is reached.
7. Repeat from step 4.

FIT: 
1. Patch U-Boot with KASan dlmalloc.
2. Build the patched U-Boot with the autoboot command set to `CONFIG_BOOTCOMMAND=\"bootm 0x90000000\`
3. Run the fuzzer, stop on the breakpoint set on U-Boot's `do_bootm` function.
4. Load the FIT, the kernel and fdt images in Qemu's memory.
5. Continue U-Boot execution and let it execute the boot command.
6. Monitor if there are breakpoints hit and report a crash if the `KASan` breakpoint is reached.
7. Repeat from step 4.

#### Patch and build U-Boot

First patch U-Boot with the fuzzer you want.
```bash
just patch fit|uart
```
This will pull the latest U-Boot, patch and replace source files

Then build:
```bash
just build-uboot
# and the fuzzer 
# just build-fuzzer
```

#### Fuzz

First check the `config.yaml` and configure symbols you want to set breakpoints.
Then run the fuzzing compaign:
```bash
just fuzz fit|uart
```

#### Coverage plotting

You can plot an entire fuzzing compaign generated corpus using the coverage plotter. 
```bash
python3 coverage_plotter/main.py --output-dir <./your_output_dir> results/corpus
```
This will create some `.png` files with the coverage progression of the campaign

Thesis can be found [here](https://dione.lib.unipi.gr/items/3d305d3b-adc5-44e7-b47d-a7d0e694484e).
