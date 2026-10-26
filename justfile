# mfuzzer task runner. Run `just` or `just --list` to see all recipes.
#
# Variables can be overridden on the command line or via the environment, e.g.
#   just profile=release fuzz fit
#   UBOOT_PATH=../u-boot-debug just build-uboot

uboot     := env("UBOOT_PATH", "u-boot")
# U-Boot ELF that the fuzzer boots
kernel    := env("KERNEL", uboot + "/u-boot")
cc        := env("CC_COMPILER", "clang-19")
timeout   := env("RUNNER_TIMEOUT", "200")
log_level := env("LOG_LEVEL", "debug")
config    := env("MFUZZER_CONFIG", "./config.yaml")
# debug | release
profile   := env("PROFILE", "debug")

bin       := "./target/" + profile + "/mfuzzer"
fit_image := "./external_image_files/fit.itb"
kernel_image := "./external_image_files/Image"
fdt_image := "./external_image_files/qemu-virt.dtb"
results   := "./results"
python    := "./patcher/venv/bin/python3"

cargo_profile := if profile == "release" { "--release" } else if profile == "debug" { "" } else { error("profile must be 'debug' or 'release'") }
common        := "--timeout " + timeout + " --log-level " + log_level + " --config " + config + " --kernel " + kernel

[private]
default:
    @just --list

# Patch U-Boot for a fuzzing target (uart | fit)
[group('uboot')]
patch target:
    {{python}} ./patcher/patch_uboot.py \
        --fuzzer-target {{target}} \
        --patch-dir ./patcher/patches \
        --uboot-dir {{uboot}} \
        --custom-files ./patcher/custom-uboot-files

# Build U-Boot (configure it first, e.g. `make CROSS_COMPILE=riscv64-linux-gnu- qemu-riscv64_defconfig`)
[group('uboot')]
build-uboot:
    make -C {{uboot}} \
        HOSTCC={{cc}} \
        CC={{cc}} \
        CROSS_COMPILE=riscv64-unknown-linux-gnu- \
        GCC_TOOLCHAIN_DIR=/usr/riscv64-linux-gnu/bin/

# Build the fuzzer with the selected profile; extra args go to cargo
[group('build')]
build-fuzzer *cargo_args:
    cargo build {{cargo_profile}} {{cargo_args}}

# Build U-Boot and the fuzzer
[group('build')]
build: build-uboot build-fuzzer

# Start a fuzzing campaign (uart | fit)
[group('run')]
fuzz target: build-fuzzer
    {{ if target == "fit" { \
        bin + " " + common + " fuzz-fit --input ./corpus/fit --output " + results + \
        " --fit-image " + fit_image + " --kernel-image " + kernel_image  + " --fdt-image " + fdt_image  \
    } else if target == "uart" { \
        bin + " " + common + " fuzz-uart --input ./corpus/uart --output " + results \
    } else { error("target must be 'uart' or 'fit'") } }}

# Evaluate a single input on the UART target
[group('run')]
eval-uart input: build-fuzzer
    {{bin}} {{common}} evaluate-uart --input {{input}}

# Evaluate a single input placed at <offset> with <length> in the FIT image
[group('run')]
eval-fit input offset length: build-fuzzer
    {{bin}} {{common}} evaluate-fit \
        --input {{input}} \
        --offset {{offset}} \
        --length {{length}} \
        --fit-image {{fit_image}}

# Dump the coverage map of a campaign corpus (uart | fit)
[group('run')]
coverage target corpus: build-fuzzer
    {{ if target == "fit" { \
        bin + " " + common + " dump-coverage-fit --corpus-folder " + corpus + " --fit-image " + fit_image \
    } else if target == "uart" { \
        bin + " " + common + " dump-coverage-uart --corpus-folder " + corpus \
    } else { error("target must be 'uart' or 'fit'") } }}
