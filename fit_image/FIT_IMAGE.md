# Building the FIT image

The FIT fuzzer works on a FIT image with **external data**. `fit.itb` holds only the FIT
metadata (about 1 KB). The kernel and the device tree stay in separate files, and the fuzzer
loads each one into guest memory at its own address. The fuzzer only mutates the small FIT
header, so it never has to copy a 26 MB image around on each execution.

The image is built from [`fit.its`](fit.its) and is not stored in git.

## Files

Put these files in `fit_image/`:

| File            | What it is                                    | Where it comes from                       |
|-----------------|-----------------------------------------------|-------------------------------------------|
| `fit.its`       | FIT source (image tree source)                | this repo                                 |
| `Image`         | RISC-V Linux kernel (`arch/riscv/boot/Image`) | build Linux with `ARCH=riscv`             |
| `qemu-virt.dtb` | device tree of the QEMU `virt` machine        | `qemu-system-riscv64 -M virt,dumpdtb=...` |
| `fit.itb`       | the FIT header the fuzzer uses (generated)    | `mkimage`, see below                      |

To get the device tree of the QEMU `virt` machine:

```sh
qemu-system-riscv64 -M virt,dumpdtb=qemu-virt.dtb -m 1280M -nographic
```

## Build

Required tools: `mkimage` (`u-boot-tools`) and `dtc` (`device-tree-compiler`).

```sh
cd fit_image

# 1. Build a full FIT and move the image data out of the FIT structure (-E). Each image's data
#    goes at a fixed offset from the start of the FIT (-p): the kernel at 0x1000000, and the
#    fdt right after it.
mkimage -E -p 0x1000000 -f fit.its fit-full.itb

# 2. Keep only the FIT structure (the first `totalsize` bytes of the header) and drop the
#    padding and the data after it.
SIZE=$(python3 -c "import struct,sys; print(struct.unpack('>I', open(sys.argv[1],'rb').read(8)[4:])[0])" fit-full.itb)
head -c "$SIZE" fit-full.itb > fit.itb
rm fit-full.itb

# 3. Check it
dumpimage -l fit.itb
```

Step 1 also computes the `sha256` value for each `hash-1` node. Step 1 needs the real data to
do that, which is why `fit.its` uses `/incbin/` instead of writing `data-position` by hand.

The output of `dumpimage -l` should include:

```
 Image 0 (kernel)
  Data Size:    27408896 Bytes = ...
  Load Address: 0x80200000
 Image 1 (fdt)
  Data Size:    4342 Bytes = ...
 Default Configuration: 'conf-1'
```

### Memory layout

U-Boot runs `bootm 0x90000000`, and each external image is read from
`0x90000000 + data-position`:

| Data            | `data-position`    | Guest address | Constant in `fuzzer/fuzzer.rs` |
|-----------------|--------------------|---------------|--------------------------------|
| `fit.itb`       | -                  | `0x90000000`  | `BOOTM_FIT_IMAGE_ADDR`         |
| `Image`         | `0x1000000`        | `0x91000000`  | `BOOTM_KERNEL_IMAGE_ADDR`      |
| `qemu-virt.dtb` | `0x1000000 + size(Image)` (`0x2a23a00`) | `0x92a23a00` | `BOOTM_FDT_IMAGE_ADDR` |

> **If you use a different kernel `Image`**, the fdt's `data-position` changes, because it is
> placed right after the kernel. Check it with
> `fdtget -t x fit.itb /images/fdt data-position`, and update `BOOTM_FDT_IMAGE_ADDR` to match.

## Test with QEMU

This test boots U-Boot (built for the `fit` target, see the main README) and loads the three
files where the fuzzer would put them. The commands below assume they run from the repo root,
with U-Boot in `./u-boot`:

```sh
qemu-system-riscv64 -M virt -m 1280M -nographic \
  -bios ./u-boot/u-boot \
  -device loader,file=fit_image/fit.itb,addr=0x90000000,force-raw=on \
  -device loader,file=fit_image/Image,addr=0x91000000,force-raw=on \
  -device loader,file=fit_image/qemu-virt.dtb,addr=0x92a23a00,force-raw=on
```

A U-Boot built with the `fit` patches runs `bootm 0x90000000` by itself. With a plain U-Boot,
press a key to stop autoboot and type `bootm 0x90000000`. Exit QEMU with `Ctrl-A X`.

Expected output:

```
## Loading kernel (any) from FIT Image at 90000000 ...
   Using 'conf-1' configuration
   Trying 'kernel' kernel subimage
     Data Start:   0x91000000
   ...
   Verifying Hash Integrity ... sha256+ OK
## Loading fdt (any) from FIT Image at 90000000 ...
   Trying 'fdt' fdt subimage
     Data Start:   0x92a23a00
   ...
   Verifying Hash Integrity ... sha256+ OK
   Booting using the fdt blob at 0x92a23a00
   Loading Kernel Image to 80200000
   Loading Device Tree to ... OK

Starting kernel ...
```

If both hashes show `sha256+ OK`, the FIT and the external data are in the right place.

After `Starting kernel ...`, U-Boot crashes with `Unhandled exception: Environment call from
M-mode`. This is expected. `qemu-riscv64_defconfig` builds an M-mode U-Boot with no OpenSBI
underneath, so Linux's first SBI call has nothing to handle it. The fuzzer stops before this
point (see the `exit_ok` breakpoints in `config.yaml`).

## Running the fuzzer

The `justfile` already points at these files:

```sh
just fuzz fit
```

That runs `--fit-image ./fit_image/fit.itb --kernel-image ./fit_image/Image --fdt-image ./fit_image/qemu-virt.dtb`.
