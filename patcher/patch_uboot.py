import shutil
import pathlib
from git import Repo
import argparse
import os

# ------ consts ------
MAKEFILE = "Makefile"
CONFIG = ".config"
# --------------------

PATCHES_DIR = None
UBOOT_DIR = None
CUSTOM_FILES_DIR = None
FUZZER_TARGET = None

# ------ KASan memory layout ------
# This is the only place the layout is defined. It goes to the compiler flags below and to the
# generated include/kasan_layout.h that U-Boot uses (see write_kasan_layout_header).
#
# U-Boot is told that it has KASAN_COVERED_SIZE of RAM (patches/generic/dram), the shadow lives in
# the RAM right after it, which QEMU has but U-Boot never sees, so nothing in U-Boot (LMB, relocation,
# bootm, ...) can hand it out. QEMU must be started with more RAM than COVERED + SHADOW, since it
# places its DTB at the end of RAM (fuzzer/fuzzer.rs uses -m 1280M).
#
#   0x80000000 +-----------------------------+
#              | RAM visible to U-Boot (1GB) |  <- covered by KASan
#   0xc0000000 +-----------------------------+
#              | KASan shadow (128MB)        |
#   0xc8000000 +-----------------------------+
#              | unused, QEMU DTB at the end |
#   0xd0000000 +-----------------------------+
KASAN_SHADOW_SCALE_SHIFT = 3
KASAN_COVERED_START = 0x80000000
KASAN_COVERED_SIZE = 0x40000000
KASAN_SHADOW_START = KASAN_COVERED_START + KASAN_COVERED_SIZE
KASAN_SHADOW_SIZE = KASAN_COVERED_SIZE >> KASAN_SHADOW_SCALE_SHIFT
# shadow(addr) = (addr >> 3) + KASAN_SHADOW_OFFSET, so that shadow(KASAN_COVERED_START) == KASAN_SHADOW_START
KASAN_SHADOW_OFFSET = KASAN_SHADOW_START - (KASAN_COVERED_START >> KASAN_SHADOW_SCALE_SHIFT)
KASAN_LAYOUT_HEADER = "include/kasan_layout.h"
# ---------------------------------

KASAN_BUILD_FLAGS = "CFLAGS_{obj_file} = -fsanitize=kernel-address -fno-builtin -mllvm -asan-mapping-offset=" + hex(KASAN_SHADOW_OFFSET) + " -mllvm -asan-instrumentation-with-call-threshold=0 -fno-stack-protector -mllvm -asan-stack=1 -mllvm -asan-globals=1"
FILES_TO_BUILD_WITH_KASAN = [
    "cmd/bdinfo.c",
    "cmd/bootm.c",
    "cmd/cpu.c",
    "common/command.c",
    "common/cli_hush.c",
    "boot/bootm.c",
    "boot/image.c",
    "boot/bootflow.c",
    "boot/boot_fit.c",
    "boot/image-fit.c",
    "boot/image-sig.c",
    "boot/image-fit-sig.c"
]

def replace_file_line(filepath: str, search_text: str, replace_text: str):
    with open(filepath, "r") as file:
        lines = file.readlines()
        file.close()

    with open(filepath, "w") as file:
        for line in lines:
            if search_text in line:
                file.write(replace_text + "\n")
            else:
                file.write(line)
        file.close()

def print_warning(msg: str):
    print(f"[!]  {msg}")

def print_info(msg: str):
    print(f"[i]  {msg}")

def print_success(msg: str):
    print(f"[+]  {msg}")

def print_error(msg: str):
    print(f"[-]  {msg}")

def config_uboot():
    os.system(f"make -C {UBOOT_DIR} clean")
    os.system(f"make -C {UBOOT_DIR} qemu-riscv64_defconfig")

def patch_uboot_files():
    # prepare to loop over the list of patches
    patches_dirs = os.listdir(f"{PATCHES_DIR}/generic")
    target_patches = []
    try:
        target_patches = os.listdir(f"{PATCHES_DIR}/{FUZZER_TARGET}")
    except Exception as e:
        print_error(f"Error listing fuzzer target dir: {e}")

    for patches_dir in patches_dirs:
        dir = f"{PATCHES_DIR}/generic/{patches_dir}"
        out_code = os.system(f"chmod +x ./{dir}/run && ./{dir}/run")
        if out_code != 0:
            print_error(f"Error using patch {dir}")
        else:
            print_success(f"Success use patch {dir}")

    for patches_dir in target_patches:
        dir = f"{PATCHES_DIR}/{FUZZER_TARGET}/{patches_dir}"
        print_info(f"Running patch: {dir}")
        out_code = os.system(f"chmod +x ./{dir}/run && ./{dir}/run")
        if out_code != 0:
            print_error(f"Error using patch {dir}")
        else:
            print_success(f"Success use patch {dir}")


def _copy_custom_files_from_folder(folder_name: str):
    custom_files_dir = os.listdir(f"{CUSTOM_FILES_DIR}/{folder_name}")
    locations = {}
    for f in custom_files_dir:
        if f == "locations":
            locations_file_path = f"{CUSTOM_FILES_DIR}/{folder_name}/{f}"
            with open(locations_file_path, "r") as loc_file:
                for loc in loc_file.readlines():
                    mapping = loc.split(":")
                    if len(mapping) == 2:
                        locations[mapping[0]] = (mapping[1] if \
                                                mapping[1][-1] == "/" else \
                                                mapping[1] + "/").replace("\n", "")
                    else:
                        print_error(f"Error mapping line: {loc}")
                loc_file.close()
            break

    for k, v in locations.items():
        custom_file_path = os.path.join(CUSTOM_FILES_DIR,folder_name,k)
        original_file = os.path.join(UBOOT_DIR,v,k)
        if os.path.isfile(custom_file_path):
            if not os.path.isfile(original_file):
                f = open(original_file, "w")
                f.close()
            shutil.copy(custom_file_path, original_file)
            print_success(f"File {custom_file_path} was copied successfuly to {original_file}")
        else:
            print_error(f"Error copying file to U-BOOT. {custom_file_path} does not exist")

def copy_custom_files():
    try:
        _copy_custom_files_from_folder("generic")
        _copy_custom_files_from_folder(FUZZER_TARGET)
    except Exception as e:
        print_error(f"Something wrong copying custom files: {e}")

def add_kasan_build_flags():
    for file_path in FILES_TO_BUILD_WITH_KASAN:
        last_slash_idx = file_path.rfind("/")
        path = file_path[:last_slash_idx]
        file = file_path[last_slash_idx:]
        build_flags = KASAN_BUILD_FLAGS.format(obj_file=f"{pathlib.Path(file).stem}.o")
        print_info(f"KAsan build flags for {file_path}: {build_flags}")
        makefile_path = os.path.join(UBOOT_DIR, path, MAKEFILE)
        try:
            makefile = open(makefile_path, "+a")
            makefile.write(build_flags+"\n")
            makefile.close()
        except Exception as e:
            print_error(f"Error writing to {makefile_path}, moving on ... (error: {e})")
            continue
    
    print_info("Finished writing KAsan build flags on Makefiles")

def write_kasan_layout_header():
    header_path = os.path.join(UBOOT_DIR, KASAN_LAYOUT_HEADER)
    with open(header_path, "w") as header:
        header.write(f"""/* Generated by mfuzzer/patcher/patch_uboot.py, do not edit */
#ifndef __KASAN_LAYOUT_H
#define __KASAN_LAYOUT_H

#define KASAN_SHADOW_SCALE_SHIFT {KASAN_SHADOW_SCALE_SHIFT}
/* RAM that U-Boot is allowed to use and KASan checks */
#define KASAN_COVERED_START {KASAN_COVERED_START:#x}UL
#define KASAN_COVERED_SIZE {KASAN_COVERED_SIZE:#x}UL
#define KASAN_COVERED_END (KASAN_COVERED_START + KASAN_COVERED_SIZE)
/* Shadow memory, right after the covered RAM, hidden from U-Boot */
#define KASAN_SHADOW_START {KASAN_SHADOW_START:#x}UL
#define KASAN_SHADOW_SIZE {KASAN_SHADOW_SIZE:#x}UL
#define KASAN_SHADOW_END (KASAN_SHADOW_START + KASAN_SHADOW_SIZE)
/* Must match -asan-mapping-offset of the instrumented files */
#define KASAN_SHADOW_OFFSET {KASAN_SHADOW_OFFSET:#x}UL

#endif /* __KASAN_LAYOUT_H */
""")
    print_success(f"KAsan layout written to {header_path} (shadow {KASAN_SHADOW_START:#x}-{KASAN_SHADOW_START + KASAN_SHADOW_SIZE:#x}, offset {KASAN_SHADOW_OFFSET:#x})")

def prepare_config():
    try:
        config_file_path = os.path.join(UBOOT_DIR, CONFIG)
        print_info(f"Modifying {config_file_path}")
        replace_file_line(config_file_path, "CONFIG_BOOTDELAY", "CONFIG_BOOTDELAY=0")
        if FUZZER_TARGET == "fit":
            replace_file_line(config_file_path, "CONFIG_BOOTCOMMAND", "CONFIG_BOOTCOMMAND=\"bootm 0x90000000\"")
    except Exception as e:
        print_error(f"Error modifying .config: {e}")
    else:
        print_success("Successfully modified .config")

def run():
    parser = argparse.ArgumentParser()
    parser.add_argument('--fuzzer-target', dest="fuzzer_target", help='Choose one of the available fuzzing targets uart|fit')
    parser.add_argument('--patch-dir', dest="patch_dir", help='This directory contains the coccinelle/python patches')
    parser.add_argument('--uboot-dir', default=None, dest="uboot_dir", help='U-BOOT directory')
    parser.add_argument('--custom-files', dest="custom_files", help='Custom files')

    args = parser.parse_args()

    global PATCHES_DIR, UBOOT_DIR, CUSTOM_FILES_DIR, FUZZER_TARGET

    PATCHES_DIR = args.patch_dir
    UBOOT_DIR = args.uboot_dir
    CUSTOM_FILES_DIR = args.custom_files
    FUZZER_TARGET = args.fuzzer_target

    if UBOOT_DIR is None:
        print_error("UBOOT_DIR is empty")
        os._exit(1)

    UBOOT_DIR = os.path.abspath(UBOOT_DIR)

    os.environ["UBOOT_DIR"] = UBOOT_DIR

    try:
        print_info("Discarding all previous changes ...")
        # prepare uboot git repo
        repo = Repo(UBOOT_DIR)
        # discard previous changes
        repo.git.checkout(".")
        repo.git.clean("-fd")
        # pull latest changes
        print_info("Pulling latest changes...")
        res = repo.git.pull()
        # print(res)

        config_uboot()

        # patch u-boot files
        patch_uboot_files()

        # add custom files to u-boot
        copy_custom_files()

        # configure files to build with KAsan
        add_kasan_build_flags()

        # KAsan shadow memory layout, used by dlmalloc.c and the dram patch
        write_kasan_layout_header()

        # prepare .config 
        prepare_config()

    except Exception as e:
        print_error(f"Something wrong patching U-BOOT: {e}")
    else:
        print_success("U-BOOT was patched successfully")

if __name__ == "__main__":
    run()
