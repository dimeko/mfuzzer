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

KASAN_BUILD_FLAGS = "CFLAGS_{obj_file} = -fsanitize=kernel-address -fno-builtin -mllvm -asan-mapping-offset=0x70700000 -mllvm -asan-instrumentation-with-call-threshold=0 -fno-stack-protector -mllvm -asan-stack-dynamic-alloca=1 -mllvm -asan-stack=1  -mllvm -asan-globals=1"
FILES_TO_BUILD_WITH_KASAN = [
    "cmd/bootm.c",
    "cmd/cpu.c",
    "common/command.c",
    "boot/bootm.c",
    "boot/image.c",
    "boot/bootflow.c",
    "boot/boot_fit.c",
    "boot/image-fit.c"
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
    print(f"[!]     {msg}")

def print_info(msg: str):
    print(f"[i]  {msg}")

def print_success(msg: str):
    print(f"[+]     {msg}")

def print_error(msg: str):
    print(f"[-]     {msg}")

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
        out_code = os.system(f"chmod +x ./{dir}/run && ./{dir}/run")
        if out_code != 0:
            print_error(f"Error using patch {dir}")
        else:
            print_success(f"Success use patch {dir}")

def copy_custom_files():
    custom_files_dir = os.listdir(f"{CUSTOM_FILES_DIR}/generic")
    target_files_dir = []
    try:
        target_files_dir = os.listdir(f"{CUSTOM_FILES_DIR}/{FUZZER_TARGET}")
    except Exception as e:
        print_error(f"Error listing fuzzer target dir: {e}")

    locations = {}
    for f in custom_files_dir:
        if f == "locations":
            locations_file_path = f"{CUSTOM_FILES_DIR}/generic/{f}"
            with open(locations_file_path, "r") as loc_file:
                for loc in loc_file.readlines():
                    mapping = loc.split(":")
                    if len(mapping) == 2:
                        locations[mapping[0]] = mapping[1] if \
                                                mapping[1][-1] == "/" else \
                                                mapping[1] + "/"
                    else:
                        print_error(f"Error mapping line: {loc}")
                loc_file.close()
            break
    for k, v in locations.items():
        custom_file_path = os.path.join(CUSTOM_FILES_DIR,"generic",k)
        original_file = os.path.join(UBOOT_DIR,v,k)
        if os.path.isfile(custom_file_path) and os.path.isfile(original_file):
            shutil.copy(custom_file_path, original_file)
            print_success(f"File {custom_file_path} was copied successfuly to {original_file}")
        else:
            print_error(f"Error copying file to U-BOOT. {custom_file_path} or {original_file} do not exist")

    for f in target_files_dir:
        if f == "locations":
            locations_file_path = f"{CUSTOM_FILES_DIR}/{FUZZER_TARGET}/{f}"
            with open(locations_file_path, "r") as loc_file:
                for loc in loc_file.readlines():
                    mapping = loc.split(":")
                    if len(mapping) == 2:
                        locations[mapping[0]] = mapping[1] if \
                                                mapping[1][-1] == "/" else \
                                                mapping[1] + "/"
                    else:
                        print_error(f"Error mapping line: {loc}")
                loc_file.close()
            break
    for k, v in locations.items():
        custom_file_path = os.path.join(CUSTOM_FILES_DIR,FUZZER_TARGET,k)
        original_file = os.path.join(UBOOT_DIR,v,k)
        if os.path.isfile(custom_file_path) and os.path.isfile(original_file):
            shutil.copy(custom_file_path, original_file)
            print_success(f"File {custom_file_path} was copied successfuly to {original_file}")
        else:
            print_error(f"Error copying file to U-BOOT. {custom_file_path} or {original_file} do not exist")
    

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

def prepare_config():
    try:
        config_file_path = os.path.join(UBOOT_DIR, CONFIG)
        print_info(f"Modifying {config_file_path}")
        replace_file_line(config_file_path, "CONFIG_BOOTDELAY", "CONFIG_BOOTDELAY=0")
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
        # pull latest changes
        #repo.git.pull()
        # discard previous changes
        repo.git.checkout(".")

        config_uboot()

        # patch u-boot files
        patch_uboot_files()

        # add custom files to u-boot
        copy_custom_files()

        # configure files to build with KAsan
        add_kasan_build_flags()

        # prepare .config 
        prepare_config()

    except Exception as e:
        print_error(f"Something wrong patching U-BOOT: {e}")
    else:
        print_success("U-BOOT was patched successfully")

if __name__ == "__main__":
    run()
