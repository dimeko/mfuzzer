import shutil
from git import Repo
import argparse
import os

PATCHES_DIR = None
UBOOT_DIR = None
KASAN_FILES = None
CUSTOM_FILES_DIR = None

def print_success(msg: str):
    print(f"[+] {msg}")

def print_error(msg: str):
    print(f"[-] {msg}")


def patch_uboot_files():
    # prepare to loop over the list of patches
    patches_dirs = os.listdir(PATCHES_DIR)

    # prepare uboot git repo
    repo = Repo(UBOOT_DIR)
    # pull latest changes
    repo.git.pull()
    # discard previous changes
    repo.git.checkout(".")

    for patches_dir in patches_dirs:
        dir = f"{PATCHES_DIR}/{patches_dir}"
        out_code = os.system(f"chmod +x ./{dir}/run && ./{dir}/run")
        if out_code != 0:
            print_error(f"Error patching {dir}")
        else:
            print_success(f"Success patching {dir}")

def copy_custom_files():
    cusom_files_dir = os.listdir(CUSTOM_FILES_DIR)
    locations = {}
    for f in cusom_files_dir:
        if f == "locations":
            locations_file_path = f"{CUSTOM_FILES_DIR}/{f}"
            with open(locations_file_path, "r") as loc_file:
                for loc in loc_file.readlines():
                    mapping = loc.split(":")
                    if len(mapping) == 2:
                        locations[mapping[0]] = mapping[1] if \
                                                mapping[1][-1] == "/" else \
                                                mapping[1] + "/"
                    else:
                        print_error(f"Error mapping line: {loc}")
            break

    for k, v in locations.items():
        custom_file_path = os.path.join(CUSTOM_FILES_DIR,k)
        original_file = os.path.join(UBOOT_DIR,v,k)
        if os.path.isfile(custom_file_path) and os.path.isfile(original_file):
            shutil.copy(custom_file_path, original_file)
            print_success(f"File {custom_file_path} was copied successfuly to {original_file}")


def add_kasan_build_flags():
    pass

def build_uboot():
    pass

def run():
    parser = argparse.ArgumentParser()
    parser.add_argument('--patch-dir', dest="patch_dir", help='This directory contains the coccinelle/python patches')
    parser.add_argument('-k','--kasan-files', dest="kasan_files", type=list, help='Add files to be built with KAsan', required=True)
    parser.add_argument('--uboot-dir', default=None, dest="uboot_dir", help='U-BOOT directory')
    parser.add_argument('--custom-files', dest="custom_files", help='Custom files')

    args = parser.parse_args()

    global PATCHES_DIR, UBOOT_DIR, KASAN_FILES, CUSTOM_FILES_DIR

    PATCHES_DIR = args.patch_dir
    KASAN_FILES = args.kasan_files
    UBOOT_DIR = args.uboot_dir
    CUSTOM_FILES_DIR = args.custom_files

    if UBOOT_DIR is None:
        print_error("UBOOT_DOR is empty")
        os._exit(1)

    os.environ["UBOOT_DIR"] = UBOOT_DIR

    # patch u-boot files
    patch_uboot_files()

    # add custom files to u-boot
    copy_custom_files()

    # configure files to build with KAsan
    add_kasan_build_flags()

    build_uboot()

if __name__ == "__main__":
    run()