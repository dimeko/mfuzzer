from git import Repo
import argparse
import os

PATCHES_DIR = None
UBOOT_DIR = None
KASAN_FILES = None


def print_success(msg: str):
    print(f"[+] {msg}")

def print_error(msg: str):
    print(f"[-] {msg}")


def run():
    parser = argparse.ArgumentParser()
    parser.add_argument('--patch-dir', dest="patch_dir", help='This directory contains the coccinelle/python patches')
    parser.add_argument('-k','--kasan-files', dest="kasan_files", type=list, help='Add files to be built with KAsan', required=True)
    parser.add_argument('--uboot-dir', dest="uboot_dir", help='U-BOOT directory')

    args = parser.parse_args()

    global PATCHES_DIR, UBOOT_DIR, KASAN_FILES

    PATCHES_DIR = args.patch_dir
    KASAN_FILES = args.kasan_files
    UBOOT_DIR = args.uboot_dir

    os.environ["UBOOT_DIR"] = UBOOT_DIR

    # patch u-boot files
    patch_uboot_files()

    # add custom files to u-boot
    # ...

    # configure files to build with KAsan
    # ...

    # build ...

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


if __name__ == "__main__":
    run()