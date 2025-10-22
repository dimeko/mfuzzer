import argparse
import os
import shutil

LIBAFL_QEMU_WRAPPER_LIB_IMPORT = "#include <libafl_qemu_wrapper.h>"
LIBAFL_QEMU_WRAPPER_MAKEFILE_INSTRUCTION = "obj-y += libafl_qemu_wrapper.o"
ACTION = "action"
ARGS = "args"

U_BOOT_REL_PATH = "../u-boot-clean"

# /home/dimeko/thesis-papei/u-boot/common/cli_hush.c
# /home/dimeko/thesis-papei/u-boot/common/cli_simple.c
# /home/dimeko/thesis-papei/u-boot/arch/riscv/lib/interrupts.c
# /home/dimeko/thesis-papei/u-boot/common/console.c
# /home/dimeko/thesis-papei/u-boot/common/main.c
# /home/dimeko/thesis-papei/u-boot/drivers/sysreset/sysreset-uclass.c
# /home/dimeko/thesis-papei/u-boot/lib/panic.c
# /home/dimeko/thesis-papei/u-boot/common/Makefile

def append_to_end_of_file(filepath: str, text: str):
    with open(filepath, "a") as file:
        file.write(text + "\n")

def insert_at_start_of_file(filepath: str, text: str):
    with open(filepath, "r+") as file:
        content = file.read()
        file.seek(0)
        file.write(text + "\n" + content) 

def append_after_string(filepath: str, text: str, search_string: str,):
    with open(filepath, "r") as file:
        lines = file.readlines()
        
    with open(filepath, "w") as file:
        for line in lines:
            file.write(line)
            if search_string in line:
                file.write(text + "\n")

def prepend_before_string(filepath: str, text: str, search_string: str,):
    with open(filepath, "r") as file:
        lines = file.readlines()

    with open(filepath, "w") as file:
        for line in lines:
            if search_string in line:
                file.write(text + "\n")
            file.write(line)
                
def replace_string(filepath: str, text: str, replace_string: str,):
    with open(filepath, "r") as file:
        lines = file.readlines()

    with open(filepath, "w") as file:
        for line in lines:
            if replace_string in line:
                file.write(text + "\n")
            else:
                file.write(line)
                
def replace_string_after_string(filepath: str, text: str, replace_string: str, replace_after: str):
    with open(filepath, "r") as file:
        lines = file.readlines()

    with open(filepath, "w") as file:
        for line in lines:
            if replace_string in line:
                file.write(text + "\n")
            else:
                file.write(line)

def copy_file(source_file: str, destination_path: str):
    try:
        shutil.copy(source_file, destination_path)
        print(f"File '{source_file}' successfully copied to '{destination_path}'")
    except FileNotFoundError:
        print("Error: Source file not found.")
    except PermissionError:
        print("Error: Permission denied.")
    except Exception as e:
        print(f"Unexpected error: {e}")
        # if (gd->arch.resume) {

PATCHING_ACTIONS = [
    {
        ACTION: prepend_before_string,
        ARGS: [f"{U_BOOT_REL_PATH}/common/board_f.c", "gd->relocaddr = CONFIG_TEXT_BASE;\n gd->reloc_off = 0x0;", "relocate_code(gd->start_addr_sp, gd->new_gd, gd->relocaddr);"]
    },
    {
        ACTION: replace_string_after_string,
        ARGS: [f"{U_BOOT_REL_PATH}/common/board_f.c", "if (0)", "if (gd->flags & GD_FLG_SKIP_RELOC)", "static int jump_to_copy(void)"]
    },
    # {
    #     ACTION: copy_file,
    #     ARGS: ["./harness/main.c", f"{U_BOOT_REL_PATH}/common/main.c"]
    # },
    # {
    #     ACTION: copy_file,
    #     ARGS: ["./harness/libafl_qemu_wrapper.c", f"{U_BOOT_REL_PATH}/common/libafl_qemu_wrapper.c"]
    # },
    # {
    #     ACTION: copy_file, 
    #     ARGS: ["./harness/libafl_qemu_wrapper.h", f"{U_BOOT_REL_PATH}/include/libafl_qemu_wrapper.h"]
    # },
    # {
    #     ACTION: insert_at_start_of_file,
    #     ARGS: [f"{U_BOOT_REL_PATH}/common/cli_hush.c", LIBAFL_QEMU_WRAPPER_LIB_IMPORT],
    # },
    # {
    #     ACTION: insert_at_start_of_file,
    #     ARGS: [f"{U_BOOT_REL_PATH}/common/cli_simple.c", LIBAFL_QEMU_WRAPPER_LIB_IMPORT],
    # },
    # {
    #     ACTION: insert_at_start_of_file,
    #     ARGS: [f"{U_BOOT_REL_PATH}/arch/riscv/lib/interrupts.c", LIBAFL_QEMU_WRAPPER_LIB_IMPORT],
    # },
    # {
    #     ACTION: insert_at_start_of_file,
    #     ARGS: [f"{U_BOOT_REL_PATH}/common/console.c", LIBAFL_QEMU_WRAPPER_LIB_IMPORT],
    # },
    # {
    #     ACTION: insert_at_start_of_file,
    #     ARGS: [f"{U_BOOT_REL_PATH}/common/main.c", LIBAFL_QEMU_WRAPPER_LIB_IMPORT],
    # },
    # {
    #     ACTION: insert_at_start_of_file,
    #     ARGS: [f"{U_BOOT_REL_PATH}/common/command.c", LIBAFL_QEMU_WRAPPER_LIB_IMPORT],
    # },
    # {
    #     ACTION: insert_at_start_of_file,
    #     ARGS: [f"{U_BOOT_REL_PATH}/lib/panic.c", LIBAFL_QEMU_WRAPPER_LIB_IMPORT],
    # },
    # {
    #     ACTION: insert_at_start_of_file,
    #     ARGS: [f"{U_BOOT_REL_PATH}/drivers/sysreset/sysreset-uclass.c", LIBAFL_QEMU_WRAPPER_LIB_IMPORT],
    # },
    # {
    #     ACTION: prepend_before_string,
    #     ARGS: [f"{U_BOOT_REL_PATH}/arch/riscv/lib/interrupts.c", "libafl_exit_crash();", "if (gd->arch.resume)"],
    # },
    # {
    #     ACTION: prepend_before_string,
    #     ARGS: [f"{U_BOOT_REL_PATH}/common/command.c", "libafl_exit_crash();", 'printf("Unknown command \'%s\' - try \'help\'\\n", argv[0]);'],
    # },
    # {
    #     ACTION: prepend_before_string,
    #     ARGS: [f"{U_BOOT_REL_PATH}/common/command.c", "libafl_exit_ok();", 'printf("Unknown command \'%s\' - try \'help\' without arguments for list of all known commands\\n\\n",'],
    # },
    # {
    #     ACTION: append_after_string,
    #     ARGS: [f"{U_BOOT_REL_PATH}/common/cli_hush.c", 'libafl_exit_ok();', 'if (strchr(child->argv[i], \';\')) {'],
    # },
    # {
    #     ACTION: prepend_before_string,
    #     ARGS: [f"{U_BOOT_REL_PATH}/lib/panic.c", "libafl_exit_crash();", "#if CONFIG_IS_ENABLED(PRINTF)"],
    # },
    # {
    #     ACTION: append_to_end_of_file,
    #     ARGS: [f"{U_BOOT_REL_PATH}/common/Makefile", LIBAFL_QEMU_WRAPPER_MAKEFILE_INSTRUCTION],
    # },
    # {
    #     ACTION: replace_string,
    #     ARGS: [f"{U_BOOT_REL_PATH}/common/console.c", "ch = LIBAFL_FUZZ_INPUT_INTERNAL[LIBAFL_FUZZ_INPUT_INTERNAL_COUNTER++];", "ch = console_record_getc();"],
    # },
    # {
    #     ACTION: replace_string,
    #     ARGS: [f"{U_BOOT_REL_PATH}/common/cli_hush.c", 'if (inp->__promptme == 0) {printf("<INTERRUPT>\\n"); libafl_exit_ok();}', 'if (inp->__promptme == 0) printf("<INTERRUPT>\\n");'],
    # },
    # {
    #     ACTION: replace_string,
    #     ARGS: [f"{U_BOOT_REL_PATH}/common/cli_simple.c", '{puts("<INTERRUPT>\\n");libafl_exit_ok();}', 'puts("<INTERRUPT>\\n");'],
    # },
    # {
    #     ACTION: append_after_string,
    #     ARGS: [f"{U_BOOT_REL_PATH}/drivers/sysreset/sysreset-uclass.c", "libafl_exit_crash();", 'int ret = -ENOSYS;'],
    # },
]


def patch():
    for _act in PATCHING_ACTIONS:
        _act[ACTION](*_act[ARGS])

if __name__ == "__main__":
    # parser = argparse.ArgumentParser(description="A simple CLI tool")
    # parser.add_argument("--uboot-path", "--ub", help="U-Boot relative path")  # Optional argument
    # args = parser.parse_args()
    patch()