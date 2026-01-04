#!/usr/bin/env python3

import os
import sys
import textwrap

# --- Configuration ---
FILE = "arch/riscv/cpu/u-boot.lds"  # relative to $UBOOT_DIR

# --- Get environment variable ---
UBOOT_DIR = os.getenv("UBOOT_DIR")

FULL_FILE_PATH = os.path.join(UBOOT_DIR, FILE)

with open(FULL_FILE_PATH, "r") as f:
    content = f.read()

# The exact .bss block to match
bss_block = textwrap.dedent("""\
    .bss : {
        __bss_start = .;
        *(.bss*)
        . = ALIGN(8);
        __bss_end = .;
    }""")

# The block to insert after it
insert_block = textwrap.dedent("""\
    . = ALIGN(8);

    . = 0x80a00000;

    .kasan_shadow_memory : {
        __kasan_shadow_memory_start = .;
        . = . + 0x8000000;
        __kasan_shadow_memory_end = .;
    }""")

# Replace the exact .bss block with itself + new section
last_brace_pos = content.rfind("}")

if last_brace_pos == -1:
    raise Exception(f"bss section as given, was not found in {FULL_FILE_PATH}")

new_content = content[:last_brace_pos] + insert_block + "\n}" + content[last_brace_pos+1:]

with open(FULL_FILE_PATH, "w") as f:
    f.write(new_content)
