#!/usr/bin/env python3

import os
import sys
import textwrap

FILE = "common/Makefile"  # relative to $UBOOT_DIR

# --- Get environment variable ---
UBOOT_DIR = os.getenv("UBOOT_DIR")

FULL_FILE_PATH = os.path.join(UBOOT_DIR, FILE)

with open(FULL_FILE_PATH, "a") as f:
    f.write("obj-y += libafl_qemu_wrapper.o\n")