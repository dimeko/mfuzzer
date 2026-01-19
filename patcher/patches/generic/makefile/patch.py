#!/usr/bin/env python3

import os
import sys
import textwrap

# --- Configuration ---
FILE = "Makefile"  # relative to $UBOOT_DIR

# --- Get environment variable ---
UBOOT_DIR = os.getenv("UBOOT_DIR")

FULL_FILE_PATH = os.path.join(UBOOT_DIR, FILE)

with open(FULL_FILE_PATH, "r") as f:
    content = f.read()

# The exact .bss block to match
old_cross_compile_block = textwrap.dedent("""\
ifneq ($(shell $(CC) --version 2>&1 | head -n 1 | grep clang),)
ifneq ($(CROSS_COMPILE),)
CLANG_FLAGS	:= --target=$(notdir $(CROSS_COMPILE:%-=%))
GCC_TOOLCHAIN_DIR := $(dir $(shell which $(CROSS_COMPILE)elfedit))
CLANG_FLAGS	+= --prefix=$(GCC_TOOLCHAIN_DIR)$(notdir $(CROSS_COMPILE:%-=%))-
GCC_TOOLCHAIN	:= $(realpath $(GCC_TOOLCHAIN_DIR)/..)
endif
ifneq ($(GCC_TOOLCHAIN),)
CLANG_FLAGS	+= --gcc-toolchain=$(GCC_TOOLCHAIN)
endif
CLANG_FLAGS	+= -no-integrated-as
KBUILD_CFLAGS	+= $(CLANG_FLAGS)
KBUILD_CPPFLAGS	+= $(CLANG_FLAGS)
KBUILD_AFLAGS	+= $(CLANG_FLAGS)
export CLANG_FLAGS
endif
""")

# The block to insert after it
new_cross_compile_block = textwrap.dedent("""\
ifneq ($(shell $(CC) --version 2>&1 | head -n 1 | grep clang),)
ifneq ($(CROSS_COMPILE),)
CLANG_TARGET = $(notdir $(CROSS_COMPILE:%-=%))
CLANG_FLAGS	:= --target=$(CLANG_TARGET)
ifeq ($(GCC_TOOLCHAIN_DIR),)
GCC_TOOLCHAIN_DIR := $(dir $(shell which $(CROSS_COMPILE)elfedit))
endif
CLANG_FLAGS	+= --prefix=$(GCC_TOOLCHAIN_DIR)
GCC_TOOLCHAIN	:= $(realpath $(GCC_TOOLCHAIN_DIR)/..)
endif
ifneq ($(GCC_TOOLCHAIN),)
CLANG_FLAGS	+= --gcc-toolchain=$(GCC_TOOLCHAIN)
endif
CLANG_FLAGS	+= -no-integrated-as
KBUILD_CFLAGS	+= $(CLANG_FLAGS)
KBUILD_AFLAGS	+= $(CLANG_FLAGS)
KBUILD_CPPFLAGS	+= --target=$(CLANG_TARGET)
export CLANG_FLAGS
endif
""")

if old_cross_compile_block not in content:
    raise Exception(f"Old cross_compilation block was not found in {FULL_FILE_PATH}")

new_content = content.replace(old_cross_compile_block, new_cross_compile_block)

# Write back to the same file
with open(FULL_FILE_PATH, "w") as f:
    f.write(new_content)
