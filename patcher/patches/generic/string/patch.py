#!/usr/bin/env python3

import os
import sys
import textwrap

# --- Configuration ---
FILE = "lib/string.c"  # relative to $UBOOT_DIR

# --- Get environment variable ---
UBOOT_DIR = os.getenv("UBOOT_DIR")

FULL_FILE_PATH = os.path.join(UBOOT_DIR, FILE)

with open(FULL_FILE_PATH, "r") as f:
    content = f.read()

# The generic strcpy (RISC-V has no arch strcpy)
old_strcpy_block = textwrap.dedent("""\
#ifndef __HAVE_ARCH_STRCPY
/**
 * strcpy - Copy a %NUL terminated string
 * @dest: Where to copy the string to
 * @src: Where to copy the string from
 */
char * strcpy(char * dest,const char *src)
{""")

# Renamed to __strcpy, strcpy is the KASan checked version in common/dlmalloc.c that calls this one
# (like __memcpy/memcpy of arch/riscv/lib/memcpy.S)
new_strcpy_block = textwrap.dedent("""\
#ifndef __HAVE_ARCH_STRCPY
/**
 * __strcpy - Copy a %NUL terminated string, without KASan checks
 * @dest: Where to copy the string to
 * @src: Where to copy the string from
 */
char * __strcpy(char * dest,const char *src)
{""")

if old_strcpy_block not in content:
    raise Exception(f"strcpy block was not found in {FULL_FILE_PATH}")

new_content = content.replace(old_strcpy_block, new_strcpy_block)

with open(FULL_FILE_PATH, "w") as f:
    f.write(new_content)
