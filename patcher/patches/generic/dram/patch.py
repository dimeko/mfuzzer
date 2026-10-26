#!/usr/bin/env python3

import os
import sys
import textwrap

# --- Configuration ---
FILE = "arch/riscv/cpu/generic/dram.c"  # relative to $UBOOT_DIR

# --- Get environment variable ---
UBOOT_DIR = os.getenv("UBOOT_DIR")

FULL_FILE_PATH = os.path.join(UBOOT_DIR, FILE)

with open(FULL_FILE_PATH, "r") as f:
    content = f.read()

# The original dram setup, which takes the RAM size from the device tree that QEMU gives
old_dram_block = textwrap.dedent("""\
int dram_init(void)
{
	return fdtdec_setup_mem_size_base();
}

int dram_init_banksize(void)
{
	return fdtdec_setup_memory_banksize();
}
""")

# Same, but U-Boot only gets the RAM that is covered by KASan. The KASan shadow lives in the RAM
# after it (see KASAN_* in patcher/patch_uboot.py), so U-Boot never uses or hands out that memory
new_dram_block = textwrap.dedent("""\
DECLARE_GLOBAL_DATA_PTR;

int dram_init(void)
{
	int ret = fdtdec_setup_mem_size_base();

	if (ret)
		return ret;

	if (gd->ram_base != KASAN_COVERED_START) {
		printf("KASan: RAM starts at %lx, expected %lx\\n", (ulong)gd->ram_base, KASAN_COVERED_START);
		return -EINVAL;
	}
	/* QEMU puts its DTB in the last 2MB aligned slot of the RAM, it must stay out of the shadow */
	if (gd->ram_size < KASAN_COVERED_SIZE + KASAN_SHADOW_SIZE + SZ_2M) {
		printf("KASan: RAM size %lx is too small, start QEMU with at least %lx\\n",
		       (ulong)gd->ram_size, KASAN_COVERED_SIZE + KASAN_SHADOW_SIZE + SZ_2M);
		return -ENOMEM;
	}
	gd->ram_size = KASAN_COVERED_SIZE;

	return 0;
}

int dram_init_banksize(void)
{
	int ret = fdtdec_setup_memory_banksize();
	int bank;

	if (ret)
		return ret;

	/* Clip the banks to the KASan covered RAM, LMB and bootm only use these */
	for (bank = 0; bank < CONFIG_NR_DRAM_BANKS; bank++) {
		phys_addr_t start = gd->bd->bi_dram[bank].start;
		phys_addr_t end = start + gd->bd->bi_dram[bank].size;

		if (start >= KASAN_COVERED_END)
			end = start;
		else if (end > KASAN_COVERED_END)
			end = KASAN_COVERED_END;
		gd->bd->bi_dram[bank].size = end - start;
	}

	return 0;
}
""")

old_includes = "#include <linux/sizes.h>\n"
new_includes = textwrap.dedent("""\
#include <linux/sizes.h>
#include <asm/global_data.h>
#include <asm/u-boot.h>
#include <kasan_layout.h>
#include <linux/errno.h>
#include <stdio.h>
""")

if old_dram_block not in content:
    raise Exception(f"Original dram_init/dram_init_banksize block was not found in {FULL_FILE_PATH}")
if old_includes not in content:
    raise Exception(f"Include block was not found in {FULL_FILE_PATH}")

new_content = content.replace(old_includes, new_includes).replace(old_dram_block, new_dram_block)

with open(FULL_FILE_PATH, "w") as f:
    f.write(new_content)
