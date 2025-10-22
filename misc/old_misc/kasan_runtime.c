#include <log.h>
#include <asm/global_data.h>

#include <malloc.h>
#include <mapmem.h>
#include <string.h>
#include <asm/io.h>
#include <valgrind/memcheck.h>


#define KASAN_SHADOW_SHIFT 3
#define KASAN_SHADOW_GRANULE_SIZE (1UL << KASAN_SHADOW_SHIFT)
#define KASAN_SHADOW_MASK (KASAN_SHADOW_GRANULE_SIZE - 1)
int KASAN_HEAP_HEAD_REDZONE_SIZE = 0x0;
int KASAN_HEAP_TAIL_REDZONE_SIZE = 0x0;

#define ASAN_SHADOW_UNPOISONED_MAGIC 0x00
#define ASAN_SHADOW_RESERVED_MAGIC 0xff
#define ASAN_SHADOW_GLOBAL_REDZONE_MAGIC 0xf9
#define ASAN_SHADOW_HEAP_HEAD_REDZONE_MAGIC 0xfa
#define ASAN_SHADOW_HEAP_TAIL_REDZONE_MAGIC 0xfb
#define ASAN_SHADOW_HEAP_FREE_MAGIC 0xfd
#define KASAN_ALLOCA_LEFT	0xCA
#define KASAN_ALLOCA_RIGHT	0xCB

extern char __kasan_shadow_memory_start;
extern char __kasan_shadow_memory_end;
// #ifdef CONFIG_KASAN
// 	#include "kasan.h"
// #endif
unsigned long kasan_mem_to_shadow(unsigned long addr) {
  // printf("[kasan]: addr: %lx, kasan_shadow_offset: %lx, shifted: %lx\n", addr, gd->kasan_shadow_offset, (addr >> KASAN_SHADOW_SHIFT) + gd->kasan_shadow_offset);
  return (addr >> KASAN_SHADOW_SHIFT) + gd->kasan_shadow_offset;
}

unsigned long kasan_shadow_to_mem(unsigned long shadow_addr) {
  return (shadow_addr - gd->kasan_shadow_offset) << KASAN_SHADOW_SHIFT;
}

static void poison_shadow(unsigned long address, size_t size, uint8_t value) {
  unsigned long shadow_start, shadow_end;
  size_t shadow_length = 0;

  shadow_start = kasan_mem_to_shadow(address);
  shadow_end = kasan_mem_to_shadow(address + size - 1) + 1;
  shadow_length = shadow_end - shadow_start;
  // printf("[kasan] poisoning start  -> %lx\n", shadow_start);

  memset((void *)shadow_start, value, shadow_length);
}

static void unpoison_shadow(unsigned long address, size_t size) {
  poison_shadow(address, size & (~KASAN_SHADOW_MASK),
                ASAN_SHADOW_UNPOISONED_MAGIC);

  if (size & KASAN_SHADOW_MASK) {
    uint8_t *shadow = (uint8_t *)kasan_mem_to_shadow(address + size);
    *shadow = size & KASAN_SHADOW_MASK;
  }
}

static void poison_mem(void *address, size_t size, size_t aligned_size) {
  unpoison_shadow((unsigned long)(address + KASAN_HEAP_HEAD_REDZONE_SIZE), size);
  poison_shadow((unsigned long)address, KASAN_HEAP_HEAD_REDZONE_SIZE,
      ASAN_SHADOW_HEAP_HEAD_REDZONE_MAGIC);
  poison_shadow(
      (unsigned long)(address + KASAN_HEAP_HEAD_REDZONE_SIZE + aligned_size),
      KASAN_HEAP_TAIL_REDZONE_SIZE, ASAN_SHADOW_HEAP_TAIL_REDZONE_MAGIC);
}

void change_kasan_redzones(int new_value){
  KASAN_HEAP_HEAD_REDZONE_SIZE = new_value;
  KASAN_HEAP_TAIL_REDZONE_SIZE = new_value;
}


static void kasan_print_16_bytes_no_bug(const char *prefix,
  unsigned long address) {
  printf("%s0x%X:", prefix, address);
  for (int i = 0; i < 16; i++) printf(" %02X", *(uint8_t *)(address + i));
      printf("\n");
}

static void kasan_print_16_bytes_with_bug(const char *prefix, unsigned long address, int buggy_offset) {
  printf("%s0x%X:", prefix, address);
  for (int i = 0; i < buggy_offset; i++)
      printf(" %02X", *(uint8_t *)(address + i));
  printf("[%02X]", *(uint8_t *)(address + buggy_offset));
  if (buggy_offset < 15)
      printf("%02X", *(uint8_t *)(address + buggy_offset + 1));
  for (int i = buggy_offset + 2; i < 16; i++)
      printf(" %02X", *(uint8_t *)(address + i));
  printf("\n");
}

static void kasan_print_shadow_memory(unsigned long address, int range_before,
int range_after) {
  unsigned long shadow_address = kasan_mem_to_shadow(address);
  unsigned long aligned_shadow = shadow_address & 0xfffffff0;
  int buggy_offset = shadow_address - aligned_shadow;

  printf("[KASan] Shadow bytes around the buggy address 0x%X (shadow 0x%X):\n",
  address, shadow_address);

  for (int i = range_before; i > 0; i--) {
      kasan_print_16_bytes_no_bug("[KASan]   ", aligned_shadow - i * 16);
  }

  kasan_print_16_bytes_with_bug("[KASan] =>", aligned_shadow, buggy_offset);

  for (int i = 1; i <= range_after; i++) {
      kasan_print_16_bytes_no_bug("[KASan]   ", aligned_shadow + i * 16);
  }
}

void kasan_bug_report(unsigned long addr, size_t size,
unsigned long buggy_shadow_address, uint8_t is_write,
unsigned long ip) {
  unsigned long buggy_address = kasan_shadow_to_mem(buggy_shadow_address);
  printf("[KASan] ===================================================\n");
  printf(
  "[KASan] ERROR: Invalid memory access: address 0x%X, size 0x%X, is_write "
  "%d, ip 0x%X\n",
  addr, size, is_write, ip);

  kasan_print_shadow_memory(buggy_address, 3, 3);
}

// -------------------------------------------------- shadow memory checks --------------------------------------------------
static inline unsigned long get_poisoned_shadow_address(unsigned long addr,
  size_t size) {

  unsigned long addr_shadow_start = kasan_mem_to_shadow(addr);
  // printf("addr_shadow_start: 0x%lx\n", addr_shadow_start);
  unsigned long addr_shadow_end = kasan_mem_to_shadow(addr + size - 1) + 1;
  unsigned long non_zero_shadow_addr = 0;

  for (unsigned long i = 0; i < addr_shadow_end - addr_shadow_start; i++) {
      if (*(uint8_t *)(addr_shadow_start + i) != 0) {
          non_zero_shadow_addr = addr_shadow_start + i;
          break;
      }
  }
  if (non_zero_shadow_addr) {
      unsigned long last_byte = addr + size - 1;
      int8_t *last_shadow_byte = (int8_t *)kasan_mem_to_shadow(last_byte);
      if (non_zero_shadow_addr != (unsigned long)last_shadow_byte ||
          ((int8_t)(last_byte & KASAN_SHADOW_MASK) >= *last_shadow_byte))
          return non_zero_shadow_addr;
  }

  return 0;
}

[[clang::optnone]] // prevent optimization from clang!
static void noinline kasan_manual_crash_breakpoint(void) {
    return;
}

static inline int kasan_check_memory(unsigned long addr, size_t size,
  uint8_t write, unsigned long pc) {
    // printf("check: %x\n", addr);
  int buggy_shadow_address;
  if (size == 0) return 1;

  // there is 256 MB of RAM starting at 0x40000000
  if (addr < gd->malloc_base) return 1; // dimeko: Ithere was check (addr > TARGET_DRAM_END). Maybe put it back.

  buggy_shadow_address = get_poisoned_shadow_address(addr, size);
      // printf("checks: %x\n", buggy_shadow_address);

  if (buggy_shadow_address == 0) return 1;

  kasan_bug_report(addr, size, buggy_shadow_address, write, pc);
  kasan_manual_crash_breakpoint();
  return 0;
}


#define chunkOriginal(p)   ((Void_t*)((char*)(p)))
#define chunk2memAfterRedzone(p)   ((Void_t*)((char*)(p) + 2*SIZE_SZ + KASAN_HEAP_HEAD_REDZONE_SIZE))
#define mem2chunkFromTheStart(mem) ((mchunkptr)((char*)(mem) - 2*SIZE_SZ - KASAN_HEAP_HEAD_REDZONE_SIZE))

/* Get size of usable space*/
// int KASAN_HEAP_HEAD_REDZONE_SIZE = 0x0;
// int KASAN_HEAP_TAIL_REDZONE_SIZE = 0x0;
#define chunkUserSize(p)          (((p)->size & ~(SIZE_BITS)) - KASAN_HEAP_HEAD_REDZONE_SIZE - KASAN_HEAP_TAIL_REDZONE_SIZE)


void mem_malloc_init(ulong start, ulong size)
{

	mem_malloc_start = (ulong)map_sysmem(start, size);
	mem_malloc_end = mem_malloc_start + size;
	mem_malloc_brk = mem_malloc_start;

    gd->kasan_shadow_start = (unsigned long )&__kasan_shadow_memory_start;
    gd->kasan_shadow_end = (unsigned long )&__kasan_shadow_memory_end;
    gd->kasan_shadow_offset = (unsigned long)gd->kasan_shadow_start - (0x80000000 >> KASAN_SHADOW_SHIFT);

#ifdef CONFIG_SYS_MALLOC_DEFAULT_TO_INIT
	malloc_init();
#endif

	debug("using memory %#lx-%#lx for malloc()\n", mem_malloc_start,
	      mem_malloc_end);
#if CONFIG_IS_ENABLED(SYS_MALLOC_CLEAR_ON_INIT)
	memset((void *)mem_malloc_start, 0x0, size);
#endif
}


STATIC_IF_MCHECK
#if __STD_C
Void_t* __wrap_mALLOc_impl(size_t bytes)
#else
Void_t* __wrap_mALLOc_impl(bytes) size_t bytes;
#endif
{
  mchunkptr victim;                  /* inspected/selected chunk */
  INTERNAL_SIZE_T victim_size;       /* its size */
  int       idx;                     /* index for bin traversal */
  mbinptr   bin;                     /* associated bin */
  mchunkptr remainder;               /* remainder from a split */
  long      remainder_size;          /* its size */
  int       remainder_index;         /* its bin index */
  unsigned long block;               /* block traverser bit */
  int       startidx;                /* first bin of a traversed block */
  mchunkptr fwd;                     /* misc temp for linking */
  mchunkptr bck;                     /* misc temp for linking */
  mbinptr q;                         /* misc temp */

  INTERNAL_SIZE_T nb;

#if CONFIG_IS_ENABLED(SYS_MALLOC_F)
	if (!(gd->flags & GD_FLG_FULL_MALLOC_INIT)){
    return malloc_simple(bytes);
  }
#endif

  if (CONFIG_IS_ENABLED(UNIT_TEST) && malloc_testing) {
    if (--malloc_max_allocs < 0)
      return NULL;
  }

  /* check if mem_malloc_init() was run */
  if ((mem_malloc_start == 0) && (mem_malloc_end == 0)) {
    /* not initialized yet */
    return NULL;
  }

  if (bytes > CONFIG_SYS_MALLOC_LEN || (long)bytes < 0)
     return NULL;

  nb = request2size(bytes);  /* padded request size; */
  unsigned int total_kasan_size = nb + KASAN_HEAP_HEAD_REDZONE_SIZE + KASAN_HEAP_TAIL_REDZONE_SIZE;
  /* Check for exact match in a bin */
  // printf("[dlmalloc_kasan] KASAN_HEAP_HEAD_REDZONE_SIZE: %d\n", KASAN_HEAP_HEAD_REDZONE_SIZE);

  // printf("[dlmalloc_kasan] bytes: %d\n", bytes);

  // printf("[dlmalloc_kasan] aligned: %d\n", nb);
  // printf("[dlmalloc_kasan] total_kasan_size: %d\n", total_kasan_size);
  if (is_small_request(total_kasan_size))  /* Faster version for small requests */
  {
    idx = smallbin_index(total_kasan_size);
    // printf("[dlmalloc_kasan] smallbin_index idx: %d\n", idx);

    /* No traversal or size check necessary for small bins.  */

    q = bin_at(idx);
    victim = last(q);

    /* Also scan the next one, since it would have a remainder < MINSIZE */
    if (victim == q)
    {
      q = next_bin(q);
      victim = last(q);
    }
    if (victim != q)
    {
      victim_size = chunksize(victim); // here we have to find the KASAN chunk size adding REDZONES back and forth
      unlink(victim, bck, fwd); // KASAN does not need to do anything
      set_inuse_bit_at_offset(victim, victim_size); // ??? probably not anything to do here
      // need a step here to put KASAN redzones in the back and the front of the allocated chunk
      check_malloced_chunk(victim, total_kasan_size); 
      // VALGRIND_MALLOCLIKE_BLOCK(chunk2mem(victim), bytes, SIZE_SZ, false);

      poison_mem(chunk2mem(victim), bytes, nb);
      return chunk2memAfterRedzone(victim);
    }

    idx += 2; /* Set for bin scan below. We've already scanned 2 bins. */

  }
  else
  {
    idx = bin_index(total_kasan_size);
    bin = bin_at(idx);
    // printf("[dlmalloc_kasan] bin idx: %d\n", idx);

    for (victim = last(bin); victim != bin; victim = victim->bk)
    {
      victim_size = chunksize(victim);
      remainder_size = victim_size - total_kasan_size;
      // printf("1 remainder_size: %ld\n", remainder_size);
      // printf("[dlmalloc_kasan] victim_size: %lx\n", victim_size);

      if (remainder_size >= (long)MINSIZE) /* too big */
      {
	--idx; /* adjust to rescan below after checking last remainder */
	break;
      }

      else if (remainder_size >= 0) /* exact fit */
      {
        // KASAN here
        unlink(victim, bck, fwd);
        set_inuse_bit_at_offset(victim, victim_size);
        check_malloced_chunk(victim, total_kasan_size);
        // VALGRIND_MALLOCLIKE_BLOCK(chunk2mem(victim), bytes, SIZE_SZ, false);

        poison_mem(chunk2mem(victim), bytes, nb);
        return chunk2memAfterRedzone(victim);
      }
    }

    ++idx;

  }

  /* Try to use the last split-off remainder */

  if ( (victim = last_remainder->fd) != last_remainder)
  {
    victim_size = chunksize(victim);
    // printf("[dlmalloc_kasan] victim_size2: %lx\n", victim_size);

    remainder_size = victim_size - total_kasan_size;
    // printf("2 remainder_size: %ld\n", remainder_size);

    if (remainder_size >= (long)MINSIZE) /* re-split */
    {
      remainder = chunk_at_offset(victim, total_kasan_size);
      set_head(victim, total_kasan_size | PREV_INUSE);
      link_last_remainder(remainder);
      set_head(remainder, remainder_size | PREV_INUSE);
      set_foot(remainder, remainder_size);
      check_malloced_chunk(victim, total_kasan_size);
      // VALGRIND_MALLOCLIKE_BLOCK(chunk2mem(victim), bytes, SIZE_SZ, false);
      poison_mem(chunk2mem(victim), bytes, nb);
      return chunk2memAfterRedzone(victim);
    }

    clear_last_remainder;

    if (remainder_size >= 0)  /* exhaust */
    {
      set_inuse_bit_at_offset(victim, victim_size);
      check_malloced_chunk(victim, total_kasan_size);
      // VALGRIND_MALLOCLIKE_BLOCK(chunk2mem(victim), bytes, SIZE_SZ, false);
      poison_mem(chunk2mem(victim), bytes, nb);
      return chunk2memAfterRedzone(victim);
    }

    /* Else place in bin */

    frontlink(victim, victim_size, remainder_index, bck, fwd);
  }

  /*
     If there are any possibly nonempty big-enough blocks,
     search for best fitting chunk by scanning bins in blockwidth units.
  */

  if ( (block = idx2binblock(idx)) <= binblocks_r)
  {

    /* Get to the first marked block */

    if ( (block & binblocks_r) == 0)
    {
      /* force to an even block boundary */
      idx = (idx & ~(BINBLOCKWIDTH - 1)) + BINBLOCKWIDTH;
      block <<= 1;
      while ((block & binblocks_r) == 0)
      {
	idx += BINBLOCKWIDTH;
	block <<= 1;
      }
    }

    /* For each possibly nonempty block ... */
    for (;;)
    {
      startidx = idx;          /* (track incomplete blocks) */
      q = bin = bin_at(idx);

      /* For each bin in this block ... */
      do
      {
	/* Find and use first big enough chunk ... */

	for (victim = last(bin); victim != bin; victim = victim->bk)
	{
	  victim_size = chunksize(victim);
    // printf("[dlmalloc_kasan] victim_size3: %lx\n", victim_size);

	  remainder_size = victim_size - total_kasan_size;
    // printf("3 remainder_size: %ld\n", remainder_size);

	  if (remainder_size >= (long)MINSIZE) /* split */
	  {
	    remainder = chunk_at_offset(victim, total_kasan_size);
	    set_head(victim, total_kasan_size | PREV_INUSE);
	    unlink(victim, bck, fwd);
	    link_last_remainder(remainder);
	    set_head(remainder, remainder_size | PREV_INUSE);
	    set_foot(remainder, remainder_size);
	    check_malloced_chunk(victim, total_kasan_size);
	    // VALGRIND_MALLOCLIKE_BLOCK(chunk2mem(victim), bytes, SIZE_SZ, false);

      poison_mem(chunk2mem(victim), bytes, nb);
	    return chunk2memAfterRedzone(victim);
	  }

	  else if (remainder_size >= 0)  /* take */
	  {
	    set_inuse_bit_at_offset(victim, victim_size);
	    unlink(victim, bck, fwd);
	    check_malloced_chunk(victim, total_kasan_size);
	    // VALGRIND_MALLOCLIKE_BLOCK(chunk2mem(victim), bytes, SIZE_SZ, false);

      poison_mem(chunk2mem(victim), bytes, nb);
	    return chunk2memAfterRedzone(victim);
	  }

	}

       bin = next_bin(bin);

      } while ((++idx & (BINBLOCKWIDTH - 1)) != 0);

      /* Clear out the block bit. */

      do   /* Possibly backtrack to try to clear a partial block */
      {
	if ((startidx & (BINBLOCKWIDTH - 1)) == 0)
	{
	  av_[1] = (mbinptr)(binblocks_r & ~block);
	  break;
	}
	--startidx;
       q = prev_bin(q);
      } while (first(q) == q);

      /* Get to the next possibly nonempty block */

      if ( (block <<= 1) <= binblocks_r && (block != 0) )
      {
	while ((block & binblocks_r) == 0)
	{
	  idx += BINBLOCKWIDTH;
	  block <<= 1;
	}
      }
      else
	break;
    }
  }

  /* Try to use top chunk */

  /* Require that there be a remainder, ensuring top always exists  */
  if ( (remainder_size = chunksize(top) - total_kasan_size) < (long)MINSIZE)
  {

#if HAVE_MMAP
    /* If big and would otherwise need to extend, try to use mmap instead */
    if ((unsigned long)nb >= (unsigned long)mmap_threshold &&
	(victim = mmap_chunk(nb)))
      // VALGRIND_MALLOCLIKE_BLOCK(chunk2mem(victim), bytes, SIZE_SZ, false);
      return chunk2memAfterRedzone(victim);
#endif

    /* Try to extend */
    malloc_extend_top(total_kasan_size);
    if ( (remainder_size = chunksize(top) - total_kasan_size) < (long)MINSIZE)
      return NULL; /* propagate failure */
  }

  // printf("4 total_kasan_size: %ld\n", total_kasan_size);
  // printf("4 chunksize(top): %ld\n", chunksize(top));
  // printf("4 victim_size: %ld\n", victim_size);
  // printf("4 remainder_size: %ld\n", remainder_size);
  // printf("4 remainder_size | PREV_INUSE: %ld\n", remainder_size | PREV_INUSE);

  victim = top;
  // printf("[dlmalloc_kasan] victim_size: %d\n", chunksize(victim));
  set_head(victim, total_kasan_size | PREV_INUSE);
  // printf("[dlmalloc_kasan] top: %lx\n", top);
  top = chunk_at_offset(victim, total_kasan_size);
  // printf("executing set_head\n");
  set_head(top, remainder_size | PREV_INUSE);
  // printf("executing check_malloced_chunk\n");
  check_malloced_chunk(victim, total_kasan_size);
  // VALGRIND_MALLOCLIKE_BLOCK(chunk2mem(victim), bytes, SIZE_SZ, false);
//   printf("victim: %lx\n", chunkOriginal(victim));
//   printf("victim.size: %lx\n", chunk2mem(victim) - SIZE_SZ);
//   printf("victim.prev_size: %lx\n", chunkOriginal(victim) + SIZE_SZ + SIZE_SZ); // chunkOriginal

// printf("[dlmalloc_kasan] chunk2memAfterRedzone(victim): %lx\n", chunk2memAfterRedzone(victim));

// printf("chunk2memAfterRedzone(victim): %lx\n", chunk2mem(victim));
  poison_mem(chunk2mem(victim), bytes, nb);
  return chunk2memAfterRedzone(victim);

}


STATIC_IF_MCHECK
#if __STD_C
void __wrap_fREe_impl(Void_t* mem)
#else
void __wrap_fREe_impl(mem) Void_t* mem;
#endif
{
  mchunkptr p;         /* chunk corresponding to mem */
  INTERNAL_SIZE_T hd;  /* its head field */
  INTERNAL_SIZE_T sz;  /* its size */
  int       idx;       /* its bin index */
  mchunkptr next;      /* next contiguous chunk */
  INTERNAL_SIZE_T nextsz; /* its size */
  INTERNAL_SIZE_T prevsz; /* size of previous contiguous chunk */
  mchunkptr bck;       /* misc temp for linking */
  mchunkptr fwd;       /* misc temp for linking */
  int       islr;      /* track whether merging with last_remainder */

#if CONFIG_IS_ENABLED(SYS_MALLOC_F)
	/* free() is a no-op - all the memory will be freed on relocation */
	if (!(gd->flags & GD_FLG_FULL_MALLOC_INIT)) {
		VALGRIND_FREELIKE_BLOCK(mem, SIZE_SZ);
		return;
	}
#endif

  if (mem == NULL)                              /* free(0) has no effect */
    return;


  p = mem2chunkFromTheStart(mem);
  hd = p->size;

#if HAVE_MMAP
  if (hd & IS_MMAPPED)                       /* release mmapped memory. */
  {
    munmap_chunk(p);
    return;
  }
#endif

check_inuse_chunk(p);
// kasan_check_memory((unsigned long)mem, chunkUserSize(p), false, (unsigned long)__builtin_return_address(0));
  sz = hd & ~PREV_INUSE;
  next = chunk_at_offset(p, sz);
  nextsz = chunksize(next);
  // VALGRIND_FREELIKE_BLOCK(mem, SIZE_SZ);

  if (next == top)                            /* merge with top */
  {
    sz += nextsz;

    if (!(hd & PREV_INUSE))                    /* consolidate backward */
    {
      prevsz = p->prev_size;
      p = chunk_at_offset(p, -((long) prevsz));
      sz += prevsz;
      unlink(p, bck, fwd);
    }

    set_head(p, sz | PREV_INUSE);
    top = p;
    if ((unsigned long)(sz) >= (unsigned long)trim_threshold)
      malloc_trim(top_pad);
      poison_shadow((unsigned long)chunk2mem(p), chunkUserSize(p), ASAN_SHADOW_HEAP_FREE_MAGIC);

    return;
  }

  set_head(next, nextsz);                    /* clear inuse bit */

  islr = 0;

  if (!(hd & PREV_INUSE))                    /* consolidate backward */
  {
    prevsz = p->prev_size;
    p = chunk_at_offset(p, -((long) prevsz));
    sz += prevsz;

    if (p->fd == last_remainder)             /* keep as last_remainder */
      islr = 1;
    else
      unlink(p, bck, fwd);
  }

  if (!(inuse_bit_at_offset(next, nextsz)))   /* consolidate forward */
  {
    sz += nextsz;

    if (!islr && next->fd == last_remainder)  /* re-insert last_remainder */
    {
      islr = 1;
      link_last_remainder(p);
    }
    else
      unlink(next, bck, fwd);
  }

  set_head(p, sz | PREV_INUSE);
  set_foot(p, sz);
  if (!islr)
    frontlink(p, sz, idx, bck, fwd);
  poison_shadow((unsigned long)chunk2mem(p), chunkUserSize(p), ASAN_SHADOW_HEAP_FREE_MAGIC);

}


STATIC_IF_MCHECK
#if __STD_C
Void_t* __wrap_cALLOc_impl(size_t n, size_t elem_size)
#else
Void_t* __wrap_cALLOc_impl(n, elem_size) size_t n; size_t elem_size;
#endif
{
  mchunkptr p;
  INTERNAL_SIZE_T csz;

  INTERNAL_SIZE_T sz = n * elem_size;

  /* check if expand_top called, in which case don't need to clear */
#if CONFIG_IS_ENABLED(SYS_MALLOC_CLEAR_ON_INIT)
#if MORECORE_CLEARS
  mchunkptr oldtop = top;
  INTERNAL_SIZE_T oldtopsize = chunksize(top);
#endif
#endif
  Void_t* mem = mALLOc_impl (sz);

  if ((long)n < 0) return NULL;

  if (mem == NULL)
    return NULL;
  else
  {
#if CONFIG_IS_ENABLED(SYS_MALLOC_F)
	if (!(gd->flags & GD_FLG_FULL_MALLOC_INIT)) {
		memset(mem, 0, sz);
		return mem;
	}
#endif
    p = mem2chunkFromTheStart(mem);

    /* Two optional cases in which clearing not necessary */

#if HAVE_MMAP
    if (chunk_is_mmapped(p)) return mem;
#endif

    csz = chunksize(p);

#if CONFIG_IS_ENABLED(SYS_MALLOC_CLEAR_ON_INIT)
#if MORECORE_CLEARS
    if (p == oldtop && csz > oldtopsize)
    {
      /* clear only the bytes from non-freshly-sbrked memory */
      csz = oldtopsize;
    }
#endif
#endif

    MALLOC_ZERO(mem, csz - SIZE_SZ);
    VALGRIND_MAKE_MEM_DEFINED(mem, sz);
    return mem;
  }
}



// -------------------------------------------------- end of shadow memory checks --------------------------------------------------
// -------------------------------------------------- implementation of instrumentation functions --------------------------------------------------
void __asan_loadN_noabort(unsigned int addr, unsigned int size) {
  kasan_check_memory(addr, size, /*is_write*/ false, (unsigned long)__builtin_return_address(0));
}

void __asan_storeN_noabort(unsigned int addr, size_t size) {
  kasan_check_memory(addr, size, /*is_write*/ true, (unsigned long)__builtin_return_address(0));
}
// -------------------------------------------------- end of implementation of instrumentation functions --------------------------------------------------


struct kasan_global_info {
  // Starting address of the variable
  const void *start;
  // Variable size
  size_t size;
  // 32-bit aligned size of global including the redzone
  size_t size_with_redzone;
  // Symbol name
  const void *name;
  const void *module_name;
  unsigned long has_dynamic_init;
  void *location;
  unsigned int odr_indicator;
};

static void asan_register_global(struct kasan_global_info *global) {
  unpoison_shadow((unsigned long)global->start, global->size);

  size_t aligned_size = (global->size + KASAN_SHADOW_MASK) & ~KASAN_SHADOW_MASK;
  poison_shadow((unsigned long)global->start + aligned_size,
              global->size_with_redzone - aligned_size,
              ASAN_SHADOW_GLOBAL_REDZONE_MAGIC);
}

void __asan_register_globals(struct kasan_global_info *globals, size_t size) {
  for (size_t i = 0; i < size; i++) asan_register_global(&globals[i]);
}

void __asan_unregister_globals(void *globals, size_t size) {}

// Empty placeholder implementation to supress linker error for undefined symbol
// printf("[kasan_dlmalloc] - __asan_load checking memory: %lx\n", addr); 
// printf("[kasan_dlmalloc] - __asan_store checking memory: %lx\n", addr);
void __asan_handle_no_return(void) {}
#define DEFINE_KASAN_LOAD_STORE_ROUTINES(size)                     \
void __asan_load##size##_noabort(unsigned long addr) {           \
  kasan_check_memory(addr, size, /*is_write*/ false, (unsigned long)__builtin_return_address(0)); \
}                                                                \
void __asan_store##size##_noabort(unsigned long addr) {          \
  kasan_check_memory(addr, size, /*is_write*/ true, (unsigned long)__builtin_return_address(0));  \
}

DEFINE_KASAN_LOAD_STORE_ROUTINES(1)
DEFINE_KASAN_LOAD_STORE_ROUTINES(2)
DEFINE_KASAN_LOAD_STORE_ROUTINES(4)
DEFINE_KASAN_LOAD_STORE_ROUTINES(8)
DEFINE_KASAN_LOAD_STORE_ROUTINES(16)

// printf("[kasan_dlmalloc] - __asan_report_store checking memory: %lx\n", addr); 
// printf("[kasan_dlmalloc] - __asan_report_load checking memory: %lx\n", addr); 
#define DEFINE_KASAN_REPORT_LOAD_STORE_ROUTINES(size)                     \
void __asan_report_load##size##_noabort(unsigned long addr) {           \
  kasan_check_memory(addr, size, /*is_write*/ false, (unsigned long)__builtin_return_address(0)); \
}                                                                \
void __asan_report_store##size##_noabort(unsigned long addr) {          \
  kasan_check_memory(addr, size, /*is_write*/ true, (unsigned long)__builtin_return_address(0));  \
}

DEFINE_KASAN_REPORT_LOAD_STORE_ROUTINES(1)
DEFINE_KASAN_REPORT_LOAD_STORE_ROUTINES(2)
DEFINE_KASAN_REPORT_LOAD_STORE_ROUTINES(4)
DEFINE_KASAN_REPORT_LOAD_STORE_ROUTINES(8)
DEFINE_KASAN_REPORT_LOAD_STORE_ROUTINES(16)
// printf("setting address: %lx\n", addr); 

#define DEFINE_KASAN_SET_SHADOW_ROUTINE(byte)              \
void __asan_set_shadow_##byte(void *addr, size_t size) { \
  memset(addr, 0x##byte, size);                          \
}

DEFINE_KASAN_SET_SHADOW_ROUTINE(00)  // addressable memory
DEFINE_KASAN_SET_SHADOW_ROUTINE(f1)  // stack left redzone
DEFINE_KASAN_SET_SHADOW_ROUTINE(f2)  // stack mid redzone
DEFINE_KASAN_SET_SHADOW_ROUTINE(f3)  // stack right redzone

void __asan_alloca_poison(void *addr, size_t size)
{

  // printf("__asan_alloca_poison");
  size_t rounded_up_size = round_up(size, KASAN_HEAP_HEAD_REDZONE_SIZE);
  size_t padding_size = round_up(size, KASAN_HEAP_HEAD_REDZONE_SIZE) -
      rounded_up_size;
  size_t rounded_down_size = round_down(size, KASAN_HEAP_HEAD_REDZONE_SIZE);

  unsigned long *left_redzone = (unsigned long *)(addr -
        KASAN_HEAP_HEAD_REDZONE_SIZE);
  unsigned long *right_redzone = (unsigned long *)(addr + rounded_up_size);

  unpoison_shadow(*(unsigned long *)(addr + rounded_down_size),
      size - rounded_down_size);
    poison_shadow(*left_redzone, KASAN_HEAP_HEAD_REDZONE_SIZE,
        KASAN_ALLOCA_LEFT);
    poison_shadow(*right_redzone, padding_size + KASAN_HEAP_HEAD_REDZONE_SIZE,
        KASAN_ALLOCA_RIGHT);
}

void __asan_allocas_unpoison(void *stack_top, ssize_t stack_bottom)
{
  // printf("__asan_allocas_unpoison");

  unpoison_shadow(*(unsigned long *)stack_top, (void *)stack_bottom - stack_top);
}
