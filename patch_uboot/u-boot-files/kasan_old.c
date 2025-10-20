#include "kasan.h"
#include <malloc.h>
#include <mapmem.h>
#include <log.h>
#include "string.h"
#include <linux/stddef.h>	/* for size_t */
#include <asm/global_data.h>
// #include <valgrind/valgrind.h>

#define KASAN_SHADOW_SHIFT 3
#define KASAN_SHADOW_GRANULE_SIZE (1UL << KASAN_SHADOW_SHIFT)
#define KASAN_SHADOW_MASK (KASAN_SHADOW_GRANULE_SIZE - 1)


#define ASAN_SHADOW_UNPOISONED_MAGIC 0x00
#define ASAN_SHADOW_RESERVED_MAGIC 0xff
#define ASAN_SHADOW_GLOBAL_REDZONE_MAGIC 0xf9
#define ASAN_SHADOW_HEAP_HEAD_REDZONE_MAGIC 0xfa
#define ASAN_SHADOW_HEAP_TAIL_REDZONE_MAGIC 0xfb
#define ASAN_SHADOW_HEAP_FREE_MAGIC 0xfd
#define KASAN_ALLOCA_LEFT	0xCA
#define KASAN_ALLOCA_RIGHT	0xCB
DECLARE_GLOBAL_DATA_PTR;
// #define kasan_mem_to_shadow(addr) \
//   (((addr) >> KASAN_SHADOW_SHIFT) + KASAN_SHADOW_MAPPING_OFFSET)
// #define kasan_shadow_to_mem(shadow) \
//   (((shadow) - KASAN_SHADOW_MAPPING_OFFSET) << KASAN_SHADOW_SHIFT)

// #define KASAN_SHADOW_MAPPING_OFFSET ((__kasan_shadow_memory) - (MEMORY_START >> KASAN_SHADOW_SHIFT))
#ifdef CONFIG_KASANI
int kasan_ready = 0;

extern char __kasan_shadow_memory_start;
extern char __kasan_shadow_memory_end;

unsigned long *kasan_memory_start;
// unsigned long *kasan_memory_end;

static void *kasan_alloc_simple(size_t bytes, int align)
{
	ulong addr, new_ptr;
	void *ptr;

	addr = ALIGN(gd->malloc_base + gd->malloc_ptr, align);
	new_ptr = addr + bytes - gd->malloc_base;
	log_debug("size=%lx, ptr=%lx, limit=%x: ", (ulong)bytes, new_ptr,
		  gd->malloc_limit);
	if (new_ptr > gd->malloc_limit) {
		log_err("alloc space exhausted ptr %lx limit %x\n", new_ptr,
			gd->malloc_limit);
		return NULL;
	}

	ptr = map_sysmem(addr, bytes);
	gd->malloc_ptr = ALIGN(new_ptr, sizeof(new_ptr));

	return ptr;
}

// -------------------------------------------------- shadow - mem --------------------------------------------------
unsigned long kasan_mem_to_shadow(unsigned long addr) {
    // printf("[kasan]: addr: %lx, kasan_shadow_offset: %lx, shifted: %lx\n", addr, gd->kasan_shadow_offset, (addr >> KASAN_SHADOW_SHIFT) + gd->kasan_shadow_offset);
    return (addr >> KASAN_SHADOW_SHIFT) + gd->kasan_shadow_offset;
}

unsigned long kasan_shadow_to_mem(unsigned long shadow_addr) {
    return (shadow_addr - gd->kasan_shadow_offset) << KASAN_SHADOW_SHIFT;
}
// -------------------------------------------------- end of shadow - mem --------------------------------------------------

static void poison_shadow(unsigned long address, size_t size, uint8_t value) {
    unsigned long shadow_start, shadow_end;
    size_t shadow_length = 0;
  
    shadow_start = kasan_mem_to_shadow(address);
    shadow_end = kasan_mem_to_shadow(address + size - 1) + 1;
    shadow_length = shadow_end - shadow_start;
    printf("[kasan] poisoning start  -> %lx\n", shadow_start);
  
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
void __asan_handle_no_return(void) {}

// -------------------------------------------------- kasan malloc hook --------------------------------------------------
void kasan_init(void) {
    if(gd->relocaddr != 0x0) {
        printf("[kasan]: trying to init kasan. kasan_ready: %d, relocaddr: %lx\n", kasan_ready, gd->relocaddr);
        if(kasan_ready == 0) {
            printf("[kasan] gd->kasan_shadow_start   -> %lx\n", gd->kasan_shadow_start);
            if(gd->kasan_shadow_start == 0x0) {
                printf("[kasan] new kasan start memory\n");
                gd->kasan_shadow_start = (unsigned long )&__kasan_shadow_memory_start;
            }
            // kasan_memory_end = (unsigned long *)&__kasan_shadow_memory_end;
            printf("[kasan] initializing kasan\n");
            printf("[kasan] kasan_memory_start -> %lx\n", gd->kasan_shadow_start);
            // printf("[kasan]: kasan_memory_end   -> %lx\n", kasan_memory_end);
            printf("[kasan] gd->malloc_base   -> %lx\n", gd->malloc_base);
    
            gd->kasan_shadow_offset = (unsigned long)gd->kasan_shadow_start - (gd->malloc_base >> KASAN_SHADOW_SHIFT);
            printf("[kasan] gd->kasan_shadow_offset   -> %lx\n", gd->kasan_shadow_offset);
            // poison_shadow(gd->kasan_shadow_start, 0x2000000, // dimeko: this is the memory size
            //     ASAN_SHADOW_RESERVED_MAGIC);
            kasan_ready = 1;
        }
    }
}

struct KASAN_HEAP_HEADER {
    unsigned int aligned_size;
};

void *kasan_malloc(size_t bytes) {
    // printf("[kasan]: relocaddr: %lx\n", gd->relocaddr);
    // printf("[kasan] gd->malloc_base   -> %lx\n", gd->malloc_base);
    // kasan_init();
    // if(kasan_ready != 1) { 
    //     printf("[kasan] simple_malloc\n");
   
    //     void *ptr;
    //     ptr = kasan_alloc_simple(bytes, 1);
    //     if (!ptr)
    //         return ptr;

    //     log_debug("%lx\n", (ulong)ptr);
    //     return ptr;
    // }
    printf("[kasan] kasan_malloc\n");

	// VALGRIND_MALLOCLIKE_BLOCK(ptr, bytes, 0, false);
    struct KASAN_HEAP_HEADER *kasan_heap_hdr = NULL;
    unsigned int algined_size = (bytes + KASAN_SHADOW_MASK) & (~KASAN_SHADOW_MASK);
    unsigned int total_size = algined_size + KASAN_HEAP_HEAD_REDZONE_SIZE +
                              KASAN_HEAP_TAIL_REDZONE_SIZE;
    void *kptr = kasan_alloc_simple(total_size, 1);
    if (kptr == NULL) return NULL;

    kasan_heap_hdr = (struct KASAN_HEAP_HEADER *)kptr;
    kasan_heap_hdr->aligned_size = algined_size;
    unpoison_shadow((unsigned long)(kptr + KASAN_HEAP_HEAD_REDZONE_SIZE), bytes);
    poison_shadow((unsigned long)kptr, KASAN_HEAP_HEAD_REDZONE_SIZE,
        ASAN_SHADOW_HEAP_HEAD_REDZONE_MAGIC);
    poison_shadow(
        (unsigned long)(kptr + KASAN_HEAP_HEAD_REDZONE_SIZE + algined_size),
        KASAN_HEAP_TAIL_REDZONE_SIZE, ASAN_SHADOW_HEAP_TAIL_REDZONE_MAGIC);
        
    // printf("\n\n[kasan] Allocating\nmmmalloc_simple: malloc %zu bytes\n", bytes);
    // printf("[kasan] given bytes: %d\n", bytes);
    // printf("[kasan] given aligned bytes: %d\n", algined_size);
    // printf("[kasan] kasan_heap_hdr->aligned_size: %d\n", kasan_heap_hdr->aligned_size);
    // printf("[kasan] kptr: %lx\n", kptr);
    // printf("[kasan] ptr:  %lx\n", ptr);
    return kptr + KASAN_HEAP_HEAD_REDZONE_SIZE;
}
// -------------------------------------------------- end of kasan malloc hoo --------------------------------------------------

// -------------------------------------------------- printing utility function --------------------------------------------------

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
// -------------------------------------------------- end printing utility function --------------------------------------------------


// -------------------------------------------------- shadow memory checks --------------------------------------------------
static inline unsigned long get_poisoned_shadow_address(unsigned long addr,
    size_t size) {
        // kasan_init();
        // unsigned long *__kasan_memory_start = (unsigned long *)&__kasan_shadow_memory_start;
        // printf("[kasan]: gd->malloc_base %lx\n", gd->malloc_base);
        // printf("[kasan]: __kasan_memory_start: %lx\n", __kasan_memory_start);
        // printf("[kasan]: kasan_memory_start: %lx\n", kasan_memory_start);
        // printf("[kasan]: shadow_memory_offset: %lx\n", gd->kasan_shadow_offset);
    // printf("addr: 0x%lx\n", addr);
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

static inline int kasan_check_memory(unsigned long addr, size_t size,
    uint8_t write, unsigned long pc) {

    if(kasan_ready == 0) {
        return 0;
    }
    int buggy_shadow_address;
    if (size == 0) return 1;

    // there is 256 MB of RAM starting at 0x40000000
    if (addr < gd->malloc_base) return 1; // dimeko: Ithere was check (addr > TARGET_DRAM_END). Maybe put it back.

    buggy_shadow_address = get_poisoned_shadow_address(addr, size);
    if (buggy_shadow_address == 0) return 1;

    kasan_bug_report(addr, size, buggy_shadow_address, write, pc);
    return 0;
}
// -------------------------------------------------- end of shadow memory checks --------------------------------------------------
// -------------------------------------------------- implementation of instrumentation functions --------------------------------------------------
void __asan_loadN_noabort(unsigned int addr, unsigned int size) {
    kasan_check_memory(addr, size, /*is_write*/ false, (unsigned long)__builtin_extract_return_addr(__builtin_return_address(0)));
}

void __asan_storeN_noabort(unsigned int addr, size_t size) {
    kasan_check_memory(addr, size, /*is_write*/ true, (unsigned long)__builtin_extract_return_addr(__builtin_return_address(0)));
}
// -------------------------------------------------- end of implementation of instrumentation functions --------------------------------------------------


#define DEFINE_KASAN_LOAD_STORE_ROUTINES(size)                     \
  void __asan_load##size##_noabort(unsigned long addr) {           \
    kasan_check_memory(addr, size, /*is_write*/ false, (unsigned long)__builtin_extract_return_addr(__builtin_return_address(0))); \
  }                                                                \
  void __asan_store##size##_noabort(unsigned long addr) {          \
    kasan_check_memory(addr, size, /*is_write*/ true, (unsigned long)__builtin_extract_return_addr(__builtin_return_address(0)));  \
  }

DEFINE_KASAN_LOAD_STORE_ROUTINES(1)
DEFINE_KASAN_LOAD_STORE_ROUTINES(2)
DEFINE_KASAN_LOAD_STORE_ROUTINES(4)
DEFINE_KASAN_LOAD_STORE_ROUTINES(8)
DEFINE_KASAN_LOAD_STORE_ROUTINES(16)

// Local variable KASan instrumentation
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
    if(kasan_ready == 0) {
        return;
    }
    printf("__asan_alloca_poison");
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
    if(kasan_ready == 0) {
        return;
    }
    printf("__asan_allocas_unpoison");

	unpoison_shadow(*(unsigned long *)stack_top, (void *)stack_bottom - stack_top);
}
#endif