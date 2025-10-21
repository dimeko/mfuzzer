### Files to patch / change

#### Dependencies: `coccinelle`

##### `coccincelle`
```bash
sudo apt-get update
sudo apt-get install coccinelle
```

##### Changes
- git
    ```
        modified:   arch/riscv/cpu/u-boot.lds
        modified:   cmd/Makefile
        modified:   cmd/bdinfo.c
        modified:   common/board_f.c
        modified:   common/dlmalloc.c
        modified:   include/asm-generic/global_data.h
        modified:   include/malloc.h
    ```

- git ignored
    ```
        .config
    ```

#### Changes

- `arch/riscv/cpu/u-boot.lds`
    ```lds
        
        . = ALIGN(8);

        . = 0x80a00000;

        .kasan_shadow_memory : {
            __kasan_shadow_memory_start = .;
            . = . + 0x8000000;
            __kasan_shadow_memory_end = .;
        }

    } // this is the last line
    ```

- `cmd/Makefile`
    ```Makefile
    CFLAGS_bdinfo.o = -fsanitize=kernel-address 
    CFLAGS_bdinfo.o += -fno-builtin 
    CFLAGS_bdinfo.o += -mllvm -asan-mapping-offset=0x70700000
    CFLAGS_bdinfo.o += -mllvm -asan-instrumentation-with-call-threshold=0
    CFLAGS_bdinfo.o += -fno-stack-protector
    CFLAGS_bdinfo.o += -mllvm -asan-stack-dynamic-alloca=1
    CFLAGS_bdinfo.o += -mllvm -asan-stack=1 
    CFLAGS_bdinfo.o += -mllvm -asan-globals=1
    ```
    The above chunk can be added wherever we want on whichever object file we want to sanitize

- `md/bdinfo.c` (this is only for an example)
    ```C
    #include <malloc.h>

    ...
    int do_bdinfo(struct cmd_tbl *cmdtp, int flag, int argc, char *
    const argv[])
            struct getopt_state gs;
            int opt;
        char *made_to_fail;
        made_to_fail = malloc(10 * sizeof(char));
        made_to_fail[0] = 'A';
        made_to_fail[1] = 'S';
        made_to_fail[2] = 'N';
        made_to_fail[3] = 'A';
        made_to_fail[4] = 'M';
        made_to_fail[5] = 'M';
        made_to_fail[6] = 'M';
        made_to_fail[7] = 'M';
        made_to_fail[8] = 'M';
        made_to_fail[9] = '\0';
        made_to_fail[10] = 'M';

        free(made_to_fail);
    ...
    }
    ```

- `common/board_f.c`
    ```C
    static int jump_to_copy(void)
                    board_init_f_r_trampoline(gd->start_addr_sp) {
    ...
        # endif
        #else
            gd->reloc_off=0x0;
            gd->relocaddr=CONFIG_TEXT_BASE;
            relocate_code(gd->start_addr_sp, gd->new_gd, gd->relocaddr);
        #endif
    ...
    }
    ```

- `common/dlmalloc.c`: <b>FILE inside folder</b>

- `include/asm-generic/global_data.h`
    ```C
    struct global_data {
            struct upl *upl;
    #endif
        unsigned long kasan_shadow_start;
        unsigned long kasan_shadow_end;
        unsigned long kasan_shadow_offset;
    };
    #ifndef DO_DEPS_ONLY
    static_assert(sizeof(struct global_data) == GD_SIZE);
    ```

- `include/malloc.h`
    ```C
    void change_kasan_redzones(int new_value);

    // right before the end 

    #endif /* __MALLOC_H__ */
    ```

- `.config`
    ```
    CONFIG_BOOTDELAY=0
    ...
    CONFIG_BOOTCOMMAND="bootm 0x90000000"
    ```

### Using KASAN

In order to use `KASAN` we just need to build the object file we want to sanitize with the below flags:
```
    CFLAGS_bdinfo.o = -fsanitize=kernel-address 
    CFLAGS_bdinfo.o += -fno-builtin 
    CFLAGS_bdinfo.o += -mllvm -asan-mapping-offset=0x70700000
    CFLAGS_bdinfo.o += -mllvm -asan-instrumentation-with-call-threshold=0
    CFLAGS_bdinfo.o += -fno-stack-protector
    CFLAGS_bdinfo.o += -mllvm -asan-stack-dynamic-alloca=1
    CFLAGS_bdinfo.o += -mllvm -asan-stack=1 
    CFLAGS_bdinfo.o += -mllvm -asan-globals=1
```
This is the U-Boot way of adding custom flags to object files compilation. So we have the below three interesting `Makefiles`:
- `boot/Makefile`
- `cmd/Makefile`
- `common/Makefile`

We can choose whichever `.o` file we see in the file that is built and add the above `KASAN` flags.
One liner:
```
    CFLAGS_bdinfo.o = -fsanitize=kernel-address -fno-builtin -mllvm -asan-mapping-offset=0x70700000 -mllvm -asan-instrumentation-with-call-threshold=0 -fno-stack-protector -mllvm -asan-stack-dynamic-alloca=1 -mllvm -asan-stack=1  -mllvm -asan-globals=1
```

### Why KASAN offset -> `0x70700000`

This is a very important question to start explaining what `KASAN` is in general.
As explained many times in various documents, `KASAN` memory (shadow memory) lives inside the same memory where the running program exists and runs. So it can be somewhere next to the `bss` section, the heap, the stack, wherever we choose (theoretically). Shadow memory is a one-to-one matching memory with the real one. So 1 byte of real memory corresponds to 1 bit of shadow memory. The question at this point is. How large should the shadow memory be, in order to fit the whole real memory?
Of course `RealMemorySize / 8`, where `RealMemorySize` is chosen by the qemu command: `qemu-system-riscv64 ... -m 1024M ...`
In our case this results to = `0x8000000` which is `134217728` bytes. 
The next entity that we have to be aware of, is the `KASAN` shadow offset, which is approximately the  bytes from the start of the memoery to the start of the shadow memory. 
      
      0x80000000                           | 0x80a00000    +     0x8000000   =   0x88a00000   |
----- mem_start  --- (sections mapped) --- | shadow_mem_start - (shadow mem) - shadow_mem_end | --- (rest memory, stack, heap etc) ---
     |                                     |
     | ------ shadow memory offset ------- |

So in our case, which is `0x70700000`, it is because ...