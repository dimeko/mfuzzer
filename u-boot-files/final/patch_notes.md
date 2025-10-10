### Files patched / changed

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
