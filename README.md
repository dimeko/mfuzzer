#### mfuzzer (fuzzing U-Boot)

`mfuzzer` currently uses the `sync_exit` `LibAFL` api. We have instrumented U-Boot (manually) and manage the fuzzing lifecycle through the target application itself.

Ideally we would manage the target with breakpoints set from the fuzzer but U-Boot performs the relocation stage and the symbols are being moved to higher addresses. As a result we find a difficult time in resolving the correct symbol addresses even if we know `relcaddr` and `reloc_offset`.

TODO:
- (try to) switch to the breakpoints technique, where we are going to set the breakpoints from the fuzzer without having to instrument the target manually.
- Fuzz commands (bootz, booti, bootm etc)


#### cpu.c with kasan 
```
000000008000bc1a <do_cpu_list>:
    8000bc1a:	7119                	addi	sp,sp,-128
    8000bc1c:	fc86                	sd	ra,120(sp)
    8000bc1e:	f8a2                	sd	s0,112(sp)
    8000bc20:	f4a6                	sd	s1,104(sp)
    8000bc22:	f0ca                	sd	s2,96(sp)
    8000bc24:	ecce                	sd	s3,88(sp)
    8000bc26:	e8d2                	sd	s4,80(sp)
    8000bc28:	e4d6                	sd	s5,72(sp)
    8000bc2a:	0100                	addi	s0,sp,128
    8000bc2c:	fe017113          	andi	sp,sp,-32
    8000bc30:	41b59537          	lui	a0,0x41b59
    8000bc34:	ab35051b          	addiw	a0,a0,-1357 # 41b58ab3 <_start-0x3e4a754d>
    8000bc38:	e02a                	sd	a0,0(sp)
    8000bc3a:	0007a517          	auipc	a0,0x7a
    8000bc3e:	7d450513          	addi	a0,a0,2004 # 8008640e <source_help_text+0x43df>
    8000bc42:	e42a                	sd	a0,8(sp)
    8000bc44:	00000517          	auipc	a0,0x0
    8000bc48:	fd650513          	addi	a0,a0,-42 # 8000bc1a <do_cpu_list>
    8000bc4c:	e82a                	sd	a0,16(sp)
    8000bc4e:	850a                	mv	a0,sp
    8000bc50:	810d                	srli	a0,a0,0x3
    8000bc52:	6f30c5b7          	lui	a1,0x6f30c
    8000bc56:	b505899b          	addiw	s3,a1,-1200 # 6f30bb50 <_start-0x10cf44b0>
    8000bc5a:	99aa                	add	s3,s3,a0
    8000bc5c:	554d                	li	a0,-13
    8000bc5e:	00a983a3          	sb	a0,7(s3)
    8000bc62:	00a98323          	sb	a0,6(s3)
    8000bc66:	00a982a3          	sb	a0,5(s3)
    8000bc6a:	00098223          	sb	zero,4(s3)
    8000bc6e:	5545                	li	a0,-15
    8000bc70:	00a981a3          	sb	a0,3(s3)
    8000bc74:	0006e617          	auipc	a2,0x6e
    8000bc78:	a8463603          	ld	a2,-1404(a2) # 800796f8 <   +0x40>
    8000bc7c:	00a98123          	sb	a0,2(s3)
    8000bc80:	00a980a3          	sb	a0,1(s3)
    8000bc84:	00a98023          	sb	a0,0(s3)
    8000bc88:	f032                	sd	a2,32(sp)
    8000bc8a:	1028                	addi	a0,sp,40
    8000bc8c:	00355613          	srli	a2,a0,0x3
    8000bc90:	95b2                	add	a1,a1,a2
    8000bc92:	b5058583          	lb	a1,-1200(a1)
    8000bc96:	02010a13          	addi	s4,sp,32
    8000bc9a:	e9ad                	bnez	a1,8000bd0c <do_cpu_list+0xf2>
    8000bc9c:	04100513          	li	a0,65
    8000bca0:	02a10423          	sb	a0,40(sp)
    8000bca4:	4501                	li	a0,0
    8000bca6:	b1bff0ef          	jal	8000b7c0 <print_cpu_list>
    8000bcaa:	4481                	li	s1,0
    8000bcac:	00068517          	auipc	a0,0x68
    8000bcb0:	bf450913          	addi	s2,a0,-1036 # 800738a0 <.str.22>
    8000bcb4:	4aa1                	li	s5,8
    8000bcb6:	000a4603          	lbu	a2,0(s4)
    8000bcba:	854a                	mv	a0,s2
    8000bcbc:	85a6                	mv	a1,s1
    8000bcbe:	108630ef          	jal	8006edc6 <printf>
    8000bcc2:	2485                	addiw	s1,s1,1
    8000bcc4:	0a05                	addi	s4,s4,1
    8000bcc6:	ff5498e3          	bne	s1,s5,8000bcb6 <do_cpu_list+0x9c>
    8000bcca:	45e03537          	lui	a0,0x45e03
    8000bcce:	60e5051b          	addiw	a0,a0,1550 # 45e0360e <_start-0x3a1fc9f2>
    8000bcd2:	e02a                	sd	a0,0(sp)
    8000bcd4:	000983a3          	sb	zero,7(s3)
    8000bcd8:	00098323          	sb	zero,6(s3)
    8000bcdc:	000982a3          	sb	zero,5(s3)
    8000bce0:	00098223          	sb	zero,4(s3)
    8000bce4:	000981a3          	sb	zero,3(s3)
    8000bce8:	00098123          	sb	zero,2(s3)
    8000bcec:	000980a3          	sb	zero,1(s3)
    8000bcf0:	00098023          	sb	zero,0(s3)
    8000bcf4:	4501                	li	a0,0
    8000bcf6:	f8040113          	addi	sp,s0,-128
    8000bcfa:	70e6                	ld	ra,120(sp)
    8000bcfc:	7446                	ld	s0,112(sp)
    8000bcfe:	74a6                	ld	s1,104(sp)
    8000bd00:	7906                	ld	s2,96(sp)
    8000bd02:	69e6                	ld	s3,88(sp)
    8000bd04:	6a46                	ld	s4,80(sp)
    8000bd06:	6aa6                	ld	s5,72(sp)
    8000bd08:	6109                	addi	sp,sp,128
    8000bd0a:	8082                	ret
    8000bd0c:	00757613          	andi	a2,a0,7
    8000bd10:	f8b646e3          	blt	a2,a1,8000bc9c <do_cpu_list+0x82>
    8000bd14:	015140ef          	jal	80020528 <__asan_report_store1_noabort>
    8000bd18:	b751                	j	8000bc9c <do_cpu_list+0x82>
```

#### cpu.c without kasan

```
000000008000ba04 <do_cpu_list>:
    8000ba04:	7179                	addi	sp,sp,-48
    8000ba06:	f406                	sd	ra,40(sp)
    8000ba08:	f022                	sd	s0,32(sp)
    8000ba0a:	ec26                	sd	s1,24(sp)
    8000ba0c:	e84a                	sd	s2,16(sp)
    8000ba0e:	e44e                	sd	s3,8(sp)
    8000ba10:	04100513          	li	a0,65
    8000ba14:	00a10023          	sb	a0,0(sp)
    8000ba18:	00a100a3          	sb	a0,1(sp)
    8000ba1c:	00a10123          	sb	a0,2(sp)
    8000ba20:	00a101a3          	sb	a0,3(sp)
    8000ba24:	00a10223          	sb	a0,4(sp)
    8000ba28:	00a102a3          	sb	a0,5(sp)
    8000ba2c:	00a10323          	sb	a0,6(sp)
    8000ba30:	00a103a3          	sb	a0,7(sp)
    8000ba34:	00a10423          	sb	a0,8(sp)
    8000ba38:	4501                	li	a0,0
    8000ba3a:	d87ff0ef          	jal	8000b7c0 <print_cpu_list>
    8000ba3e:	4401                	li	s0,0
    8000ba40:	848a                	mv	s1,sp
    8000ba42:	0007a517          	auipc	a0,0x7a
    8000ba46:	ae850913          	addi	s2,a0,-1304 # 8008552a <source_help_text+0x4480>
    8000ba4a:	49a1                	li	s3,8
    8000ba4c:	0004c603          	lbu	a2,0(s1)
    8000ba50:	854a                	mv	a0,s2
    8000ba52:	85a2                	mv	a1,s0
    8000ba54:	7ac620ef          	jal	8006e200 <printf>
    8000ba58:	2405                	addiw	s0,s0,1
    8000ba5a:	0485                	addi	s1,s1,1
    8000ba5c:	ff3418e3          	bne	s0,s3,8000ba4c <do_cpu_list+0x48>
    8000ba60:	4501                	li	a0,0
    8000ba62:	70a2                	ld	ra,40(sp)
    8000ba64:	7402                	ld	s0,32(sp)
    8000ba66:	64e2                	ld	s1,24(sp)
    8000ba68:	6942                	ld	s2,16(sp)
    8000ba6a:	69a2                	ld	s3,8(sp)
    8000ba6c:	6145                	addi	sp,sp,48
    8000ba6e:	8082                	ret
```

#### Build u-boot
```bash
make qemu-riscv64_defconfig
make CC=clang-19 HOSTCC=clang-19 CROSS_COMPILE=riscv64-unknown-linux-gnu- GCC_TOOLCHAIN_DIR=/opt/riscv/bin/
```

### How to create a dummy image for snapshots

LibAFL/fuzzers/full_system/qemu_baremetal/Justfile: 
```Makefile
image: target_dir
    qemu-img create -f qcow2 {{DUMMY_IMG}} 32M
```

### UART crash analysis

First crash with havoc mutation log:
```
0xb990524713ee443e: "0x90000000", " -> breakpoint address 2147625554 -> kasan_bug_report_breakpoint crash -> result Crash -> execution 105 -> elapsed time 248.036074865s"
```

### Retrieving fuzz input inside uboot given by the fuzzer

```c
static int boot_get_kernel(const char *addr_fit, struct bootm_headers *images,
			   ulong *os_data, ulong *os_len, const void **kernp)
{
#if CONFIG_IS_ENABLED(LEGACY_IMAGE_FORMAT)
	struct legacy_img_hdr	*hdr;
#endif
	ulong		img_addr;
	const void *buf;
	const char *fit_uname_config = NULL, *fit_uname_kernel = NULL;
#if CONFIG_IS_ENABLED(FIT)
	int		os_noffset;
#endif

#ifdef CONFIG_ANDROID_BOOT_IMAGE
	const void *boot_img;
	const void *vendor_boot_img;
#endif
	img_addr = genimg_get_kernel_addr_fit(addr_fit, &fit_uname_config,
					      &fit_uname_kernel);




	const uint8_t * bufaa = (const uint8_t*)img_addr;
	printf("addr: %#010x\n", img_addr);
	printf("bufaa: %#010x\n", &bufaa);
	printf("bufaa: %#010x\n", *bufaa);
	printf("bufaa[0]: %d\n", bufaa[0]);
	printf("bufaa[1]: %d\n", bufaa[1]);
	printf("bufaa[2]: %d\n", bufaa[2]);
	printf("bufaa[3]: %d\n", bufaa[3]);
	if (bufaa[0] == 'F') {
		if (bufaa[1] == 'U') {
			if (bufaa[2] == 'Z') {
				if (bufaa[3] == 'Z') {
					char * made_to_fail = malloc(sizeof(char) * 2);
					made_to_fail[0] = '1';
					made_to_fail[1] = '1';
					made_to_fail[2] = '1';
					made_to_fail[3] = '1';
				}
			}
		}
	}

	if (IS_ENABLED(CONFIG_CMD_BOOTM_PRE_LOAD))
		img_addr += image_load_offset;

	bootstage_mark(BOOTSTAGE_ID_CHECK_MAGIC);

	/* check image type, for FIT images get FIT kernel node */
	*os_data = *os_len = 0;
	buf = map_sysmem(img_addr, 0);
	switch (genimg_get_format(buf)) {
#if CONFIG_IS_ENABLED(LEGACY_IMAGE_FORMAT)
	case IMAGE_FORMAT_LEGACY:
		printf("## Booting kernel from Legacy Image at %08lx ...\n",
		       img_addr);
		hdr = image_get_kernel(img_addr, images->verify);
		if (!hdr)
			return -EINVAL;
		bootstage_mark(BOOTSTAGE_ID_CHECK_IMAGETYPE);

		/* get os_data and os_len */
		switch (image_get_type(hdr)) {
		case IH_TYPE_KERNEL:
		case IH_TYPE_KERNEL_NOLOAD:
			*os_data = image_get_data(hdr);
			*os_len = image_get_data_size(hdr);
			break;
		case IH_TYPE_MULTI:
			image_multi_getimg(hdr, 0, os_data, os_len);
			break;
		case IH_TYPE_STANDALONE:
			*os_data = image_get_data(hdr);
			*os_len = image_get_data_size(hdr);
			break;
		default:
			bootstage_error(BOOTSTAGE_ID_CHECK_IMAGETYPE);
			return -EPROTOTYPE;
		}

		/*
		 * copy image header to allow for image overwrites during
		 * kernel decompression.
		 */
		memmove(&images->legacy_hdr_os_copy, hdr,
			sizeof(struct legacy_img_hdr));

		/* save pointer to image header */
		images->legacy_hdr_os = hdr;

		images->legacy_hdr_valid = 1;
		bootstage_mark(BOOTSTAGE_ID_DECOMP_IMAGE);
		break;
#endif
#if CONFIG_IS_ENABLED(FIT)
	case IMAGE_FORMAT_FIT:
		os_noffset = fit_image_load(images, img_addr,
				&fit_uname_kernel, &fit_uname_config,
				IH_ARCH_DEFAULT, IH_TYPE_KERNEL,
				BOOTSTAGE_ID_FIT_KERNEL_START,
				FIT_LOAD_IGNORED, os_data, os_len);
		if (os_noffset < 0)
			return -ENOENT;

		images->fit_hdr_os = map_sysmem(img_addr, 0);
		images->fit_uname_os = fit_uname_kernel;
		images->fit_uname_cfg = fit_uname_config;
		images->fit_noffset_os = os_noffset;
		break;
#endif
```