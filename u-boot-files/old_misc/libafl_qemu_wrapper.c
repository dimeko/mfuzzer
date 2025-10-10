#include <fdtdec.h>											// this is a dependency taken from inside uboot that defines many std funcionality
#include <../../mfuzzer/target/debug/include/libafl_qemu.h> // this line is going to be replaced
#include <libafl_qemu_wrapper.h>
#include <stdio.h>
int LIBAFL_FUZZ_INPUT_INTERNAL_COUNTER = 0;
char LIBAFL_FUZZ_INPUT_INTERNAL[];

static char LIBAFL_PREVIOUS_CHAR;

int libafl_exit_ok(void)
{
	// printf("exit ok\n");
	libafl_qemu_end(LIBAFL_QEMU_END_OK);
	return 1;
}

int libafl_exit_crash(void)
{
	// printf("crash NOT ok\n");
	libafl_qemu_end(LIBAFL_QEMU_END_CRASH);
	return 1;
}

int libafl_start_phys(char *_data, int _length)
{
	// if (LIBAFL_FUZZ_INPUT_INTERNAL != NULL) {
	// 	size_t len = strlen(LIBAFL_FUZZ_INPUT_INTERNAL); // or the actual size if known
	// 	memset(LIBAFL_FUZZ_INPUT_INTERNAL, 0, len);
	// }
	LIBAFL_FUZZ_INPUT_INTERNAL_COUNTER = 0;
	libafl_qemu_start_phys(_data, _length);
	// for (int i = 0; i < 2048; i++)
	// {
	// 	printf("%c", _data[i]);

	// }
	return 1;
}

int libafl_set_controlled_buffer(int *Buf)
{
	for (int i = 0; i < 2048; i++)
	{
		LIBAFL_FUZZ_INPUT_INTERNAL[i] = Buf[i];
		if (Buf[i] == 13)
		{
			break;
		}
	}
	// LIBAFL_FUZZ_INPUT_INTERNAL = Buf;
	return 0;
}

[[clang::optnone]] // prevent optimization from clang!
static void noinline libafl_manual_breakpoint(void) {
    return;
}

int libafl_get_next_buffer_char(void)
{
	char _r = LIBAFL_FUZZ_INPUT_INTERNAL[LIBAFL_FUZZ_INPUT_INTERNAL_COUNTER++];
	if(LIBAFL_PREVIOUS_CHAR == '\n') {
		// libafl_exit_ok();
		libafl_manual_breakpoint();
		return -1;
	}
	LIBAFL_PREVIOUS_CHAR = _r;
	// printf("%c", _r);
	return (int)_r;
}