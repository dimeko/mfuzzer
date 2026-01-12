#include <fdtdec.h>											// this is a dependency taken from inside uboot that defines many std funcionality
#include <libafl_qemu_wrapper.h>

int LIBAFL_FUZZ_INPUT_INTERNAL_COUNTER = 0;
char LIBAFL_FUZZ_INPUT_INTERNAL[];

static char LIBAFL_PREVIOUS_CHAR;

[[clang::optnone]]
int libafl_exit_crash(void)
{
	return 1;
}

[[clang::optnone]] // prevent optimization from clang!
int noinline libafl_exit_ok(void) {
    return 1;
}

int libafl_get_next_buffer_char(void)
{
	char _r = LIBAFL_FUZZ_INPUT_INTERNAL[LIBAFL_FUZZ_INPUT_INTERNAL_COUNTER++];
	if(LIBAFL_PREVIOUS_CHAR == '\n') {
		libafl_exit_ok();
		return -1;
	}
	LIBAFL_PREVIOUS_CHAR = _r;
	return (int)_r;
}