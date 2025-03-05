#include <fdtdec.h> // this is a dependency taken from inside uboot that defines many std funcionality
#include <../../mfuzzer/target/debug/include/libafl_qemu.h> // this line is going to be replaced
#include <libafl_qemu_wrapper.h>

int LIBAFL_FUZZ_INPUT_INTERNAL_COUNTER = 0;
char *LIBAFL_FUZZ_INPUT_INTERNAL;

int libafl_exit_ok(void) {
	libafl_qemu_end(LIBAFL_QEMU_END_OK);
	return 1;
}

int libafl_exit_crash(void) {
	libafl_qemu_end(LIBAFL_QEMU_END_CRASH);
	return 1;
}

int libafl_start_phys(int * _data, int _length) {
	libafl_qemu_start_phys(_data, _length);
	return 1;
}

int libafl_set_controlled_buffer(int * Buf) {
	LIBAFL_FUZZ_INPUT_INTERNAL = Buf;
	return 0;
}

char libafl_get_next_buffer_char(void) {
	return LIBAFL_FUZZ_INPUT_INTERNAL[
		LIBAFL_FUZZ_INPUT_INTERNAL_COUNTER++];
}