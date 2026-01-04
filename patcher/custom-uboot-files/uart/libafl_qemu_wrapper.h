extern int LIBAFL_FUZZ_INPUT_INTERNAL_COUNTER;
extern char LIBAFL_FUZZ_INPUT_INTERNAL[];

extern int libafl_set_controlled_buffer(int *Buf);
extern int libafl_exit_ok(void);
extern int libafl_exit_crash(void);
extern int libafl_start_phys(char * _data, int _length);
extern int libafl_get_next_buffer_char(void);