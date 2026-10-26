extern int LIBAFL_FUZZ_INPUT_INTERNAL_COUNTER;
extern char LIBAFL_FUZZ_INPUT_INTERNAL[];

extern int libafl_exit_ok(void);
extern int libafl_exit_crash(void);
extern int libafl_get_next_buffer_char(void);