@insert_change_kasan@
typedef ulong;
@@
- void mem_malloc_init(ulong start, ulong size);
+ void mem_malloc_init(ulong start, ulong size);
+ void change_kasan_redzones(int new_value);