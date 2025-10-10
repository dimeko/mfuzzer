#ifndef _KASAN_H
#define _KASAN_H
#include <linux/stddef.h>	/* for size_t */

void kasan_init(void);
void *kasan_malloc(size_t size);
// void kasan_free(void *ptr);

#endif