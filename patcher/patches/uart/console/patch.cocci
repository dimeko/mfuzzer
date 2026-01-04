
@patch_rule1@
@@
-#include <malloc.h>
+#include <malloc.h>
+#include <libafl_qemu_wrapper.h>

@patch_rule2@
@@
int getchar(...) {
    <...
-   ch = console_record_getc();
+   ch = libafl_get_next_buffer_char(); 
    ...>
}