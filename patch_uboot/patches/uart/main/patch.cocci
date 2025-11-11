@patch_rule1@
@@
-#include <autoboot.h>
+#include <libafl_qemu_wrapper.h>
+#include <autoboot.h>

@patch_rule2@
@@
-cli_loop();
+libafl_start_phys(LIBAFL_FUZZ_INPUT_INTERNAL, 2048);
+cli_loop();