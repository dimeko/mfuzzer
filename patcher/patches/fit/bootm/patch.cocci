@patch_rule1@
@@

+
+__attribute__((optnone)) static void successful_image_verification_breakpoint(void)
+{
+    return;
+}
+
int bootm_run_states(...) {
    ...
}


@patch_rule2@
@@
int bootm_run_states(...) {
    <...
	if (!ret && (states & BOOTM_STATE_FINDOTHER)) {
		...
	}
+   successful_image_verification_breakpoint();
    ...>
}