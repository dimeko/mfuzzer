@patch_rule1@
@@

+
+__attribute__((optnone)) static void successful_config_sig_breakpoint(void)
+{
+    return;
+}
+
int fit_config_verify_required_keys(...) {
    ...
}


@patch_rule2@
identifier ret;
expression E1, E2, E3, E4;
@@
int fit_config_verify_required_keys(...) {
    <...
+   successful_config_sig_breakpoint();
    ret = fit_config_verify_key(E1, E2, E3, E4);
    ...>
}
