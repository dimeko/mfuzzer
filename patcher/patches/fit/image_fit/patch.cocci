@patch_rule1@
@@

+
+__attribute__((optnone)) static void successful_image_hash_breakpoint(void)
+{
+    return;
+}
+
int fit_image_check_hash(...) {
    ...
}


@patch_rule2@
expression list args;
statement S;
@@
int fit_image_check_hash(...) {
    <...
+   successful_image_hash_breakpoint();
    if (calculate_hash(args)) S
    ...>
}
