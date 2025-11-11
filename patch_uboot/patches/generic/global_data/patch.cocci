@patch_rule1@
identifier f;
@@
struct global_data {
    ...
+       unsigned long kasan_shadow_start;
+       unsigned long kasan_shadow_end;
+       unsigned long kasan_shadow_offset;
};
