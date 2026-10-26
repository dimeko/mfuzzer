
@patch_rule@
@@
int jump_to_copy(...) {
    <...
-   relocate_code(gd->start_addr_sp, gd->new_gd, gd->relocaddr);
+   gd->reloc_off=0x0;
+   gd->relocaddr=CONFIG_TEXT_BASE;
+   relocate_code(gd->start_addr_sp, gd->new_gd, gd->relocaddr);
    ...>
}
