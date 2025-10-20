@patch@
@@
{
    ...
+	. = ALIGN(8);
+
+	. = 0x80a00000;
+
+	.kasan_shadow_memory : {
+		__kasan_shadow_memory_start = .;
+		. = . + 0x8000000;
+		__kasan_shadow_memory_end = .;
+	}
}