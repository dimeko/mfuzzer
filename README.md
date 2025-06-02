#### mfuzzer (fuzzing U-Boot)

`mfuzzer` currently uses the `sync_exit` `LibAFL` api. We have instrumented U-Boot (manually) and manage the fuzzing lifecycle through the target application itself.

Ideally we would manage the target with breakpoints set from the fuzzer but U-Boot performs the relocation stage and the symbols are being moved to higher addresses. As a result we find a difficult time in resolving the correct symbol addresses even if we know `relcaddr` and `reloc_offset`.

TODO:
- (try to) switch to the breakpoints technique, where we are going to set the breakpoints from the fuzzer without having to instrument the target manually.
- Fuzz commands (bootz, booti, bootm etc)