# Whole-program protocol · R4.10

Freeze before running the pilot. The unit is one complete Linux x86-64 executable. Only read the resulting files. Never run them. Keep all third-party material in ignored target/r410.

* Pilot [Lua 5.4.7](https://www.lua.org/ftp/) interpreter with its library ([MIT](https://www.lua.org/license.html)).
* Held out until the first candidate is built, [zlib 1.3.1](https://zlib.net/fossils/zlib-1.3.1.tar.gz) with its minigzip front end ([zlib](https://zlib.net/zlib_license.html)). Keep the first paired report even after corrections.
* Larger timing control, a stripped copy of the same local R4.9 release CLI used as the baseline.

Download both archives into target/r410 and run build.py from the checkout. Record SHA-256, tool versions and flags. Compare locked default release CLIs built on the same host. No debug or symbol sidecar goes to Revium.

1. Find starts in stripped images. Use defined nonzero-sized text functions (GNU nm, deduplicated by address) from their unstripped twins with debug info. Compare every reference, including those beyond catalog limits. Count extra starts strictly inside these intervals as spurious. Other extras are unknown (including linker stubs). Report matched / (matched + spurious), matched / total, unknown, misses and truncation. Check a newly found named function against debug lines and the stripped bytes independently.
2. Attempt direct analysis independent of discovery at 16 shortest reference starts and up to 16 more ordered by SHA-256 of decimal address, ties by address. Measure modeled / decoded instructions and fully source-linked output / attempts separately. Keep partial, failed, rejected, timeout and unverified outcomes visible. No equivalence credit for successful rendering.
3. Measure three new processes per CLI and image for catalog and first sampled selection, same machine and inputs. Record wall and peak RSS. Limit each command to 20 seconds. Report warm reuse separately. These development observations cannot support release speed claims.
4. Repeat both prior compiler suites separately with unchanged vectors. Require preservation of verified rows, fail closed on contradictions and report unscored printed expressions separately. No competitor or population inference.
