<!--
Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
SPDX-License-Identifier: GPL-3.0-or-later
-->
# Replay the fuzz corpus

Run the CI regression tests from the repository root on Linux x86-64
with GCC and CMake. Replay needs no fuzzing engine.

```sh
cmake -S . -B build-replay -DLXP_BUILD_FUZZ=ON \
  -DLXP_FUZZ_ENGINE=replay -DLXP_SANITIZE=ON
cmake --build build-replay -j"$(nproc)" --target \
  fuzz_fdpic fuzz_etrel fuzz_cpio fuzz_path fuzz_9p fuzz_syscall
ASAN_OPTIONS=detect_leaks=0 ctest --test-dir build-replay -R _corpus --output-on-failure
```

Expect six passing tests. To replay a single input, pass its path to
the matching executable.

```sh
ASAN_OPTIONS=detect_leaks=0 build-replay/fuzz/fuzz_9p fuzz/corpus/9p/regress_shortreply
```

Replay and AFL++ enable ASan and UBSan with `LXP_SANITIZE=ON`.
libFuzzer always enables both. All six sanitized harnesses and their
shared objects disable the UBSan checks `alignment` and `nonnull-attribute`.

## Choose a target

| Harness | What it exercises |
|---|---|
| `fuzz_fdpic` | FDPIC ELF loading with guarded image and region buffers |
| `fuzz_etrel` | Relocatable ELF object loading |
| `fuzz_cpio` | Unpacking a newc archive into a root filesystem |
| `fuzz_path` | Path normalization and symlink resolution |
| `fuzz_9p` | 9P replies fed directly to the parser through `lxp_netfs_fuzz_feed()` |
| `fuzz_syscall` | Guest pointer checks against a fixed buffer for selected syscalls |

FDPIC stores addresses in 32 bits. On a 64-bit host, check for pointer
truncation when investigating a crash. The low-address mapping in
`tests/framework/lxp_lowbuf.h` is best effort.

For sequences involving timeouts, signals and slot reuse, see the
coordinator tests in `tests/suites/test_coord_lifecycle.c`.

## Run libFuzzer with Clang

Put the writable directory first so new inputs stay out of the tracked corpus.

```sh
cmake -S . -B build-fuzz -DLXP_BUILD_FUZZ=ON \
  -DLXP_FUZZ_ENGINE=libfuzzer -DCMAKE_C_COMPILER=clang
cmake --build build-fuzz -j"$(nproc)" --target fuzz_fdpic
mkdir -p build-fuzz/inputs
build-fuzz/fuzz/fuzz_fdpic -max_total_time=120 -dict=fuzz/dict/elf.dict \
  build-fuzz/inputs fuzz/corpus/fdpic
```

## Run AFL++ with afl-clang-lto

```sh
cmake -S . -B build-afl -DLXP_BUILD_FUZZ=ON -DLXP_FUZZ_ENGINE=afl \
  -DCMAKE_C_COMPILER=afl-clang-lto -DLXP_SANITIZE=ON
cmake --build build-afl -j"$(nproc)" --target fuzz_9p
afl-fuzz -i fuzz/corpus/9p -o build-afl/out -- build-afl/fuzz/fuzz_9p @@
```

## Maintain the seeds

Keep new engine output in the build directory. Add minimized reproducers
to `fuzz/corpus/<target>/` and rerun CMake configuration so CTest picks
them up. The base seed generator in `fuzz/tools/gen_seeds.sh` overwrites
inputs for five targets. It skips syscall inputs and regression seeds.
