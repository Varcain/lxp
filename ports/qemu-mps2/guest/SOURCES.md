# Guest rootfs fixtures: contents and sources

Two cpio archives in this directory are committed so CI can run the QEMU milestones without a
Buildroot toolchain.

## `rootfs.cpio`: this repository's test guests

`child`, `futex`, `hello`, `init`, `schedtest`, `spin`, `syscheck` and `wakelat`, built from the
`guest/*.c` files next to this document with `-nostdlib`. They contain no third-party code.
`REGEN_GUEST=1 bash run.sh` rebuilds the archive (requires `FDCC`, see the port README).

## `rootfs_m3.cpio`: BusyBox and uClibc-ng binaries

| Path | Component | License | sha256 |
|---|---|---|---|
| `bin/busybox` | BusyBox 1.38.0 | GPL-2.0-only | `b36029f1303fb93deda3d92a88b41eba4dc150bd30fd6931c3f71211c6cec633` |
| `lib/ld-uClibc-1.0.58.so` | uClibc-ng 1.0.58 dynamic loader | LGPL-2.1-or-later | `8d210eb27aacbc795cb89c3b9319c80354190ea09bfa0f632154109cafb80c72` |
| `lib/libuClibc-1.0.58.so` | uClibc-ng 1.0.58 C library | LGPL-2.1-or-later | `74dabc3f35fdb8ccf59f3f7d5ae1d890620712199e79080db5e14d13f8af3a52` |
| `lib/ld-uClibc.so.0`, `lib/ld-uClibc.so.1`, `lib/libc.so.0` | symlinks to the files above | | |

### Corresponding source

| Component | Upstream source | sha256 of the tarball |
|---|---|---|
| BusyBox 1.38.0 | <https://www.busybox.net/downloads/busybox-1.38.0.tar.bz2> | `34f9ea6ff8636f2c9241153b9114eefa9e65674a45318ae1ef95bb5f31c53bb2` |
| uClibc-ng 1.0.58 | <https://downloads.uclibc-ng.org/releases/1.0.58/uClibc-ng-1.0.58.tar.xz> | `9e8100a442f7079b9728ca286e3035f67df0578606166ea2d1ef865a4a12ddb9` |

The loader and libc come from the 2026-07-09 build of
[Buildroot](https://github.com/Varcain/buildroot) at
`8b9b62de5d8b8d832ddd7fff61883e72068c4226`. That build used
`configs/overtos_fdpic_defconfig` (copied here under `buildroot/`) and the default
`package/uclibc/uClibc-ng.config` with the defconfig's options. uClibc-ng was unpatched.
The board's post-build script ran `strip --strip-unneeded` on `libuClibc-*.so`.
To rebuild libc and the loader, run `make overtos_fdpic_defconfig && make` in that
checkout with LVGL sources at `../oveRTOS/dl/lvgl`.

BusyBox was rebuilt at Buildroot commit `885aeafaa1880452b8a3c41e0887a31c3ecf81ca`.
Both revisions use the same BusyBox tarball and `package/busybox` tree, including
patches 0001–0011. The local `buildroot/busybox.config` adds `CONFIG_HUSH_READ=y`
to the original board config so M6 can read from procfs.

### Rebuilding BusyBox

From this directory, set `BR` to the absolute path of the second Buildroot checkout
and `CROSS` to the installed GCC 15.2.0 toolchain prefix (absolute path ending in
`arm-buildroot-uclinuxfdpiceabi-`). The BusyBox target skips building the toolchain
and lvbench, so `$BR` serves as a placeholder for the local lvbench source directory.

Use a fresh output directory. The last command **overwrites the tracked
`rootfs_m3.cpio`** with the new BusyBox and the existing loader and libc.

```sh
out="$BR/output-lxp-busybox"
make -C "$BR" O="$out" BR2_DEFCONFIG="$PWD/buildroot/overtos_fdpic_defconfig" defconfig
make -C "$BR" O="$out" BUSYBOX_CONFIG_FILE="$PWD/buildroot/busybox.config" \
    BUSYBOX_DEPENDENCIES= TARGET_CROSS="$CROSS" OVERTOS_LVBENCH_SITE="$BR" busybox-build
mkdir "$out/root"
(cd "$out/root" && cpio -id) < rootfs_m3.cpio
"${CROSS}strip" --strip-unneeded -o "$out/root/bin/busybox" "$out/build/busybox-1.38.0/busybox"
BR_TARGET="$out/root" bash mkrootfs_m3.sh
```

The hashes above identify the shipped files. A rebuilt BusyBox may embed a different
build time. Archive timestamps and ownership can vary even with `cpio --reproducible`.
