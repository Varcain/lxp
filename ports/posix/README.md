# Test sockets on a POSIX host

The POSIX provider uses host IPv4 sockets for TCP and UDP. It supplies
no OS hooks for running ARM guests. To run BusyBox, use the
[QEMU example](../qemu-mps2/README.md).

## Build the provider

From the repository root, build `liblxp.a` with networking enabled.

```sh
cmake -S . -B build-posix -DLXP_PORT_POSIX=ON -DLXP_ENABLE_NET=ON
cmake --build build-posix
```

If you include LXP with CMake's `add_subdirectory()`, link `lxp::lxp`.
Include `<lxp/ports/posix.h>` and set these fields before `lxp_run()`.

```c
providers.net = lxp_posix_net_ops();
run_config.netif = lxp_posix_netif();  /* optional */
```

The optional `eth0` starts up at `127.0.0.1/8` with a fixed MAC.
Interface ioctls change only its in-memory settings. Leave `netif`
null to use sockets without interface reporting.

## Limits

- Only one run can use the provider at a time. The pool holds
  `LXP_NSOCK` sockets plus one if netfs is enabled. `run_begin` and
  `run_end` close any remaining sockets and clear the pool.
- The provider ignores readiness callbacks. Use nonblocking mode and
  `poll` for bounded waits. `poll` rounds down to whole milliseconds.
  `connect`, `accept`, `recv` and `recvfrom` ignore their timeout arguments.

See `include/lxp/lxp_net_ops.h` for the provider contract and
`to_lxp_err()` in `lxp_port_posix.c` for host error translation.
