# Zephyr Cortex-M port

This directory contains LXP's production Zephyr port for Cortex-M targets. It
owns the native mechanisms another Zephyr product would otherwise have to
reproduce:

- persistent unprivileged `K_USER` guest threads and exact-frame park/resume;
- per-address-space `k_mem_domain` construction with copied-text W^X policy;
- guest `svc #0` capture through Zephyr's software-fault path;
- contained unprivileged faults with bounded post-mortem diagnostics;
- live PMSAv7 MPU-profile validation and copied-executable publication;
- guest-only weighted rotation while Zephyr kernel time slicing stays off; and
- coordinator wakeup and critical-section telemetry.

The embedding system supplies one immutable `g_lxp_zephyr_port_config`
declared by `include/lxp/ports/zephyr.h`. It provides external-memory placement,
an optional non-static rootfs window, native priorities, the CPU-memory
contract, and host callbacks for time, entropy, process attribution, memory
statistics and validation. The part every Cortex-M port shares is its `.common`
member (`lxp_cortex_m_port_common_t`, `include/lxp/ports/cortex_m.h`), served by
`ports/common/lxp_cortex_m_port.c`, which a build selecting this port compiles
beside `lxp_zephyr_port.c`. The port has no oveRTOS board or application
dependency.

Zephyr does not expose a dedicated application-SVC registration point. The
port therefore intentionally interposes `z_do_kernel_oops` with
`-Wl,--wrap=z_do_kernel_oops`, recognizes only an unprivileged guest's
`svc #0`, and forwards every other oops to the real Zephyr handler.

Also link with `-Wl,--wrap=arch_syscall_oops` to contain explicit native
syscall rejections from a guest. The wrapper checks Zephyr 4.4 Cortex-M's
two-word save area just below the privileged stack top. Recheck this layout
in `svc.S` and `userspace.S` when upgrading Zephyr. Other privileged faults
remain fatal. Enable `CONFIG_EXTRA_EXCEPTION_INFO` and disable
`CONFIG_SIMPLIFIED_EXCEPTION_CODES` for guest fault classification.

Guests share one native priority and rotate when their weighted LXP quantum
expires. Each guest keeps the ms it has used of its quantum across parks and
preemptions, and the count pauses while host work runs. A guest resumed from
park (a wakeup or a deferred syscall) moves to the head of the guest queue
ahead of a guest of no greater weight, the others keeping their order, so the
guest preempted last runs next; a guest whose quantum has just expired goes
last, as its pending rotation still runs. The limits are those of the FreeRTOS
port: a guest that wakes and parks within one 1 ms sample is never charged, and
a deferred syscall that completes at once counts as a wakeup.
