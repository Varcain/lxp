/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Cross-TU private internals of the syscall core: user-pointer validation and
 * rootfs helpers shared by subsystem TUs and the dispatcher. Defined in
 * src/lxp_syscall.c; not part of the public include/ API.
 */
#ifndef LXP_INTERNAL_H
#define LXP_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "lxp_guest.h"
#include "lxp/lxp_program.h"

struct lxp_mem_stats;

/* The stat mode (S_IF* | perms) of a rootfs file entry. */
uint32_t lxp_file_mode(const lxp_file_t *f);

/* Fill guest memory from the host entropy provider (getrandom, /dev/urandom):
 * @p count, or a negated errno (-@p unavailable_errno without a provider). */
long lxp_random_fill_guest(void *buf, size_t count, int unavailable_errno);

/* Latch @p sig on every live member of @p pgid and wake the coordinator.
 * The process table remains owned by the run core; tty subsystems use this
 * narrow operation instead of enumerating tasks. Returns recipients signalled. */
int lxp_signal_process_group(int pgid, int sig);
int lxp_signal_take_matching(lxp_proc_t *proc, uint64_t set);
void lxp_signal_discard_group(lxp_proc_t *proc, int sig);
/* Borrow a live guest's group only for the current coordinator operation. */
const struct lxp_thread_group *lxp_task_group(int tid);
int lxp_child_setpgid(const lxp_proc_t *parent, int pid, int pgid);
/* ARM siginfo_t prefix shared by waitid and signal handlers. */
struct lxp_child_info {
	int32_t signo, error, code, pid;
	uint32_t uid;
	int32_t status;
};
struct lxp_child_info lxp_make_child_info(int pid, uint32_t uid, int kind, int value);
struct lxp_child_wait;
int lxp_child_wait_status(int kind, int value);
int lxp_child_pgid(int ppid, int pid);
int lxp_child_waitable(const lxp_proc_t *parent, const struct lxp_child_wait *wait);
/* Take a matching stop or continue report from a live task and return its pid, or 0. */
int lxp_child_take_live(const lxp_proc_t *parent, const struct lxp_child_wait *wait, int *kind,
			int *value, uint32_t *uid);

/* Console input discipline (src/run/lxp_console_input.c), driven by the console tty's
 * termios. The coordinator's ^C/^Z check reads input while no guest is reading the
 * console; ordinary bytes it reads are kept as typeahead and delivered, in order, before
 * any further transport input. */
struct lxp_run_config;
/* The console tty's input translation (ICRNL); lxp_console_read() applies it to every
 * console byte it returns. */
uint8_t lxp_console_input_xlate(uint8_t ch);
/* Whether a console read would return data now (typeahead or transport input). */
int lxp_console_input_ready(const lxp_proc_t *proc);
/* Poll may only report classified data when the tty consumes signal characters. */
int lxp_console_poll_ready(const lxp_proc_t *proc);
/* Read console input for @p proc: typeahead first, then the transport's read_fn,
 * with the input translation applied to a single-byte result. */
long lxp_console_read(lxp_proc_t *proc, int fd, void *buf, size_t len);
/* With ISIG on, read one pending byte: a signal character (VINTR, VSUSP) signals the
 * foreground group, anything else is queued as typeahead. Does not read while the
 * queue is full. Returns nonzero when a signal was raised. */
int lxp_console_poll_interrupts(void);
/* Restore the console tty's defaults and discard queued typeahead (run start). */
void lxp_console_reset(void);

/* Snapshot the host allocator through lxp_os_ops.services.mem_stats.  On failure `out`
 * is zeroed, so procfs/sysinfo never fall back to fabricated memory totals. */
int lxp_mem_stats(struct lxp_mem_stats *out);

/* Capacity of the personality's fixed process slots and program regions. The
 * byte view is what sysinfo/free consume; the count view is exported explicitly
 * through procfs because Linux memory tools cannot label values as slots. */
struct lxp_resource_stats {
	size_t program_region_bytes;
	size_t dynamic_pool_bytes;
	uint64_t total_bytes;
	uint64_t free_bytes;
	uint64_t available_bytes;
	unsigned slots_total;
	unsigned slots_free;
	unsigned processes;
	unsigned regions_total;
	unsigned regions_free;
};
void lxp_get_resource_stats(struct lxp_resource_stats *out);

/* Host-supplied utsname.version identity, or the honest module fallback "lxp". */
const char *lxp_system_version(void);

/* The active run's guest-visible names, each NULL one replaced by its default. */
#define LXP_DEFAULT_NODENAME "lxp"
#define LXP_DEFAULT_FB_ID "lxpfb"
#define LXP_DEFAULT_INPUT_NAME "lxp-touch"
lxp_identity_t lxp_identity(void);

/* Report a guest mmap that found no room in its pool, once per process image. */
void lxp_report_alloc_fail(lxp_proc_t *proc, size_t len);

/* Format the active run's optional host real-time snapshot. */
long lxp_rt_scope_read(char *buf, size_t cap);

/* reboot(2)/poweroff requests are private core state, not part of the RTOS seam. */
void lxp_request_halt(void);
void lxp_reset_halt_request(void);
int lxp_halt_requested(void);

/* A Linux wait(2) status word: WIFSIGNALED with @p sig in the low 7 bits when a signal
 * ended the child, else WIFEXITED with @p code in bits 8-15. No core-dump bit. */
static inline int lxp_encode_wstatus(int code, int sig)
{
	return sig ? (sig & 0x7f) : ((code & 0xff) << 8);
}

/* Encode a WIFSTOPPED wait status for a job-control stop: the stop signal in bits 8-15
 * with 0x7f in the low byte (Linux WIFSTOPPED(s) == (s & 0xff) == 0x7f). */
static inline int lxp_encode_wstopped(int stopsig)
{
	return ((stopsig & 0xff) << 8) | 0x7f;
}

/* The WIFCONTINUED wait status. */
#define LXP_WSTATUS_CONTINUED 0xffff

#endif /* LXP_INTERNAL_H */
