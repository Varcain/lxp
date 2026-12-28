/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 */

#ifndef LXP_PROC_H
#define LXP_PROC_H

/**
 * @file lxp_proc.h
 * @defgroup lxp_linux Linux personality
 * @ingroup lxp_mem
 * @brief Bounded Linux task, resource, and deferred-work state.
 *
 * The process core owns task identity, refcounted Linux resources, typed
 * coordinator intent/wait state, descriptor descriptions, and the bounded
 * NOMMU address space. RTOS seams do not include this mutable representation;
 * they consume generation-qualified identities and immutable memory-policy
 * snapshots through narrower contracts.
 * @{
 */

#include <stddef.h>
#include <stdint.h>

#include "lxp/lxp_config.h"
#include "lxp_arena.h"
#include "lxp/lxp_exec.h"
#include "lxp/lxp_identity.h"
#include "lxp_linux_uapi.h"
#include "lxp/lxp_program.h"
#include "lxp/lxp_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Ready-child queue entry kind (child_kind[]): an exited zombie vs a stop notification. */
#define LXP_CHILD_EXITED 0
#define LXP_CHILD_STOPPED 1
#define LXP_CHILD_CONTINUED 2 /* an event only: kept in lxp_proc.continued, never queued */

struct lxp_child_wait {
	int pid;
	int pgid; /* Positive group filter, including group 1 for wait4(0). */
	int options;
	uint8_t waitid;
	uintptr_t status;
};

static inline int lxp_wait_selects(const struct lxp_child_wait *wait, int kind)
{
	if (kind == LXP_CHILD_EXITED)
		return !wait->waitid || (wait->options & LXP_WEXITED);
	return wait->options & (kind == LXP_CHILD_STOPPED ? LXP_WSTOPPED : LXP_WCONTINUED);
}

static inline int lxp_wait_sees(const struct lxp_child_wait *wait, int pid, int pgid, int clone)
{
	unsigned options = (unsigned)wait->options;
	return (wait->pid <= 0 || wait->pid == pid) && (!wait->pgid || wait->pgid == pgid) &&
	       ((options & LXP_WALL) || !(options & LXP_WCLONE) == !clone);
}

/* How a process entered the `stopped` state, for the SIGCONT resume path. */
#define LXP_STOP_NONE 0
#define LXP_STOP_PARKED \
	1 /* stopped while already host-parked; the existing wait/lifecycle owner retains it */
#define LXP_STOP_READY 2 /* saved slot context has a completed result and may resume on SIGCONT */

/** Refcounted open-file description shared by dup() and inherited descriptors. */
typedef struct lxp_ofd {
	uint16_t refs;	  /**< Number of descriptor-table entries referring to this object. */
	uint8_t kind;	  /**< Descriptor kind, one of the LXP_FD_* values below. */
	uint8_t rw;	  /**< pipe end: 0 = read, 1 = write (kind == pipe). */
	uint8_t nonblock; /**< O_NONBLOCK: a pipe read/write returns -EAGAIN instead of parking
			   *   (dropbear's SIGCHLD self-pipe is drained with a non-blocking read
			   *   loop; without this the final empty read parks forever). */
	uint8_t accmode; /**< O_RDONLY/O_WRONLY/O_RDWR for regular provider-backed files. */
	uint8_t append;	 /**< O_APPEND: every tmpfs write lands at the current end of file. */
	int file_idx;  /**< Backing object in the pool of its kind (see LXP_FD_*). */
	size_t offset; /**< File position of a seekable kind; a socketpair end's write pipe. */
} lxp_ofd_t;

/** One descriptor-table entry: descriptor-local flags plus an open-file description. */
typedef struct lxp_fd {
	uint16_t ofd;	 /**< Open-file-description pool index plus one; zero means free. */
	uint8_t cloexec; /**< FD_CLOEXEC / O_CLOEXEC (descriptor-local). */
	uint8_t pending; /**< Reserved by an open that has not returned a handle yet. */
} lxp_fd_t;

/* fd kinds (lxp_ofd_t.kind). Shared across the syscall dispatcher + the subsystem TUs
 * (pipe/tmpfs/proc/dev/socket/pty/netfs) that own the backing objects. */
#define LXP_FD_FREE 0	 /**< unused slot */
#define LXP_FD_CONSOLE 1 /**< stdio console (host write_fn/read_fn) */
#define LXP_FD_FILE 2  /**< read-only rootfs file; @c file_idx = rootfs index, @c offset = cursor */
#define LXP_FD_PIPE 3  /**< pipe end; @c file_idx = pipe-pool index, @c rw = 1 write end */
#define LXP_FD_TMPFS 4 /**< writable tmpfs node; @c file_idx = wnode index */
#define LXP_FD_PROC 5  /**< synthetic /proc file; @c file_idx = proc-fd backing index */
/** Device fd kind (shared by the syscall + device layers). @c file_idx = open-pool index. */
#define LXP_FD_DEV 6
/** Socket fd kind (shared by the syscall + socket layers). @c file_idx = open-pool index. */
#define LXP_FD_SOCKET 7
/** eventfd fd kind (thread wakeup counter). @c file_idx = eventfd-pool index. */
#define LXP_FD_EVENTFD 8
/** pty fd kind (pseudo-terminal). @c file_idx = pty-pool index; @c rw = 1 master, 0 slave. */
#define LXP_FD_PTY 9
/** remote-fs fd kind (9P mount, e.g. /mnt/pi). @c file_idx = netfs open-pool index. */
#define LXP_FD_NET 10
/** host-backed writable filesystem fd. @c file_idx = hostfs open-pool index. */
#define LXP_FD_HOSTFS 11
/** socketpair(AF_UNIX, SOCK_STREAM) end: two cross-connected pipes. @c file_idx = the
 *  pipe this end reads, @c offset = the pipe it writes. */
#define LXP_FD_UNIX 12

/** Refcounted Linux descriptor table. CLONE_FILES shares this object; ordinary
 * fork receives a private table whose entries refer to the same open-file
 * descriptions. */
typedef struct lxp_files {
	uint16_t refs;
	lxp_fd_t fd[LXP_MAX_FDS];
} lxp_files_t;

/** Refcounted filesystem context shared by CLONE_FS. */
typedef struct lxp_fs_context {
	uint16_t refs;
	unsigned short umask;
	char cwd[LXP_PATH_MAX];
} lxp_fs_context_t;

/** Refcounted signal dispositions shared by CLONE_SIGHAND. Blocked masks and
 * pending signals remain task-local in @ref lxp_proc. */
typedef struct lxp_sighand {
	uint16_t refs;
	/** SIGCHLD has SA_NOCLDWAIT: exited children leave no zombie. */
	uint8_t nocldwait;
	/** SIGCHLD has SA_NOCLDSTOP: a child's stop or continue sends no SIGCHLD. */
	uint8_t nocldstop;
	uintptr_t handler[LXP_NSIG];
	uint64_t mask[LXP_NSIG]; /**< Additional signals blocked during each handler. */
	/* uClibc uses one trampoline per handler ABI. */
	uintptr_t restorer, info_restorer;
	/** Signals whose handler has SA_RESTART, as lxp_sig_bit() masks. */
	uint64_t restart;
	uint64_t siginfo; /**< Signals with SA_SIGINFO, including default and ignored actions. */
} lxp_sighand_t;

/** Refcounted NOMMU address-space state. CLONE_VM shares this object; a
 * vfork-style child receives a logical copy while its task temporarily
 * references the same program region. */
typedef struct lxp_mm {
	uint16_t refs;
	uint16_t _pad;
	/** Logical device-capability and copied-text policy versions. Zero is
	 * reserved for an uninitialized/freed address space. */
	uint32_t device_generation;
	uint32_t exec_generation;
	lxp_arena_t *arena;
	uintptr_t brk_base;
	uintptr_t brk_cur;
	uintptr_t brk_max;
	lxp_region_ref_t region;
	uintptr_t region_lo, region_hi;
	uintptr_t pool_lo, pool_hi;
	int is_dynamic;
	uint8_t copied_text_executable;
	uint8_t alloc_fail_logged; /**< A failed mmap was reported for this image. */
	uint8_t _policy_pad[2];
	uintptr_t copied_text_base;
	size_t copied_text_size;
	uintptr_t dev_map_lo[2], dev_map_hi[2];
	unsigned dev_map_attrs[2];
	uint64_t cpu_us; /**< Guest CPU for all tasks sharing this address space. */
} lxp_mm_t;

#define LXP_MAX_GROUPS 4

struct lxp_ids {
	uint32_t real, effective, saved;
};

/** Process-wide identity, job-control and child-reaping state. Tasks created
 * with CLONE_THREAD share this object; a new process gets a fresh object whose
 * parent and process-group identity are derived from its creator. */
typedef struct lxp_thread_group {
	uint16_t refs;
	uint8_t adopted;      /**< Orphan handed to init; see lxp_reparent_children(). */
	uint8_t exit_signal;  /**< Sent to the parent at exit (clone's low byte); 0 = none. */
	uint8_t parent_execd; /**< The parent exec'd since the clone: exit sends SIGCHLD. */
	uint8_t execd;	      /**< This process exec'd since the clone: parent cannot setpgid. */
	int tgid;
	int ppid;
	int pgid;
	int exiting;
	int exit_status;
	int child_pid[LXP_MAX_CHILD];
	uint32_t child_uid[LXP_MAX_CHILD];
	int child_pgid[LXP_MAX_CHILD];
	int child_status[LXP_MAX_CHILD]; /* exits: wait(2) status word; stops: the stop signal */
	uint8_t child_kind[LXP_MAX_CHILD];
	uint8_t child_clone[LXP_MAX_CHILD]; /* exit signal was not SIGCHLD */
	int child_count;
	int live_children;
	struct lxp_ids uid, gid;
	uint32_t groups[LXP_MAX_GROUPS];
	uint32_t ngroups;
	uint64_t rlim_data[2]; /**< RLIMIT_DATA {soft, hard} for future pool requests. */
} lxp_thread_group_t;

/* Remove child record @p i, keeping the others in order. */
static inline void lxp_child_record_drop(lxp_thread_group_t *group, int i)
{
	for (int j = i + 1; j < group->child_count; j++) {
		group->child_pid[j - 1] = group->child_pid[j];
		group->child_uid[j - 1] = group->child_uid[j];
		group->child_pgid[j - 1] = group->child_pgid[j];
		group->child_status[j - 1] = group->child_status[j];
		group->child_kind[j - 1] = group->child_kind[j];
		group->child_clone[j - 1] = group->child_clone[j];
	}
	group->child_count--;
}

/** One coordinator action requested by a guest task. The discriminant makes
 * fork/exec/exit/deferred-syscall publication structurally exclusive. */
typedef enum lxp_intent_kind {
	LXP_INTENT_NONE = 0,
	LXP_INTENT_DEFERRED_SYSCALL,
	LXP_INTENT_FORK,
	LXP_INTENT_EXEC,
	LXP_INTENT_EXIT,
	LXP_INTENT_COUNT,
} lxp_intent_kind_t;

typedef struct lxp_intent {
	lxp_intent_kind_t kind;
	union {
		struct {
			uint32_t flags;
			uintptr_t child_stack;
		} fork;
		struct {
			int file_idx; /* the program to run: a rootfs index or LXP_EXEC_STAGED */
			uint8_t busybox_reexec;
		} exec;
		struct {
			uint8_t group;
		} exit;
	} data;
} lxp_intent_t;

/** Why a guest task is blocked. Exactly one tagged payload is live. */
typedef enum lxp_wait_kind {
	LXP_WAIT_NONE = 0,
	LXP_WAIT_TIMER,
	LXP_WAIT_CHILD,
	LXP_WAIT_FUTEX,
	LXP_WAIT_PIPE,
	LXP_WAIT_CONSOLE,
	LXP_WAIT_DEVICE,
	LXP_WAIT_SOCKET,
	LXP_WAIT_NETFS,
	LXP_WAIT_HOSTFS,
	LXP_WAIT_PTY,
	LXP_WAIT_SIGSUSPEND,
	LXP_WAIT_POLL,
	LXP_WAIT_COUNT,
} lxp_wait_kind_t;

#define LXP_SIGW_TIMED 1

typedef struct lxp_wait {
	lxp_wait_kind_t kind;
	uint8_t op;    /**< Subsystem-specific LXP_*W_* operation. */
	uint8_t flags; /**< Wait-kind-specific flags (bit 0: poll's select, device full count). */
	uint16_t _pad;
	uint64_t enqueued_us; /**< Coordinator-service aging timestamp. */
	union {
		struct {
			uint64_t deadline_us;
		} timer;
		struct {
			uint64_t set;
			uint64_t deadline_us; /**< Zero for an indefinite signal wait. */
		} signal;
		struct lxp_child_wait child;
		struct {
			uintptr_t uaddr;
			uint64_t deadline_us;
			uint8_t woken;
		} futex;
		struct {
			int object;
			int request;
			uintptr_t buffer;
			size_t length;
			uint64_t offset;
			unsigned long command;
			size_t done; /**< Bytes a full-count block transfer has moved. */
			uint64_t deadline_us;
		} io;
		struct {
			int object;
			int accept_flags;
			uintptr_t buffer;
			size_t length;
			void *src;
			void *srclen;
			uintptr_t msg_flags;
		} socket;
		struct {
			uintptr_t pollfds; /**< poll: the guest pollfd array */
			int nfds;	   /**< poll: entries; select: highest fd + 1 */
			uint64_t deadline_us; /**< UINT64_MAX = no timeout */
			uintptr_t readfds;    /**< select (flags bit 0): the guest fd_sets */
			uintptr_t writefds;
			uintptr_t exceptfds;
		} poll;
		struct {
			intptr_t nr;
			intptr_t args[6];
			uint16_t open_fd; /**< Reserved descriptor plus one, or zero. */
			uint64_t owner;
			uintptr_t map; /**< mmap2: the arena block a parked fill copies into. */
			size_t done;   /**< mmap2: bytes of it filled so far. */
		} hostfs;
	} data;
} lxp_wait_t;

/**
 * @brief A Linux task context — the per-slot state syscalls act on.
 *
 * NOMMU model: a bounded program break + anonymous mmap carved from an
 * @c lxp_arena_t, a small fd table over standard streams (caller callbacks) and a
 * read-only in-memory rootfs, and typed coordinator state. Process-wide state
 * is held by the refcounted mm, files, fs-context, sighand and thread-group
 * objects.
 */
typedef struct lxp_proc {
	uint64_t native_cpu_us;		   /**< Highest sample from this native task. */
	struct lxp_guest_view *guest_view; /**< Active privileged dispatch view; never inherited. */
	lxp_mm_t *mm;			   /**< Refcounted address space, arena and mappings. */
	lxp_write_fn write_fn;		   /**< fd 1/2 sink; NULL → @c -LXP_EBADF. */
	lxp_read_fn read_fn;		   /**< fd 0 source; NULL → EOF. */
	int (*console_poll)(void *ctx); /**< Optional non-blocking "key available?" for poll(2). */
	void *io_ctx;			/**< Opaque, passed to @c write_fn / @c read_fn. */
	const lxp_file_t *fs;		/**< Read-only rootfs table (NULL → no files). */
	int fs_count;			/**< Number of entries in @c fs. */
	lxp_files_t *files;		/**< Refcounted descriptor table; 0/1/2 are std streams. */
	int pid;			/**< Linux task id (TID; 1 for the initial task). */
	int nice;			/**< Linux per-task nice value, clamped to [-20, 19]. */
	lxp_thread_group_t *group;    /**< Refcounted process identity, children and job control. */
	char comm[16];		      /**< Program name (argv[0] basename) for ps/top. */
	lxp_fs_context_t *fs_context; /**< Refcounted cwd + umask context. */
	int exit_status;	      /**< Low 8 bits of the exit code. */
	uint8_t exit_reason; /**< @c LXP_EXIT_REASON_* host-side termination attribution. */
	uint8_t exit_signal; /**< Signal number for SIGNAL / SIGNAL_DEPTH / MEMORY_FAULT. */
	uint8_t overflow_stop;	/**< Published stop signal held outside a full parent queue. */
	uint8_t overflow_clone; /**< Clone filter for overflow_stop. */
	uint32_t exit_detail;	/**< Port-defined fault status (0 for core-originated exits). */
	uintptr_t exit_address; /**< Port-defined fault address, when one is valid. */
	uintptr_t exit_pc;	/**< Faulting PC reported by the port, or 0. */
	uintptr_t exit_lr;	/**< Faulting LR reported by the port, or 0. */
	/* Job control: a stopped process stays alive with its host task parked until
	 * it takes SIGCONT. stop_kind records whether another park owner is still
	 * active or the saved context has a result ready to resume. */
	int stopped;	   /**< Non-zero while job-control-stopped (SIGSTOP/SIGTSTP). */
	uint8_t stop_kind; /**< LXP_STOP_PARKED / LXP_STOP_READY. */
	uint8_t stop_sig;  /**< The stop signal, for the WIFSTOPPED status word. */
	uint8_t continued; /**< Continued since the last stop; wait4(WCONTINUED) not yet told. */
	uint8_t resume_pending; /**< SIGCONT discarded while stopped; still resume. */
	long stop_r0;	   /**< LXP_STOP_READY: result restored when SIGCONT resumes. */
	lxp_sighand_t *sighand; /**< Refcounted signal dispositions. */
	/* Blocked-signal mask (rt_sigprocmask): signals 1..64 map to bits 0..63. A pending
	 * signal whose bit is set is deferred at delivery until unblocked; a handler blocks
	 * its own signal for its duration (restored at rt_sigreturn). SIGKILL/SIGSTOP never. */
	uint64_t sig_blocked;
	uint8_t *sig_snapshots; /**< Task-owned guest storage for nested signal handlers. */
	uint32_t job_uid;	/**< Real UID at the last stop or continue. */
	/* rt_sigsuspend, ppoll and pselect6 restore the caller mask on normal
	 * completion or through the interrupting handler's signal frame. */
	uint64_t sigsuspend_saved_mask;
	int sigsuspend_active; /**< Wait mask installed; next caught signal frame consumes saved_mask. */
	/* The coordinator consumes at most one typed action and one typed blocking
	 * reason, preventing contradictory pending states. */
	lxp_intent_t intent;
	lxp_wait_t wait;
	/* The running program (/proc/self/exe) and the execve capture. An exec moves
	 * exec_file_idx to its target only when it commits. */
	int exec_file_idx;		  /**< Rootfs index of the running program. */
	lxp_exec_capture_t *exec_capture; /**< Port-owned capture, or NULL if exec is unavailable. */
	/* Concurrent process model: the run loop coordinates a live process set;
	 * incarnation, resume, and host lifecycle live in its private slot-runtime
	 * record. */
	int alive;		     /**< This slot holds a live process. */
	lxp_slot_ref_t vfork_parent; /**< Parent suspended awaiting this child's exec/exit. */
	/* vfork data isolation (NOMMU has no copy-on-write): a vfork child SHARES the parent's region,
	 * so its pre-exec writes (e.g. a libc signal-disposition reset) would corrupt the suspended
	 * parent. The coordinator snapshots the parent's writable data (program data, active stack
	 * and the used span of its dyn_pool arena) into a spare region at EV_FORK and restores it
	 * before the parent resumes (EV_EXEC/EV_EXIT), unless another task shares the parent's
	 * memory and would lose its own writes. See lxp_vfork_snapshot and lxp_vfork_restore. */
	lxp_region_ref_t snapshot; /**< Scratch region holding the parent's data snapshot. */
	uintptr_t stack_lo; /**< Boundary between this proc's in-region writable data and its stack. */
	int is_fdpic; /**< Program is FDPIC: signal handlers/restorers are funcdescs {entry,GOT}. */
	/* kill(pid,sig) from another proc, or a coordinator-raised SIGCHLD/SIGALRM,
	 * latches here as a bitmask (bit sig-1); delivered lowest-first at
	 * this proc's next syscall boundary (if running) or by the coordinator (if parked). A set
	 * rather than a single slot so a signal blocked by sig_blocked can stay pending without a
	 * later signal overwriting it. 0 = none. */
	uint64_t pending_sigs;
	uint64_t alarm_deadline_us; /**< setitimer(ITIMER_REAL)/alarm() fire time; 0 = disarmed. */
	uint64_t alarm_interval_us; /**< Repeating interval (0 = one-shot); re-arms on fire. */
} lxp_proc_t;

static inline int lxp_proc_is_root(const lxp_proc_t *proc)
{
	return proc->group && proc->group->uid.effective == 0;
}

/* Real-ID probes of root-only storage also require effective root. */
static inline int lxp_proc_storage_root(const lxp_proc_t *proc, int effective)
{
	return lxp_proc_is_root(proc) && (effective || !proc->group->uid.real);
}

/* A peer can change the group's UID before the coordinator publishes a stop. */
static inline void lxp_proc_stop(lxp_proc_t *proc, int sig, uint8_t kind, long result)
{
	proc->stopped = 1;
	proc->continued = 0;
	proc->stop_kind = kind;
	proc->stop_sig = (uint8_t)sig;
	proc->job_uid = proc->group->uid.real;
	proc->stop_r0 = result;
}

/** Publish one action/wait. A second live record fails with @c -LXP_EAGAIN. */
int lxp_intent_begin(lxp_proc_t *proc, const lxp_intent_t *intent);
int lxp_intent_complete(lxp_proc_t *proc, lxp_intent_kind_t expected);
int lxp_intent_exit(lxp_proc_t *proc, int group);
int lxp_wait_begin(lxp_proc_t *proc, const lxp_wait_t *wait);
/** Park @p proc on @p wait so the coordinator finishes the call: 0 (the dispatch parks
 *  and the wait kind's retry supplies the result), or -EAGAIN when no wait can begin. */
long lxp_wait_park(lxp_proc_t *proc, const lxp_wait_t *wait);
int lxp_wait_complete(lxp_proc_t *proc, lxp_wait_kind_t expected);
int lxp_wait_interrupt(lxp_proc_t *proc, lxp_wait_kind_t expected);
int lxp_wait_timeout(lxp_proc_t *proc, lxp_wait_kind_t expected);
int lxp_wait_cancel(lxp_proc_t *proc);

/** Bit for signal @p sig (1..64) in a @c sig_blocked mask; 0 for out-of-range. */
static inline uint64_t lxp_sig_bit(int sig)
{
	return (sig >= 1 && sig <= 64) ? ((uint64_t)1 << (sig - 1)) : 0;
}

/** Whether signal @p sig is currently blocked for @p proc. SIGKILL and SIGSTOP can
 * never be blocked (POSIX), so they always report deliverable. */
static inline int lxp_sig_blocked(const lxp_proc_t *proc, int sig)
{
	if (sig == LXP_SIGKILL || sig == LXP_SIGSTOP)
		return 0;
	return (proc->sig_blocked & lxp_sig_bit(sig)) != 0;
}

/** Read a disposition defensively; an uninitialized/contained task has all
 * default dispositions. */
static inline uintptr_t lxp_sig_handler_get(const lxp_proc_t *proc, int sig)
{
	return (proc && proc->sighand && sig >= 0 && sig < LXP_NSIG) ? proc->sighand->handler[sig]
								     : LXP_SIG_DFL;
}

static inline int lxp_sig_has_info(const lxp_proc_t *proc, int sig)
{
	return proc && proc->sighand && (proc->sighand->siginfo & lxp_sig_bit(sig)) != 0;
}

static inline uintptr_t lxp_sig_restorer_get(const lxp_proc_t *proc, int sig)
{
	if (!proc || !proc->sighand)
		return 0;
	return lxp_sig_has_info(proc, sig) ? proc->sighand->info_restorer : proc->sighand->restorer;
}

/** Whether the handler of @p sig has SA_RESTART. */
static inline int lxp_sig_restarts(const lxp_proc_t *proc, int sig)
{
	return proc && proc->sighand && (proc->sighand->restart & lxp_sig_bit(sig)) != 0;
}

/** Whether SIGCHLD has SA_NOCLDWAIT. */
static inline int lxp_sig_nocldwait(const lxp_proc_t *proc)
{
	return proc && proc->sighand && proc->sighand->nocldwait;
}

/** Whether SIGCHLD has SA_NOCLDSTOP. */
static inline int lxp_sig_nocldstop(const lxp_proc_t *proc)
{
	return proc && proc->sighand && proc->sighand->nocldstop;
}

/** Guest-visible description and kind under the current credentials. */
lxp_ofd_t *lxp_fd_description(lxp_proc_t *proc, int fd);
uint8_t lxp_fd_kind(const lxp_proc_t *proc, int fd);
/** Internal backing for lifetime management, independent of guest access. */
int lxp_fd_backing(const lxp_proc_t *proc, int fd);
/* The process layer returns 0 or a negated errno: -EINVAL for bad arguments, -ENOMEM when
 * an object pool is exhausted, -EAGAIN when a shared object's reference count is full. */

/** Take references for a descriptor table being copied, or fail without changes. */
int lxp_fd_fork_inherit(lxp_proc_t *child);
/** Acquire fork/clone resource ownership for an otherwise unowned child. */
int lxp_proc_resources_fork(lxp_proc_t *child, const lxp_proc_t *parent, uint32_t clone_flags);
/** Acquire a shared or copied address-space object for an unowned child. */
int lxp_proc_mm_fork(lxp_proc_t *child, const lxp_proc_t *parent, uint32_t clone_flags);
/** Drop only the address-space object reference (the coordinator owns region refs). */
void lxp_proc_mm_put(lxp_proc_t *proc);
/** Acquire a shared thread group for CLONE_THREAD, or a fresh child process group. */
int lxp_proc_group_fork(lxp_proc_t *child, const lxp_proc_t *parent, uint32_t clone_flags,
			int child_pid);
/** Drop one task's thread-group reference. */
void lxp_proc_group_put(lxp_proc_t *proc);
/** Drop one task's files/fs/sighand ownership, closing descriptors at the last table user. */
void lxp_proc_resources_put(lxp_proc_t *proc);
/**
 * Construct an unpublished process child without copying coordinator/runtime
 * state. The destination must not own resources. Fork inheritance is explicit:
 * callbacks, image identity, signal mask and immutable rootfs bindings are
 * copied; mm/files/fs/sighand follow @p clone_flags; a fresh process group is
 * derived from @p parent.
 */
int lxp_proc_init_process_child(lxp_proc_t *child, const lxp_proc_t *parent, uint32_t clone_flags,
				int child_pid);
/**
 * Construct an unpublished CLONE_THREAD child. CLONE_VM and CLONE_SIGHAND are
 * mandatory; task-local waits, pending work, timers, signals and exit state
 * start empty.
 */
int lxp_proc_init_thread_child(lxp_proc_t *child, const lxp_proc_t *parent, uint32_t clone_flags,
			       int child_tid);
/**
 * Release every object acquired by a child constructor and restore an empty,
 * unpublished record. Region reservations remain coordinator-owned.
 */
void lxp_proc_child_discard(lxp_proc_t *child);
/** Make a shared descriptor table private while retaining its open descriptions. */
int lxp_proc_files_unshare(lxp_proc_t *proc);
/** Close one descriptor through the generic last-reference path. */
int lxp_fd_close(lxp_proc_t *proc, int fd);
/** Close every descriptor through the generic last-reference path. */
void lxp_fd_close_all(lxp_proc_t *proc);
/** Reset the descriptor owner's open-file-description pool after all tasks stop. */
void lxp_fd_runtime_reset(void);
/** Reset process-owned resource pools after all tasks are stopped. */
void lxp_proc_runtime_reset(void);

/** @brief Install a kernel object (@p kind, @p idx) into @p p's fd table with open
 * @p flags (access mode, O_NONBLOCK, O_CLOEXEC), returning the lowest free fd or
 * @c -LXP_EMFILE. */
int lxp_fd_install(lxp_proc_t *p, uint8_t kind, int idx, int flags);

/** @brief Retry a parked pipe read/write (run-loop coordinator). Returns the byte
 * count, 0 (EOF), or -EPIPE on completion; @c -LXP_EAGAIN while still blocked. */
long lxp_pipe_retry(lxp_proc_t *p);

/**
 * @brief Attach a read-only in-memory rootfs the program can @c open / @c read.
 */
void lxp_proc_set_rootfs(lxp_proc_t *proc, const lxp_file_t *files, int count);

/* ---- OS-service hooks routed through the engine ops ------------------------
 * The personality core calls these module-internal wrappers instead of the
 * host's clock / cache primitives; the per-engine seam fills the underlying
 * ops (see lxp_os_ops_t in lxp_port.h). This keeps host primitives outside the
 * process core. */
int lxp_time_us(uint64_t *out);
int lxp_time_ns(uint64_t *out);
/** Fill @p len bytes from the active host entropy provider. Returns an lxp_err_t. */
int lxp_random_fill(void *buf, size_t len);
void lxp_cache_clean(const void *base, size_t len);
void lxp_cache_invalidate(const void *base, size_t len);
struct lxp_thread_info;
int lxp_thread_list(struct lxp_thread_info *out, size_t max_count, size_t *actual_count);

/**
 * @brief Resolve an absolute path through a rootfs (following symlinks) to a file's bytes.
 *
 * Used by the run loop to locate the FDPIC interpreter (ld.so) at launch, before a proc
 * exists. Follows up to 8 symlink hops (each normalized against the link's directory).
 * @return 0 with @p data / @p len set, or a negative errno (@c -ENOENT if unresolved).
 */
long lxp_rootfs_resolve(const lxp_file_t *fs, int count, const char *abspath, const uint8_t **data,
			size_t *len);

/**
 * @brief Initialise a process context with an arena-backed program break.
 *
 * Reserves @p brk_bytes from @p arena for the program break. The caller wires
 * @c write_fn / @c read_fn / @c io_ctx afterwards.
 *
 * @return 0; -EINVAL on bad arguments; -ENOMEM when a process object or the
 *         program break cannot be allocated.
 */
int lxp_proc_init(lxp_proc_t *proc, lxp_arena_t *arena, size_t brk_bytes);

/** Lock-free niceness accessors shared with the coordinator and RTOS seams. */
int lxp_proc_nice_get(const lxp_proc_t *proc);
void lxp_proc_nice_set(lxp_proc_t *proc, int nice);

/** Memory @p mm can address, in bytes: its program region plus a dynamic
 * program's arena (a static program's arena lies inside the region and is
 * counted once). NOMMU memory is all resident, so @p rss and @p hwm count the
 * arena's used and peak bytes in place of its capacity. XIP text is not
 * counted. All zero without an arena. */
void lxp_proc_mem(const lxp_mm_t *mm, size_t *vsz, size_t *rss, size_t *hwm);

/** Bounded embedded guest-share weight: nice -20..19 maps to 40..1. */
uint32_t lxp_nice_weight(int nice);

/** Bind and clear the transient exec capture owned by @p proc's process slot. */
void lxp_proc_bind_exec_capture(lxp_proc_t *proc, lxp_exec_capture_t *capture);

#ifdef __cplusplus
}
#endif

/** @} */

#endif /* LXP_PROC_H */
