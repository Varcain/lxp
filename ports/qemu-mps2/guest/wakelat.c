/* M10 guest: a guest resumed from a syscall must not wait out a CPU-bound
 * peer's whole LXP quantum (10 ticks), yet must not escape its own.
 *
 * Phase 1: a CLONE_VM writer stamps the time into a pipe and then spins for
 * 50 ticks without a syscall that parks. The parent, blocked in read, records
 * how late it ran; the worst of five rounds must be at most 3 ticks.
 * Phase 2: a pure spinner competes with a worker that issues a cheap deferred
 * syscall after every block of work. Their block counts must stay within 3:1
 * either way.
 * Phase 3: the parent ping-pongs a byte 100 times with an echo worker beside
 * that syscall-heavy worker. The whole exchange must take at most 400 ticks;
 * a round trip that waits out a peer's quantum costs 10.
 * Phase 4: three spinners while the parent sleeps 1 ms in a loop. Each must
 * get at least a third of the largest share: a wakeup landing on the tick
 * that ends a quantum must not hand that quantum straight back.
 */
#include "lxpsys.h"

#include <stdint.h>

#define ROUNDS 5u

struct worker_ctx {
	volatile uint32_t *stop;
	volatile uint32_t blocks;
	int fd; /* the pipe write end for the writer, -1 for the spinner */
	int syscall_each_block;
	int echo_rfd; /* echo worker: copy one byte from echo_rfd back to fd */
};

static uint32_t now_ms(void)
{
	long ts[2] = {0, 0};
	(void)lxp_svc1(263, 1 /* CLOCK_MONOTONIC */, (long)ts); /* clock_gettime */
	return (uint32_t)ts[0] * 1000u + (uint32_t)ts[1] / 1000000u;
}

static uint32_t work(uint32_t state)
{
	for (unsigned i = 0; i < 32768u; i++) {
		state ^= state << 13;
		state ^= state >> 17;
		state ^= state << 5;
	}
	return state;
}

__attribute__((used)) static void worker_body(struct worker_ctx *ctx)
{
	if (ctx->echo_rfd >= 0) { /* phase 3 echo */
		char c;
		while (sys_read(ctx->echo_rfd, &c, 1) == 1 && c != 'q')
			if (sys_write(ctx->fd, &c, 1) != 1)
				sys_exit(3);
		sys_exit(0);
	}
	if (ctx->fd >= 0) { /* phase 1 writer */
		for (unsigned r = 0; r < ROUNDS; r++) {
			uint32_t stamp = now_ms();
			if (sys_write(ctx->fd, &stamp, sizeof(stamp)) != sizeof(stamp))
				sys_exit(2);
			while (now_ms() - stamp < 50u) {
			}
		}
		sys_exit(0);
	}
	uint32_t state = 0x51f15e5du;
	uint32_t blocks = 0;
	while (!*ctx->stop) {
		state = work(state);
		if (ctx->syscall_each_block)
			(void)sys_close(-1); /* deferred to the coordinator, fails EBADF */
		blocks++;
	}
	ctx->blocks = blocks ^ (state & 1u);
	sys_exit(0);
}

/* clone(CLONE_VM) with a per-worker stack; the context rides in callee-saved r4. */
__attribute__((naked)) static long worker_spawn(void *stack_top, struct worker_ctx *ctx)
{
	__asm__ volatile("push {r4, lr}\n"
			 "mov r4, r1\n"
			 "mov r1, r0\n"
			 "movw r0, #0x100\n" /* CLONE_VM */
			 "movs r7, #120\n"   /* NR_clone */
			 "svc 0\n"
			 "cmp r0, #0\n"
			 "bne 1f\n"
			 "mov r0, r4\n"
			 "bl worker_body\n"
			 "1:\n"
			 "pop {r4, pc}\n");
}

static void put_u32(uint32_t value)
{
	char digits[10];
	unsigned n = 0;
	do {
		digits[n++] = (char)('0' + value % 10u);
		value /= 10u;
	} while (value != 0u);
	while (n != 0u)
		sys_write(1, &digits[--n], 1);
}

static int reap(long tid)
{
	int status = 0;
	return sys_wait4((int)tid, &status, __WCLONE, 0) == tid && ((status >> 8) & 0xff) == 0;
}

void _start(void)
{
	volatile uint32_t stop = 0;
	unsigned char stack_a[768] __attribute__((aligned(8)));
	unsigned char stack_b[768] __attribute__((aligned(8)));
	unsigned char stack_c[768] __attribute__((aligned(8)));

	int fds[2];
	if (sys_pipe(fds) != 0)
		sys_exit(101);
	struct worker_ctx writer = {&stop, 0, fds[1], 0, -1};
	long tid = worker_spawn(stack_a + sizeof(stack_a), &writer);
	if (tid <= 0)
		sys_exit(102);
	uint32_t max_late = 0;
	for (unsigned r = 0; r < ROUNDS; r++) {
		uint32_t stamp = 0;
		if (sys_read(fds[0], &stamp, sizeof(stamp)) != sizeof(stamp))
			sys_exit(103);
		uint32_t late = now_ms() - stamp;
		if (late > max_late)
			max_late = late;
	}
	int ok = reap(tid) && max_late <= 3u;

	struct worker_ctx spinner = {&stop, 0, -1, 0, -1};
	struct worker_ctx caller = {&stop, 0, -1, 1, -1};
	long spin_tid = worker_spawn(stack_a + sizeof(stack_a), &spinner);
	long call_tid = worker_spawn(stack_b + sizeof(stack_b), &caller);
	if (spin_tid <= 0 || call_tid <= 0)
		sys_exit(104);
	long duration[2] = {1, 0};
	if (sys_nanosleep(duration) != 0)
		sys_exit(105);
	stop = 1;
	ok = reap(spin_tid) && reap(call_tid) && ok;
	ok = ok && caller.blocks != 0u && spinner.blocks / 3u <= caller.blocks &&
	     caller.blocks / 3u <= spinner.blocks;

	int ping[2], pong[2];
	if (sys_pipe(ping) != 0 || sys_pipe(pong) != 0)
		sys_exit(106);
	stop = 0;
	struct worker_ctx spin3 = {&stop, 0, -1, 1, -1};
	struct worker_ctx echo = {&stop, 0, pong[1], 0, ping[0]};
	spin_tid = worker_spawn(stack_a + sizeof(stack_a), &spin3);
	long echo_tid = worker_spawn(stack_b + sizeof(stack_b), &echo);
	if (spin_tid <= 0 || echo_tid <= 0)
		sys_exit(107);
	uint32_t start = now_ms();
	for (unsigned r = 0; r < 100u; r++) {
		char c = 'x';
		if (sys_write(ping[1], &c, 1) != 1 || sys_read(pong[0], &c, 1) != 1)
			sys_exit(108);
	}
	uint32_t trips = now_ms() - start;
	stop = 1;
	sys_write(ping[1], "q", 1);
	ok = reap(spin_tid) && reap(echo_tid) && ok && trips <= 400u;

	stop = 0;
	struct worker_ctx spin4[3] = {
		{&stop, 0, -1, 0, -1}, {&stop, 0, -1, 0, -1}, {&stop, 0, -1, 0, -1}};
	unsigned char *const tops[3] = {stack_a + sizeof(stack_a), stack_b + sizeof(stack_b),
					stack_c + sizeof(stack_c)};
	long tids[3];
	for (int i = 0; i < 3; i++)
		if ((tids[i] = worker_spawn(tops[i], &spin4[i])) <= 0)
			sys_exit(109);
	long one_ms[2] = {0, 1000000};
	for (start = now_ms(); now_ms() - start < 1000u;)
		(void)sys_nanosleep(one_ms);
	stop = 1;
	uint32_t share_min = UINT32_MAX, share_max = 0;
	for (int i = 0; i < 3; i++) {
		ok = reap(tids[i]) && ok;
		share_min = spin4[i].blocks < share_min ? spin4[i].blocks : share_min;
		share_max = spin4[i].blocks > share_max ? spin4[i].blocks : share_max;
	}
	ok = ok && share_min >= share_max / 3u;

	sys_write(1, ok ? "lxp-m10-ok late=" : "lxp-m10-FAIL late=", ok ? 16 : 18);
	put_u32(max_late);
	sys_write(1, " spin=", 6);
	put_u32(spinner.blocks);
	sys_write(1, " call=", 6);
	put_u32(caller.blocks);
	sys_write(1, " trips=", 7);
	put_u32(trips);
	sys_write(1, " share=", 7);
	put_u32(share_min);
	sys_write(1, "/", 1);
	put_u32(share_max);
	sys_write(1, "\n", 1);
	sys_exit(ok ? 0 : 1);
}
