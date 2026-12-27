/*
 * Copyright (C) 2026 Kamil Lulko <kamil.lulko@gmail.com>
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of the lxp module (the OS-agnostic Linux personality).
 *
 * Linux-personality socket core: a pooled per-open socket table backed by the
 * handle-based network provider, and the routing the
 * FD_SOCKET branches of the syscall handlers call into. It mirrors the /dev device
 * layer (src/dev/lxp_dev.c): the fd's file_idx indexes a refcounted open
 * pool; a generic open-file description owns fork/dup aliases, and its last
 * close closes the socket.
 *
 * Blocking is deferred, never inline: the backing provider socket is non-blocking,
 * so every op returns at once; a would-block (LXP_ERR_TIMEOUT) parks the caller
 * (LXP_WAIT_SOCKET) and the run-loop coordinator retries via lxp_sock_retry —
 * the same park/retry the pipe and device layers use.
 */

#include "lxp/lxp_config.h"
#include "lxp_errno.h"

#if LXP_ENABLE_NET

#include "net/lxp_net.h"
#include "net/lxp_tcp_info.h"
#include "fs/lxp_stat.h"
#include "fs/lxp_vfs.h"
#include "lxp/lxp_net_ops.h"
#include "proc/lxp_proc.h"
#include "lxp_provider.h"

#include <string.h>

/** Per-open socket state. A generic open-file description owns descriptor
 * aliases; its last close closes the backing socket. */
struct sock_open {
	uint8_t used;
	uint8_t connecting;  /* a non-blocking connect is in flight */
	uint8_t type;	     /* lxp_sock_type_t: STREAM / DGRAM / RAW; SO_TYPE, sendmsg gathering */
	uint16_t oflags;     /* guest fd status flags (O_NONBLOCK gates parking) */
	lxp_socket_t sock;   /* host-owned handle; the adapter owns the storage */
};

static struct sock_open g_sock[LXP_NSOCK];

static struct sock_open *open_slot(int oi)
{
	if (oi < 0 || oi >= LXP_NSOCK || !g_sock[oi].used)
		return NULL;
	return &g_sock[oi];
}

/* ---- byte-order + address / errno translation ------------------------------ */

static inline uint16_t bswap16(uint16_t v)
{
	return (uint16_t)((v >> 8) | (v << 8));
}

/* Guest sockaddr_in (sin_port/sin_addr network order) -> lxp_sockaddr_t
 * (port host order, addr[] the raw network-order bytes). */
static void guest_sin_to_addr(const lxp_sockaddr_in *sin, lxp_sockaddr_t *oa)
{
	memset(oa, 0, sizeof(*oa));
	oa->family = LXP_AF_INET;
	oa->port = bswap16(sin->sin_port);
	memcpy(oa->addr, &sin->sin_addr, 4);
}

static void addr_to_guest_sin(const lxp_sockaddr_t *oa, lxp_sockaddr_in *sin)
{
	memset(sin, 0, sizeof(*sin));
	sin->sin_family = LXP_AF_INET;
	sin->sin_port = bswap16(oa->port);
	memcpy(&sin->sin_addr, oa->addr, 4);
}

/* Copy an lxp_sockaddr_t out to a guest (sockaddr*, socklen_t*) pair, honouring
 * the caller's buffer cap and writing back the untruncated size (Linux semantics). */
static long copy_sockaddr_out(lxp_proc_t *p, void *uaddr, void *uaddrlen, const lxp_sockaddr_t *oa)
{
	if (!uaddr || !uaddrlen)
		return 0;
	uint32_t cap;
	if (lxp_guest_get_u32(p, (uintptr_t)uaddrlen, &cap) != 0)
		return -LXP_EFAULT;
	lxp_sockaddr_in sin;
	addr_to_guest_sin(oa, &sin);
	uint32_t n = cap < sizeof(sin) ? cap : (uint32_t)sizeof(sin);
	if (lxp_copy_to_guest(p, (uintptr_t)uaddr, &sin, n) != 0)
		return -LXP_EFAULT;
	return lxp_guest_put_u32(p, (uintptr_t)uaddrlen, (uint32_t)sizeof(sin));
}

/* ---- socket(2) + open-pool lifecycle --------------------------------------- */

long lxp_sock_new(int domain, int type, int protocol)
{
	if (domain != LXP_AF_INET)
		return -LXP_EAFNOSUPPORT;
	int base = type & LXP_SOCK_TYPE_MASK;
	lxp_sock_type_t ot;
	int proto = 0; /* default protocol for the type */
	if (base == LXP_SOCK_STREAM) {
		ot = LXP_SOCK_STREAM;
	} else if (base == LXP_SOCK_DGRAM) {
		ot = LXP_SOCK_DGRAM;
	} else if (base == LXP_SOCK_RAW) {
		ot = LXP_SOCK_RAW;
		proto = protocol; /* e.g. IPPROTO_ICMP (1) for busybox ping */
	} else {
		return -LXP_EPROTONOSUPPORT;
	}

	int oi = -1;
	for (int i = 0; i < LXP_NSOCK; i++)
		if (!g_sock[i].used) {
			oi = i;
			break;
		}
	if (oi < 0)
		return -LXP_EMFILE;

	struct sock_open *o = &g_sock[oi];
	memset(o, 0, sizeof(*o));
	int r = g_lxp_net_ops->sock_open(LXP_AF_INET, ot, proto, &o->sock);
	if (r != LXP_OK)
		return lxp_net_errno_from_err(r);
	/* Drive blocking via the coordinator's park/retry: keep the backing socket
	 * non-blocking so every op returns at once (a 0 timeout is NOT uniformly
	 * non-blocking — some backends map it to SO_RCVTIMEO = block-forever). */
	r = g_lxp_net_ops->sock_set_nonblock(o->sock, 1);
	if (r != LXP_OK) {
		g_lxp_net_ops->sock_close(o->sock);
		memset(o, 0, sizeof(*o));
		return lxp_net_errno_from_err(r);
	}
	o->used = 1;
	o->type = (uint8_t)ot;
	if (type & LXP_SOCK_NONBLOCK)
		o->oflags |= LXP_O_NONBLOCK;
	return oi;
}

/* Whether socket @p oi is a datagram socket — sendmsg gathers a multi-segment message into
 * one datagram for these (a per-segment send would fragment it into several). */
int lxp_sock_is_dgram(int oi)
{
	struct sock_open *o = open_slot(oi);
	return o && o->type == LXP_SOCK_DGRAM;
}

void lxp_sock_close(int oi)
{
	struct sock_open *o = open_slot(oi);
	if (!o)
		return;
	g_lxp_net_ops->sock_close(o->sock);
	o->used = 0;
}


/* ---- connect / send / recv (with deferred-block park) ---------------------- */

/* Each attempt below is run by the call itself and again by lxp_sock_retry() while the
 * call is parked, so a retry repeats exactly what blocked. -EAGAIN: it would still block. */

/* The errno a connect reports for provider error @p err. A reset while the connection is
 * being established is the peer refusing it: Linux answers ECONNREFUSED there, while some
 * stacks (lwIP) report the reset itself. */
static long connect_errno(int err)
{
	return err == LXP_ERR_NET_RESET ? -LXP_ECONNREFUSED : lxp_net_errno_from_err(err);
}

/* An in-flight connect: 0 once it completed, else its error. */
static long sock_connect_poll(struct sock_open *o)
{
	unsigned rev = 0;
	g_lxp_net_ops->sock_poll(o->sock, LXP_SOCK_POLLOUT, &rev, 0);
	if (!(rev & (LXP_SOCK_POLLOUT | LXP_SOCK_POLLERR | LXP_SOCK_POLLHUP)))
		return -LXP_EAGAIN; /* still connecting */
	int se = g_lxp_net_ops->sock_get_error(o->sock);
	o->connecting = 0;
	return se == LXP_OK ? 0 : connect_errno(se);
}

/* Send @p len bytes (to @p dest when set): the bytes sent, or a negated errno. */
static long sock_try_send(struct sock_open *o, const void *buf, size_t len,
			  const lxp_sockaddr_t *dest)
{
	size_t sent = 0;
	int r = dest ? g_lxp_net_ops->sock_sendto(o->sock, buf, len, &sent, dest)
		     : g_lxp_net_ops->sock_send(o->sock, buf, len, &sent);
	if (r == LXP_OK)
		return (long)sent;
	return lxp_net_errno_from_err(r);
}

static long sock_try_recv(lxp_proc_t *p, struct sock_open *o, const lxp_wait_t *wait)
{
	void *buf = (void *)wait->data.socket.buffer;
	size_t len = wait->data.socket.length;
	void *usrc = wait->data.socket.src;
	void *usrclen = wait->data.socket.srclen;
	if (len && (!buf || !lxp_guest_access_ok(p, buf, len, 1)))
		return -LXP_EFAULT;
	size_t got = 0;
	lxp_sockaddr_t src;
	if (o->type == LXP_SOCK_DGRAM && g_lxp_net_ops->sock_recv_dgram) {
		/* Some providers require a nonempty buffer even for a length probe. */
		char sink;
		int r = g_lxp_net_ops->sock_recv_dgram(o->sock, len ? buf : &sink, len ? len : 1,
						       &got, usrc ? &src : NULL,
						       (wait->flags & LXP_MSG_PEEK) != 0);
		if (r != LXP_OK)
			return lxp_net_errno_from_err(r);
		if (usrc && (!usrclen || copy_sockaddr_out(p, usrc, usrclen, &src)))
			return -LXP_EFAULT;
		if (wait->data.socket.msg_flags && lxp_guest_put_u32(p, wait->data.socket.msg_flags,
								     got > len ? LXP_MSG_TRUNC : 0))
			return -LXP_EFAULT;
		return (long)((wait->flags & LXP_MSG_TRUNC) || got <= len ? got : len);
	}
	if (o->type == LXP_SOCK_DGRAM && wait->flags)
		return -LXP_EOPNOTSUPP;
	int r = usrc ? g_lxp_net_ops->sock_recvfrom(o->sock, buf, len, &got, &src,
						    LXP_WAIT_FOREVER)
		     : g_lxp_net_ops->sock_recv(o->sock, buf, len, &got, LXP_WAIT_FOREVER);
	if (r == LXP_OK) {
		if (usrc)
			(void)copy_sockaddr_out(p, usrc, usrclen, &src);
		return (long)got;
	}
	if (r == LXP_ERR_NET_CLOSED)
		return 0;
	return lxp_net_errno_from_err(r);
}

long lxp_sock_connect(lxp_proc_t *p, int oi, const void *uaddr, unsigned addrlen)
{
	struct sock_open *o = open_slot(oi);
	if (!o)
		return -LXP_EBADF;

	/* Re-entrant probe of an in-flight connect (a non-blocking guest that calls
	 * connect() again to poll for completion): report via SO_ERROR, don't
	 * re-initiate. */
	if (o->connecting) {
		long r = sock_connect_poll(o);
		if (r == -LXP_EAGAIN) {
			if (o->oflags & LXP_O_NONBLOCK)
				return -LXP_EALREADY;
			lxp_wait_t wait = {
				.kind = LXP_WAIT_SOCKET,
				.op = LXP_SOCKW_CONNECT,
				.data.socket.object = oi,
			};
			return lxp_wait_park(p, &wait);
		}
		return r == 0 ? -LXP_EISCONN : r;
	}

	lxp_sockaddr_in sin;
	if (!uaddr || addrlen < sizeof(sin) ||
	    lxp_copy_from_guest(p, &sin, (uintptr_t)uaddr, sizeof(sin)) != 0)
		return -LXP_EFAULT;
	if (sin.sin_family != LXP_AF_INET)
		return -LXP_EAFNOSUPPORT;
	lxp_sockaddr_t oa;
	guest_sin_to_addr(&sin, &oa);

	/* A 0 timeout initiates the connect and probes readiness once. */
	int r = g_lxp_net_ops->sock_connect(o->sock, &oa, 0);
	if (r == LXP_OK)
		return 0;
	if (r == LXP_ERR_TIMEOUT) { /* connection in progress */
		o->connecting = 1;
		if (o->oflags & LXP_O_NONBLOCK)
			return -LXP_EINPROGRESS;
		lxp_wait_t wait = {
			.kind = LXP_WAIT_SOCKET,
			.op = LXP_SOCKW_CONNECT,
			.data.socket.object = oi,
		};
		return lxp_wait_park(p, &wait); /* parked */
	}
	return connect_errno(r);
}

long lxp_sock_bind(lxp_proc_t *p, int oi, const void *uaddr, unsigned addrlen)
{
	struct sock_open *o = open_slot(oi);
	if (!o)
		return -LXP_EBADF;
	lxp_sockaddr_in sin;
	if (!uaddr || addrlen < sizeof(sin) ||
	    lxp_copy_from_guest(p, &sin, (uintptr_t)uaddr, sizeof(sin)) != 0)
		return -LXP_EFAULT;
	if (sin.sin_family != LXP_AF_INET)
		return -LXP_EAFNOSUPPORT;
	lxp_sockaddr_t oa;
	guest_sin_to_addr(&sin, &oa);
	return lxp_net_errno_from_err(g_lxp_net_ops->sock_bind(o->sock, &oa));
}

long lxp_sock_listen(int oi, int backlog)
{
	struct sock_open *o = open_slot(oi);
	if (!o)
		return -LXP_EBADF;
	return lxp_net_errno_from_err(g_lxp_net_ops->sock_listen(o->sock, backlog));
}

/* Accept one pending connection on listen slot @lo into a fresh pool slot + fd.
 * Returns the new guest fd, -EAGAIN if none is pending yet (the caller parks or
 * reports would-block), or a negative errno. Runs both from accept(2) and, on a
 * parked accept, from the coordinator's retry — so it owns the whole mint. */
static long do_accept(lxp_proc_t *p, struct sock_open *lo, void *uaddr, void *uaddrlen, int flags)
{
	int ci = -1;
	for (int i = 0; i < LXP_NSOCK; i++)
		if (!g_sock[i].used) {
			ci = i;
			break;
		}
	if (ci < 0)
		return -LXP_EMFILE; /* socket pool full */
	struct sock_open *co = &g_sock[ci];
	memset(co, 0, sizeof(*co));
	int r = g_lxp_net_ops->sock_accept(lo->sock, &co->sock, LXP_WAIT_FOREVER);
	if (r == LXP_ERR_TIMEOUT)
		return -LXP_EAGAIN; /* no pending connection (non-blocking listen socket) */
	if (r != LXP_OK)
		return lxp_net_errno_from_err(r);
	r = g_lxp_net_ops->sock_set_nonblock(co->sock, 1);
	if (r != LXP_OK) {
		g_lxp_net_ops->sock_close(co->sock);
		memset(co, 0, sizeof(*co));
		return lxp_net_errno_from_err(r);
	}
	co->used = 1;
	co->type = lo->type;
	if (flags & LXP_SOCK_NONBLOCK)
		co->oflags |= LXP_O_NONBLOCK;
	if (uaddr) {
		lxp_sockaddr_t pa;
		if (g_lxp_net_ops->sock_getpeername(co->sock, &pa) == LXP_OK)
			(void)copy_sockaddr_out(p, uaddr, uaddrlen, &pa);
	}
	int fd = lxp_fd_install(p, LXP_FD_SOCKET, ci,
				LXP_O_RDWR | (flags & (LXP_O_NONBLOCK | LXP_O_CLOEXEC)));
	if (fd < 0) {
		g_lxp_net_ops->sock_close(co->sock);
		co->used = 0;
		return -LXP_EMFILE;
	}
	return fd;
}

long lxp_sock_accept(lxp_proc_t *p, int oi, void *uaddr, void *uaddrlen, int flags)
{
	struct sock_open *lo = open_slot(oi);
	if (!lo)
		return -LXP_EBADF;
	if (uaddr && (!uaddrlen || !lxp_guest_access_ok(p, uaddrlen, sizeof(uint32_t), 1)))
		return -LXP_EFAULT;
	long r = do_accept(p, lo, uaddr, uaddrlen, flags);
	if (r == -LXP_EAGAIN) {
		if (lo->oflags & LXP_O_NONBLOCK)
			return -LXP_EAGAIN;
		lxp_wait_t wait = {
			.kind = LXP_WAIT_SOCKET,
			.op = LXP_SOCKW_ACCEPT,
			.data.socket.object = oi,
			.data.socket.accept_flags = flags,
			.data.socket.buffer = (uintptr_t)uaddr,
			.data.socket.length = (size_t)(uintptr_t)uaddrlen,
		};
		return lxp_wait_park(p, &wait); /* parked */
	}
	return r; /* new fd, or a negative errno */
}

long lxp_sock_send(lxp_proc_t *p, int oi, const void *ubuf, size_t len, int flags,
		   const void *udest, unsigned destlen)
{
	struct sock_open *o = open_slot(oi);
	if (!o)
		return -LXP_EBADF;
	if (len && (!ubuf || !lxp_guest_access_ok(p, ubuf, len, 0)))
		return -LXP_EFAULT;

	lxp_sockaddr_t oa;
	if (udest) {
		lxp_sockaddr_in sin;
		if (destlen < sizeof(sin) ||
		    lxp_copy_from_guest(p, &sin, (uintptr_t)udest, sizeof(sin)) != 0)
			return -LXP_EFAULT;
		guest_sin_to_addr(&sin, &oa);
	}
	/* The engine transport (lwIP copy) runs in the privileged coordinator, which reads this guest
	 * buffer from physical memory through an uncached view; flush the guest's dirty D-cache lines
	 * first so it does not copy stale bytes (a no-op except on the D-cache-on STM32F746). */
	lxp_cache_clean(ubuf, len);
	long r = sock_try_send(o, ubuf, len, udest ? &oa : NULL);
	if (r == -LXP_EAGAIN) {
		/* A blocked stream send parks; a datagram sendto returns EAGAIN (the
		 * park would need to remember its dest — added when needed). */
		if (udest || (o->oflags & LXP_O_NONBLOCK) || (flags & LXP_MSG_DONTWAIT))
			return -LXP_EAGAIN;
		lxp_wait_t wait = {
			.kind = LXP_WAIT_SOCKET,
			.op = LXP_SOCKW_SEND,
			.data.socket.object = oi,
			.data.socket.buffer = (uintptr_t)ubuf,
			.data.socket.length = len,
		};
		return lxp_wait_park(p, &wait); /* parked */
	}
	return r;
}

/* sendmsg on a datagram socket: gather all iovec segments into ONE datagram and send it as a
 * single packet (a per-segment send would put each segment on the wire as its own datagram,
 * corrupting message boundaries). Bounded — a message larger than the gather buffer is
 * -EMSGSIZE. Datagram sends never park, so a kernel-side gather buffer is safe here. */
long lxp_sock_sendmsg(lxp_proc_t *p, int oi, const lxp_iovec *iov, int iovcnt, int flags,
		      const void *udest, unsigned destlen)
{
	struct sock_open *o = open_slot(oi);
	if (!o)
		return -LXP_EBADF;
	char buf[1024];
	size_t off = 0;
	for (int i = 0; i < iovcnt; i++) {
		lxp_iovec entry;
		if (lxp_copy_from_guest(p, &entry, (uintptr_t)&iov[i], sizeof(entry)) != 0)
			return -LXP_EFAULT;
		size_t n = entry.iov_len;
		if (n == 0)
			continue;
		if (off + n > sizeof(buf))
			return -LXP_EMSGSIZE;
		if (!entry.iov_base ||
		    lxp_copy_from_guest(p, buf + off, (uintptr_t)entry.iov_base, n) != 0)
			return -LXP_EFAULT;
		off += n;
	}
	size_t sent = 0;
	lxp_sockaddr_t oa;
	if (udest) {
		lxp_sockaddr_in sin;
		if (destlen < sizeof(sin) ||
		    lxp_copy_from_guest(p, &sin, (uintptr_t)udest, sizeof(sin)) != 0)
			return -LXP_EFAULT;
		guest_sin_to_addr(&sin, &oa);
	}
	lxp_cache_clean(buf, off);
	int r = udest ? g_lxp_net_ops->sock_sendto(o->sock, buf, off, &sent, &oa)
		      : g_lxp_net_ops->sock_send(o->sock, buf, off, &sent);
	(void)flags;
	if (r == LXP_OK)
		return (long)sent;
	if (r == LXP_ERR_TIMEOUT)
		return -LXP_EAGAIN; /* a datagram send does not park */
	return lxp_net_errno_from_err(r);
}

long lxp_sock_recv(lxp_proc_t *p, int oi, void *ubuf, size_t len, int flags, void *usrc,
		   void *usrclen, uintptr_t msg_flags)
{
	struct sock_open *o = open_slot(oi);
	if (!o)
		return -LXP_EBADF;
	lxp_wait_t wait = {
		.kind = LXP_WAIT_SOCKET,
		.op = LXP_SOCKW_RECV,
		.flags = flags & (LXP_MSG_PEEK | LXP_MSG_TRUNC),
		.data.socket.object = oi,
		.data.socket.buffer = (uintptr_t)ubuf,
		.data.socket.length = len,
		.data.socket.src = usrc,
		.data.socket.srclen = usrclen,
		.data.socket.msg_flags = msg_flags,
	};
	long r = sock_try_recv(p, o, &wait);
	if (r == -LXP_EAGAIN && !(o->oflags & LXP_O_NONBLOCK) && !(flags & LXP_MSG_DONTWAIT))
		return lxp_wait_park(p, &wait);
	return r;
}

long lxp_sock_shutdown(int oi, int how)
{
	struct sock_open *o = open_slot(oi);
	if (!o)
		return -LXP_EBADF;
	int oh = (how == 0) ? LXP_SHUT_RD : (how == 1) ? LXP_SHUT_WR : LXP_SHUT_RDWR;
	return lxp_net_errno_from_err(g_lxp_net_ops->sock_shutdown(o->sock, oh));
}

long lxp_sock_getsockname(lxp_proc_t *p, int oi, void *uaddr, void *uaddrlen)
{
	struct sock_open *o = open_slot(oi);
	if (!o)
		return -LXP_EBADF;
	lxp_sockaddr_t oa;
	int r = g_lxp_net_ops->sock_getsockname(o->sock, &oa);
	if (r != LXP_OK)
		return lxp_net_errno_from_err(r);
	return copy_sockaddr_out(p, uaddr, uaddrlen, &oa);
}

long lxp_sock_getpeername(lxp_proc_t *p, int oi, void *uaddr, void *uaddrlen)
{
	struct sock_open *o = open_slot(oi);
	if (!o)
		return -LXP_EBADF;
	lxp_sockaddr_t oa;
	int r = g_lxp_net_ops->sock_getpeername(o->sock, &oa);
	if (r != LXP_OK)
		return lxp_net_errno_from_err(r);
	return copy_sockaddr_out(p, uaddr, uaddrlen, &oa);
}

static long sock_buffer(struct sock_open *o, int name, int *bytes)
{
	if (!g_lxp_net_ops->sock_buffer || o->type == LXP_SOCK_RAW)
		return -LXP_ENOPROTOOPT;
	int r = g_lxp_net_ops->sock_buffer(o->sock, o->type, name == LXP_SO_SNDBUF, bytes);
	if (r == LXP_ERR_NOT_SUPPORTED)
		return -LXP_ENOPROTOOPT;
	if (r == LXP_ERR_EOF || (r == LXP_OK && *bytes <= 0))
		return -LXP_EIO;
	return lxp_net_errno_from_err(r);
}

union sockopt_result {
	int32_t val;
	struct lxp_linux_tcp_info info;
};

static long sock_tcp_option(lxp_socket_t sock, int name, union sockopt_result *result)
{
	lxp_tcp_info_t info = {0};
	int r = g_lxp_net_ops->sock_tcp_info ? g_lxp_net_ops->sock_tcp_info(sock, &info)
					     : LXP_ERR_NOT_SUPPORTED;
	if (r != LXP_OK && r != LXP_ERR_NOT_SUPPORTED)
		return r == LXP_ERR_EOF ? -LXP_EIO : lxp_net_errno_from_err(r);
	if (name == LXP_TCP_MAXSEG) {
		if (r == LXP_ERR_NOT_SUPPORTED || !info.snd_mss)
			return -LXP_ENOPROTOOPT;
		if (info.snd_mss > INT32_MAX)
			return -LXP_EIO;
		result->val = (int32_t)info.snd_mss;
		return 0;
	}

	struct lxp_linux_tcp_info *out = &result->info;
	memset(out, 0, sizeof(*out));
	if (r == LXP_ERR_NOT_SUPPORTED)
		return 0;
	out->state = info.state;
	out->snd_mss = info.snd_mss;
	out->pmtu = info.pmtu;
	out->rtt = info.rtt_us;
	out->rttvar = info.rttvar_us;
	out->snd_cwnd = info.snd_cwnd;
	out->total_retrans = info.total_retrans;
	out->reord_seen = info.reord_seen;
	out->snd_wnd = info.snd_wnd;
	return 0;
}

long lxp_sock_getsockopt(lxp_proc_t *p, int oi, int level, int optname, void *uval, void *ulen)
{
	struct sock_open *o = open_slot(oi);
	if (!o)
		return -LXP_EBADF;
	int tcp = level == LXP_IPPROTO_TCP && o->type == LXP_SOCK_STREAM &&
		  (optname == LXP_TCP_INFO || optname == LXP_TCP_MAXSEG);
	int scalar = level == LXP_SOL_SOCKET &&
		     (optname == LXP_SO_TYPE || optname == LXP_SO_ERROR ||
		      optname == LXP_SO_SNDBUF || optname == LXP_SO_RCVBUF);
	if (!tcp && !scalar)
		return -LXP_ENOPROTOOPT;
	uint32_t cap;
	if (!ulen || lxp_guest_get_u32(p, (uintptr_t)ulen, &cap) != 0)
		return -LXP_EFAULT;
	if (cap > INT32_MAX)
		return -LXP_EINVAL;

	/* Check both outputs first. Reading SO_ERROR can clear it in the provider. */
	union sockopt_result result;
	uint32_t size = tcp && optname == LXP_TCP_INFO ? sizeof(result.info) : sizeof(result.val);
	uint32_t n = cap < size ? cap : size;
	if (!lxp_guest_access_ok(p, ulen, sizeof(cap), 1) ||
	    (n && (!uval || !lxp_guest_access_ok(p, uval, n, 1))))
		return -LXP_EFAULT;
	if (tcp) {
		long r = sock_tcp_option(o->sock, optname, &result);
		if (r)
			return r;
	} else if (optname == LXP_SO_TYPE) {
		result.val = o->type;
	} else if (optname == LXP_SO_ERROR) {
		int se = g_lxp_net_ops->sock_get_error(o->sock);
		result.val =
			(int32_t)(o->connecting ? -connect_errno(se) : -lxp_net_errno_from_err(se));
	} else {
		int bytes = 0;
		long r = sock_buffer(o, optname, &bytes);
		if (r)
			return r;
		result.val = bytes;
	}
	if (n && lxp_copy_to_guest(p, (uintptr_t)uval, &result, n) != 0)
		return -LXP_EFAULT;
	return lxp_guest_put_u32(p, (uintptr_t)ulen, n);
}

long lxp_sock_setsockopt(lxp_proc_t *p, int oi, int level, int optname, const void *uval,
			 unsigned len)
{
	struct sock_open *o = open_slot(oi);
	if (!o)
		return -LXP_EBADF;
	if (len > INT32_MAX)
		return -LXP_EINVAL;
	int buffer = level == LXP_SOL_SOCKET &&
		     (optname == LXP_SO_SNDBUF || optname == LXP_SO_RCVBUF);
	int reuse = level == LXP_SOL_SOCKET && optname == LXP_SO_REUSEADDR &&
		    (o->type == LXP_SOCK_STREAM || o->type == LXP_SOCK_DGRAM);
	/* These additional setters are compatibility no-ops. */
	int compat = (level == LXP_SOL_SOCKET && optname == LXP_SO_BROADCAST &&
		      o->type == LXP_SOCK_DGRAM) ||
		     (level == LXP_IPPROTO_TCP && optname == LXP_TCP_NODELAY &&
		      o->type == LXP_SOCK_STREAM);
	if (!compat && !buffer && !reuse)
		return -LXP_ENOPROTOOPT;
	if (len < sizeof(int32_t))
		return -LXP_EINVAL;
	if (buffer || reuse) {
		int32_t val;
		if (!uval || lxp_copy_from_guest(p, &val, (uintptr_t)uval, sizeof(val)) != 0)
			return -LXP_EFAULT;
		if (reuse) {
			if (!g_lxp_net_ops->sock_set_reuseaddr)
				return -LXP_ENOPROTOOPT;
			int r = g_lxp_net_ops->sock_set_reuseaddr(o->sock, val != 0);
			if (r == LXP_ERR_NOT_SUPPORTED)
				return -LXP_ENOPROTOOPT;
			return r == LXP_ERR_EOF ? -LXP_EIO : lxp_net_errno_from_err(r);
		}
		if (val <= 0)
			return -LXP_EINVAL;
		int bytes = val;
		return sock_buffer(o, optname, &bytes);
	}
	if (!uval || !lxp_guest_access_ok(p, uval, sizeof(int32_t), 0))
		return -LXP_EFAULT;
	return 0;
}

unsigned lxp_sock_poll(int oi)
{
	struct sock_open *o = open_slot(oi);
	if (!o)
		return 0;
	unsigned rev = 0, out = 0;
	if (g_lxp_net_ops->sock_poll(o->sock, LXP_SOCK_POLLIN | LXP_SOCK_POLLOUT, &rev, 0) !=
	    LXP_OK)
		return LXP_POLLIN; /* surface the condition via a read */
	if (rev & (LXP_SOCK_POLLIN | LXP_SOCK_POLLERR | LXP_SOCK_POLLHUP))
		out |= LXP_POLLIN;
	if (rev & LXP_SOCK_POLLOUT)
		out |= LXP_POLLOUT;
	return out;
}

void lxp_sock_fstat(int oi, uint32_t *mode, uint64_t *size)
{
	(void)oi;
	if (mode)
		*mode = LXP_S_IFSOCK | 0666u;
	if (size)
		*size = 0;
}

/* ---- interface config (ifconfig / route) ioctls ---------------------------- */

static lxp_netif_t g_lnx_netif; /* the interface the SIOC* ioctls act on (one eth0) */

void lxp_sock_run_begin(lxp_netif_t netif)
{
	g_lnx_netif = netif;
}

void lxp_sock_run_end(void)
{
	g_lnx_netif = NULL;
}

/* Snapshot the registered interface for the /proc/net/{dev,route} generators (which live
 * in src/proc/lxp_procfs.c). Any out param may be NULL. Returns 0, or -1 if no interface. */
int lxp_sock_ifsnapshot(uint8_t ip[4], uint8_t gw[4], uint8_t nm[4], uint8_t mac[6],
			unsigned *flags)
{
	if (!g_lnx_netif)
		return -1;
	lxp_sockaddr_t sip = {0}, sgw = {0}, snm = {0};
	g_lxp_net_ops->netif_get_addr(g_lnx_netif, &sip, &sgw, &snm);
	if (ip)
		memcpy(ip, sip.addr, 4);
	if (gw)
		memcpy(gw, sgw.addr, 4);
	if (nm)
		memcpy(nm, snm.addr, 4);
	if (mac)
		g_lxp_net_ops->netif_get_hwaddr(g_lnx_netif, mac);
	if (flags) {
		unsigned f = 0;
		g_lxp_net_ops->netif_get_flags(g_lnx_netif, &f);
		*flags = f;
	}
	return 0;
}

/* Map the provider's LXP_NETIF_FLAG_* bitmask to the guest's IFF_* value. */
static int16_t iff_from_provider(unsigned f)
{
	int16_t v = 0;
	if (f & LXP_NETIF_FLAG_UP)
		v |= LXP_IFF_UP;
	if (f & LXP_NETIF_FLAG_BROADCAST)
		v |= LXP_IFF_BROADCAST;
	if (f & LXP_NETIF_FLAG_LOOPBACK)
		v |= LXP_IFF_LOOPBACK;
	if (f & LXP_NETIF_FLAG_RUNNING)
		v |= LXP_IFF_RUNNING;
	if (f & LXP_NETIF_FLAG_MULTICAST)
		v |= LXP_IFF_MULTICAST;
	return v;
}

/* SIOCGIFCONF: report the single interface (eth0) into the caller's ifreq[]. */
static long sock_ifconf(lxp_proc_t *p, unsigned long arg)
{
	lxp_ifconf ifc;
	if (lxp_copy_from_guest(p, &ifc, (uintptr_t)arg, sizeof(ifc)) != 0)
		return -LXP_EFAULT;
	if (!ifc.ifc_buf || ifc.ifc_len < (int)sizeof(lxp_ifreq)) {
		ifc.ifc_len = sizeof(lxp_ifreq); /* the space one interface needs */
		return lxp_copy_to_guest(p, (uintptr_t)arg, &ifc, sizeof(ifc));
	}
	lxp_ifreq request;
	memset(&request, 0, sizeof(request));
	request.ifr_name[0] = 'e';
	request.ifr_name[1] = 't';
	request.ifr_name[2] = 'h';
	request.ifr_name[3] = '0';
	lxp_sockaddr_t ip = {0};
	if (g_lnx_netif && g_lxp_net_ops->netif_get_addr(g_lnx_netif, &ip, NULL, NULL) == LXP_OK) {
		request.ifr_ifru.ifru_addr.sin_family = LXP_AF_INET;
		memcpy(&request.ifr_ifru.ifru_addr.sin_addr, ip.addr, 4);
	}
	if (lxp_copy_to_guest(p, (uintptr_t)ifc.ifc_buf, &request, sizeof(request)) != 0)
		return -LXP_EFAULT;
	ifc.ifc_len = sizeof(lxp_ifreq);
	return lxp_copy_to_guest(p, (uintptr_t)arg, &ifc, sizeof(ifc));
}

/* SIOCADDRT / SIOCDELRT: the only route op we honour is setting/clearing the default
 * gateway (rt_dst == 0.0.0.0). Others are accepted as a no-op so `route` doesn't error. */
static long sock_route(lxp_proc_t *p, unsigned long req, unsigned long arg)
{
	lxp_rtentry route;
	if (lxp_copy_from_guest(p, &route, (uintptr_t)arg, sizeof(route)) != 0)
		return -LXP_EFAULT;
	if (!g_lnx_netif)
		return -LXP_ENODEV;
	int is_default = (route.rt_dst.sin_addr == 0);
	if (is_default && (route.rt_flags & LXP_RTF_GATEWAY)) {
		lxp_sockaddr_t gw = {0};
		gw.family = LXP_AF_INET;
		if (req == LXP_SIOCADDRT)
			memcpy(gw.addr, &route.rt_gateway.sin_addr, 4); /* set gw */
		/* SIOCDELRT leaves gw all-zero (clears it). */
		int r = g_lxp_net_ops->netif_set_addr(g_lnx_netif, NULL, NULL, &gw);
		return r == LXP_OK ? 0 : lxp_net_errno_from_err(r);
	}
	return 0; /* non-default routes: accept, nothing to program on a one-hop link */
}

long lxp_sock_ioctl(lxp_proc_t *p, unsigned long req, unsigned long arg)
{
	if (req == LXP_SIOCGIFCONF)
		return sock_ifconf(p, arg);
	if (req == LXP_SIOCADDRT || req == LXP_SIOCDELRT)
		return sock_route(p, req, arg);

	/* All the SIOC*IF* ops take a struct ifreq*. */
	lxp_ifreq request;
	if (lxp_copy_from_guest(p, &request, (uintptr_t)arg, sizeof(request)) != 0)
		return -LXP_EFAULT;
	lxp_netif_t nif = g_lnx_netif;
	if (!nif)
		return -LXP_ENODEV;
	int copy_out = 0;
	long result = 0;

	switch (req) {
	case LXP_SIOCGIFFLAGS: {
		unsigned f = 0;
		g_lxp_net_ops->netif_get_flags(nif, &f);
		request.ifr_ifru.ifru_flags = iff_from_provider(f);
		copy_out = 1;
		break;
	}
	case LXP_SIOCSIFFLAGS:
		result = g_lxp_net_ops->netif_set_up(
				 nif, (request.ifr_ifru.ifru_flags & LXP_IFF_UP) ? 1 : 0) == LXP_OK
				 ? 0
				 : -LXP_EINVAL;
		break;
	case LXP_SIOCGIFADDR:
	case LXP_SIOCGIFNETMASK:
	case LXP_SIOCGIFBRDADDR: {
		lxp_sockaddr_t ip = {0}, gw = {0}, nm = {0};
		if (g_lxp_net_ops->netif_get_addr(nif, &ip, &gw, &nm) != LXP_OK)
			return -LXP_ENODEV;
		lxp_sockaddr_in *out = &request.ifr_ifru.ifru_addr;
		memset(out, 0, sizeof(*out));
		out->sin_family = LXP_AF_INET;
		if (req == LXP_SIOCGIFNETMASK) {
			memcpy(&out->sin_addr, nm.addr, 4);
		} else if (req == LXP_SIOCGIFBRDADDR) {
			uint8_t *b = (uint8_t *)&out->sin_addr;
			for (int i = 0; i < 4; i++)
				b[i] = (uint8_t)(ip.addr[i] | (uint8_t)~nm.addr[i]);
		} else {
			memcpy(&out->sin_addr, ip.addr, 4);
		}
		copy_out = 1;
		break;
	}
	case LXP_SIOCSIFADDR:
	case LXP_SIOCSIFNETMASK: {
		lxp_sockaddr_in *in = &request.ifr_ifru.ifru_addr;
		if (in->sin_family != LXP_AF_INET)
			return -LXP_EINVAL;
		lxp_sockaddr_t sa = {0};
		sa.family = LXP_AF_INET;
		memcpy(sa.addr, &in->sin_addr, 4);
		int r = (req == LXP_SIOCSIFADDR)
				? g_lxp_net_ops->netif_set_addr(nif, &sa, NULL, NULL)
				: g_lxp_net_ops->netif_set_addr(nif, NULL, &sa, NULL);
		result = r == LXP_OK ? 0 : lxp_net_errno_from_err(r);
		break;
	}
	case LXP_SIOCGIFHWADDR: {
		uint8_t mac[6] = {0};
		g_lxp_net_ops->netif_get_hwaddr(nif, mac);
		/* ifr_hwaddr is a struct sockaddr: sa_family (ARPHRD_ETHER) then the 6-byte MAC. */
		memset(request.ifr_ifru.ifru_raw, 0, sizeof(request.ifr_ifru.ifru_raw));
		request.ifr_ifru.ifru_raw[0] = (uint8_t)LXP_ARPHRD_ETHER;
		memcpy(request.ifr_ifru.ifru_raw + 2, mac, 6);
		copy_out = 1;
		break;
	}
	case LXP_SIOCGIFINDEX:
		request.ifr_ifru.ifru_ivalue = 1;
		copy_out = 1;
		break;
	case LXP_SIOCGIFMTU:
		request.ifr_ifru.ifru_ivalue = 1500;
		copy_out = 1;
		break;
	default:
		return -LXP_EOPNOTSUPP;
	}
	if (result != 0 || !copy_out)
		return result;
	return lxp_copy_to_guest(p, (uintptr_t)arg, &request, sizeof(request));
}

/* ---- coordinator: retry a parked socket op --------------------------------- */

long lxp_sock_retry(lxp_proc_t *p)
{
	if (!p || p->wait.kind != LXP_WAIT_SOCKET)
		return -LXP_EINVAL;
	struct sock_open *o = open_slot(p->wait.data.socket.object);
	if (!o)
		return -LXP_EBADF;
	switch (p->wait.op) {
	case LXP_SOCKW_CONNECT:
		return sock_connect_poll(o);
	case LXP_SOCKW_SEND:
		return sock_try_send(o, (const void *)p->wait.data.socket.buffer,
				     p->wait.data.socket.length, NULL);
	case LXP_SOCKW_RECV:
		return sock_try_recv(p, o, &p->wait);
	case LXP_SOCKW_ACCEPT:
		/* Re-run the mint: a new fd when a client is now pending, -EAGAIN to stay
		 * parked, or a negative errno. The wait payload holds the user addr/len. */
		return do_accept(p, o, (void *)p->wait.data.socket.buffer,
				 (void *)(uintptr_t)p->wait.data.socket.length,
				 p->wait.data.socket.accept_flags);
	default:
		return -LXP_EINVAL;
	}
}

/* ---- FD_SOCKET file operations ---- */
static long fop_read_socket(lxp_proc_t *p, lxp_ofd_t *s, void *buf, size_t len)
{
	return lxp_sock_recv(p, s->file_idx, buf, len, 0, NULL, NULL, 0);
}

static long fop_write_socket(lxp_proc_t *p, lxp_ofd_t *s, const void *buf, size_t len)
{
	return lxp_sock_send(p, s->file_idx, buf, len, 0, NULL, 0);
}

static long fop_fstat_socket(lxp_proc_t *p, lxp_ofd_t *s, struct lxp_stat *st)
{
	(void)p;
	uint32_t mode;
	uint64_t size;
	lxp_sock_fstat(s->file_idx, &mode, &size);
	lxp_stat_init(st, LXP_INO_SOCKET + (uint32_t)s->file_idx, mode, size);
	return 0;
}

/* F_SETFL: O_NONBLOCK gates parking in the socket calls. */
static void fop_setfl_socket(lxp_proc_t *p, lxp_ofd_t *s)
{
	(void)p;
	struct sock_open *o = open_slot(s->file_idx);
	if (o)
		o->oflags = (uint16_t)((o->oflags & ~LXP_O_NONBLOCK) |
				       (s->nonblock ? LXP_O_NONBLOCK : 0));
}

static void fop_close_socket(lxp_proc_t *p, lxp_ofd_t *s)
{
	(void)p;
	lxp_sock_close(s->file_idx); /* close the backing socket owned by this OFD */
}

static long fop_ioctl_socket(lxp_proc_t *p, lxp_ofd_t *s, unsigned long cmd, unsigned long arg)
{
	(void)s;
	return lxp_sock_ioctl(p, cmd, arg); /* SIOC* interface config (ifconfig/route) */
}

static unsigned fop_poll_socket(lxp_proc_t *p, lxp_ofd_t *s)
{
	(void)p;
	return (unsigned)lxp_sock_poll(s->file_idx);
}

const lxp_file_ops_t lxp_socket_fops = {
	.read = fop_read_socket,
	.write = fop_write_socket,
	.fstat = fop_fstat_socket,
	.close = fop_close_socket,
	.ioctl = fop_ioctl_socket,
	.poll = fop_poll_socket,
	.setfl = fop_setfl_socket,
};

#endif /* LXP_ENABLE_NET */
