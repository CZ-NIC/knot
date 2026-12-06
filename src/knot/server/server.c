/*  Copyright (C) CZ.NIC, z.s.p.o. and contributors
 *  SPDX-License-Identifier: GPL-2.0-or-later
 *  For more information, see <https://www.knot-dns.cz/>
 */

#ifdef __APPLE__
#define __APPLE_USE_RFC_3542 // IPV6_PKTINFO
#endif

#include <assert.h>
#include <errno.h>
#include <gnutls/x509.h>
#include <signal.h>
#include <string.h>
#include <sys/types.h>   // OpenBSD
#include <sys/resource.h>
#include <sys/select.h>
#include <urcu.h>

#include "libknot/libknot.h"
#include "libknot/yparser/ypschema.h"
#include "libknot/xdp.h"
#include "libknot/quic/tls.h"
#include "knot/common/log.h"
#include "knot/common/stats.h"
#include "knot/common/systemd.h"
#include "knot/common/unreachable.h"
#include "knot/conf/confio.h"
#include "knot/conf/migration.h"
#include "knot/conf/module.h"
#include "knot/dnssec/kasp/kasp_db.h"
#include "knot/journal/journal_basic.h"
#include "knot/server/server.h"
#include "knot/server/signals.h"
#include "knot/server/udp-handler.h"
#include "knot/server/tcp-handler.h"
#include "knot/updates/acl.h"
#include "knot/updates/zone-update.h"
#include "knot/zone/redis.h"
#include "knot/zone/timers.h"
#include "knot/zone/zone.h"
#include "knot/zone/zonedb-load.h"
#include "knot/worker/pool.h"
#include "contrib/base64.h"
#include "contrib/conn_pool.h"
#include "contrib/files.h"
#include "contrib/net.h"
#include "contrib/openbsd/siphash.h"
#include "contrib/openbsd/strlcat.h"
#include "contrib/os.h"
#include "contrib/sockaddr.h"
#include "contrib/trim.h"

#ifdef ENABLE_XDP
#include <net/if.h>
#endif

#ifdef SO_ATTACH_REUSEPORT_CBPF
#include <linux/filter.h>
#endif

#define REDIS_CONN_POOL_TIMEOUT 30

#define QUIC_LOG "QUIC/TLS, "

/*! \brief Minimal send/receive buffer sizes. */
enum {
	UDP_MIN_RCVSIZE = 4096,
	UDP_MIN_SNDSIZE = 4096,
	TCP_MIN_RCVSIZE = 4096,
	TCP_MIN_SNDSIZE = sizeof(uint16_t) + UINT16_MAX
};

/*! \brief Unbind interface and clear the structure. */
static void server_deinit_iface(iface_t *iface, bool dealloc)
{
	assert(iface);

	/* Free UDP handler. */
	if (iface->fd_udp != NULL) {
		for (int i = 0; i < iface->fd_udp_count; i++) {
			if (iface->fd_udp[i] > -1) {
				close(iface->fd_udp[i]);
			}
		}
		free(iface->fd_udp);
	}

	for (int i = 0; i < iface->fd_xdp_count; i++) {
#ifdef ENABLE_XDP
		knot_xdp_deinit(iface->xdp_sockets[i]);
#else
		assert(0);
#endif
	}
	free(iface->fd_xdp);
	free(iface->xdp_sockets);

	/* Free TCP handler. */
	if (iface->fd_tcp != NULL) {
		for (int i = 0; i < iface->fd_tcp_count; i++) {
			if (iface->fd_tcp[i] > -1) {
				close(iface->fd_tcp[i]);
			}
		}
		free(iface->fd_tcp);
	}

	if (dealloc) {
		free(iface);
	}
}

/*! \brief Deinit server interface list. */
static void server_deinit_iface_list(iface_t *ifaces, size_t n)
{
	if (ifaces != NULL) {
		for (size_t i = 0; i < n; i++) {
			server_deinit_iface(ifaces + i, false);
		}
		free(ifaces);
	}
}

/*!
 * \brief Attach SO_REUSEPORT socket filter for perfect CPU locality.
 *
 * \param sock        Socket where to attach the CBPF filter to.
 * \param sock_count  Number of sockets.
 */
static bool server_attach_reuseport_bpf(const int sock, const int sock_count)
{
#ifdef SO_ATTACH_REUSEPORT_CBPF
	struct sock_filter code[] = {
		/* A = raw_smp_processor_id(). */
		{ BPF_LD  | BPF_W | BPF_ABS, 0, 0, SKF_AD_OFF + SKF_AD_CPU },
		/* Adjust the CPUID to socket group size. */
		{ BPF_ALU | BPF_MOD | BPF_K, 0, 0, sock_count },
		/* Return A. */
		{ BPF_RET | BPF_A, 0, 0, 0 },
	};

	struct sock_fprog prog = { 0 };
	prog.len = sizeof(code) / sizeof(*code);
	prog.filter = code;

	return setsockopt(sock, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &prog, sizeof(prog)) == 0;
#else
	return true;
#endif
}

/*! \brief Set lower bound for socket option. */
static bool setsockopt_min(int sock, int option, int min)
{
	int value = 0;
	socklen_t len = sizeof(value);

	if (getsockopt(sock, SOL_SOCKET, option, &value, &len) != 0) {
		return false;
	}

	assert(len == sizeof(value));
	if (value >= min) {
		return true;
	}

	return setsockopt(sock, SOL_SOCKET, option, &min, sizeof(min)) == 0;
}

/*!
 * \brief Enlarge send/receive buffers.
 */
static bool enlarge_net_buffers(int sock, int min_recvsize, int min_sndsize)
{
	return setsockopt_min(sock, SO_RCVBUF, min_recvsize) &&
	       setsockopt_min(sock, SO_SNDBUF, min_sndsize);
}

/*!
 * \brief Enable source packet information retrieval.
 */
static bool enable_pktinfo(int sock, int family)
{
	int level = 0;
	int option = 0;

	switch (family) {
	case AF_INET:
		level = IPPROTO_IP;
#if defined(IP_PKTINFO)
		option = IP_PKTINFO; /* Linux */
#elif defined(IP_RECVDSTADDR)
		option = IP_RECVDSTADDR; /* BSD */
#else
		return false;
#endif
		break;
	case AF_INET6:
		level = IPPROTO_IPV6;
		option = IPV6_RECVPKTINFO; /* Multiplatform */
		break;
	default:
		assert(0);
		return false;
	}

	const int on = 1;
	return setsockopt(sock, level, option, &on, sizeof(on)) == 0;
}

/*!
 * Linux 3.15 has IP_PMTUDISC_OMIT which makes sockets
 * ignore PMTU information and send packets with DF=0.
 * Fragmentation is allowed if and only if the packet
 * size exceeds the outgoing interface MTU or the packet
 * encounters smaller MTU link in network.
 * This mitigates DNS fragmentation attacks by preventing
 * forged PMTU information.
 * FreeBSD already has same semantics without setting
 * the option.
 */
static int disable_pmtudisc(int sock, int family)
{
#if defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_OMIT)
	if (family == AF_INET) {
		int action_omit = IP_PMTUDISC_OMIT;
		if (setsockopt(sock, IPPROTO_IP, IP_MTU_DISCOVER, &action_omit,
		    sizeof(action_omit)) != 0) {
			return knot_map_errno();
		}
	}
#endif
	return KNOT_EOK;
}

static size_t quic_rmt_count(conf_t *conf, const yp_name_t *proto)
{
	size_t count = 0;

	for (conf_iter_t iter = conf_iter(conf, C_RMT);
	     iter.code == KNOT_EOK; conf_iter_next(conf, &iter)) {
		conf_val_t id = conf_iter_id(conf, &iter);
		conf_val_t rmt_quic = conf_id_get(conf, C_RMT, proto, &id);
		if (conf_bool(&rmt_quic)) {
			count++;
		}
	}

	return count;
}

#ifdef ENABLE_XDP
static iface_t *server_init_xdp_iface(struct sockaddr_storage *addr, bool route_check,
                                      bool udp, bool tcp, uint16_t quic, unsigned *thread_id_start,
                                      const knot_xdp_config_t *xdp_config)
{
	conf_xdp_iface_t iface;
	int ret = conf_xdp_iface(addr, &iface);
	if (ret != KNOT_EOK) {
		log_error("failed to initialize XDP interface (%s)",
		          knot_strerror(ret));
		return NULL;
	}

	iface_t *new_if = calloc(1, sizeof(*new_if));
	if (new_if == NULL) {
		log_error("failed to initialize XDP interface");
		return NULL;
	}
	memcpy(&new_if->addr, addr, sizeof(*addr));

	new_if->fd_xdp = calloc(iface.queues, sizeof(int));
	new_if->xdp_sockets = calloc(iface.queues, sizeof(*new_if->xdp_sockets));
	if (new_if->fd_xdp == NULL || new_if->xdp_sockets == NULL) {
		log_error("failed to initialize XDP interface");
		server_deinit_iface(new_if, true);
		return NULL;
	}
	new_if->xdp_first_thread_id = *thread_id_start;
	*thread_id_start += iface.queues;

	knot_xdp_filter_flag_t xdp_flags = udp ? KNOT_XDP_FILTER_UDP : 0;
	if (tcp) {
		xdp_flags |= KNOT_XDP_FILTER_TCP;
	}
	if (quic > 0) {
		xdp_flags |= KNOT_XDP_FILTER_QUIC;
	}
	if (route_check) {
		xdp_flags |= KNOT_XDP_FILTER_ROUTE;
	}

	for (int i = 0; i < iface.queues; i++) {
		knot_xdp_load_bpf_t mode =
			(i == 0 ? KNOT_XDP_LOAD_BPF_ALWAYS : KNOT_XDP_LOAD_BPF_NEVER);
		ret = knot_xdp_init(new_if->xdp_sockets + i, iface.name, i,
		                    xdp_flags, iface.port, quic, mode, xdp_config);
		if (ret == -EBUSY && i == 0) {
			log_notice("XDP interface %s@%u is busy, retrying initialization",
			           iface.name, iface.port);
			ret = knot_xdp_init(new_if->xdp_sockets + i, iface.name, i,
			                    xdp_flags, iface.port, quic,
			                    KNOT_XDP_LOAD_BPF_ALWAYS_UNLOAD, xdp_config);
		}
		if (ret != KNOT_EOK) {
			log_warning("failed to initialize XDP interface %s@%u, queue %d (%s)",
			            iface.name, iface.port, i, knot_strerror(ret));
			server_deinit_iface(new_if, true);
			new_if = NULL;
			break;
		}
		new_if->fd_xdp[i] = knot_xdp_socket_fd(new_if->xdp_sockets[i]);
		new_if->fd_xdp_count++;
	}

	if (ret == KNOT_EOK) {
		char msg[128];
		(void)snprintf(msg, sizeof(msg), "initialized XDP interface %s", iface.name);
		if (udp || tcp) {
			char buf[32] = "";
			(void)snprintf(buf, sizeof(buf), ", %s%s%s port %u",
			               (udp ? "UDP" : ""),
			               (udp && tcp ? "/" : ""),
			               (tcp ? "TCP" : ""),
			               iface.port);
			strlcat(msg, buf, sizeof(msg));
		}
		if (quic) {
			char buf[32] = "";
			(void)snprintf(buf, sizeof(buf), ", QUIC port %u", quic);
			strlcat(msg, buf, sizeof(msg));
		}

		knot_xdp_mode_t mode = knot_eth_xdp_mode(if_nametoindex(iface.name));
		bool native = (mode == KNOT_XDP_MODE_FULL);
		log_info("%s, queues %d, %s%s mode%s", msg, iface.queues,
		         (native ? "native" : "emulated"),
		         (native && xdp_config->force_copy ? "/copy" : ""),
		         route_check ? ", route check" : "");
	}

	return new_if;
}
#endif

/*!
 * \brief Create and initialize new interface.
 *
 * Both TCP and UDP sockets will be created for the interface.
 *
 * \param addr              Socket address.
 * \param quic              QUIC interface indication.
 * \param udp_thread_count  Number of created UDP workers.
 * \param tcp_thread_count  Number of created TCP workers.
 * \param tcp_reuseport     Indication if reuseport on TCP is enabled.
 * \param socket_affinity   Indication if CBPF should be attached.
 * \param dev               Device name (otpional).
 *
 * \retval Pointer to a new initialized interface.
 * \retval NULL if error.
 */
static iface_t *server_init_iface(struct sockaddr_storage *addr, bool tls,
                                  int udp_thread_count, int tcp_thread_count,
                                  bool tcp_reuseport, bool socket_affinity,
                                  const char *dev)
{
	iface_t *new_if = calloc(1, sizeof(*new_if));
	if (new_if == NULL) {
		log_error("failed to initialize interface");
		return NULL;
	}
	memcpy(&new_if->addr, addr, sizeof(*addr));

	new_if->dev = dev;

	/* Convert to string address format. */
	char addr_str[SOCKADDR_STRLEN] = { 0 };
	sockaddr_tostr(addr_str, sizeof(addr_str), addr);

	int udp_socket_count = 1;
	int udp_bind_flags = 0;
	int tcp_socket_count = tcp_thread_count > 0 ? 1 : 0;
	int tcp_bind_flags = 0;

#ifdef ENABLE_REUSEPORT
	if (addr->ss_family != AF_UNIX) {
		udp_socket_count = udp_thread_count;
		udp_bind_flags |= NET_BIND_MULTIPLE;

		if (tcp_reuseport) {
			tcp_socket_count = tcp_thread_count;
			tcp_bind_flags |= NET_BIND_MULTIPLE;
		}
	}
#endif

	new_if->fd_udp = calloc(udp_socket_count, sizeof(int));
	new_if->fd_tcp = calloc(tcp_socket_count, sizeof(int));
	if (new_if->fd_udp == NULL || new_if->fd_tcp == NULL) {
		log_error("failed to initialize interface");
		server_deinit_iface(new_if, true);
		return NULL;
	}

	const mode_t unix_mode = S_IWUSR | S_IWGRP | S_IWOTH;

	bool warn_bind = true;
	bool warn_cbpf = true;
	bool warn_bufsize = true;
	bool warn_pktinfo = true;
	bool warn_ecn = true;
	bool warn_flag_misc = true;

	/* Create bound UDP sockets. */
	for (int i = 0; i < udp_socket_count; i++) {
		int sock = net_bound_socket(SOCK_DGRAM, addr, udp_bind_flags, unix_mode, dev);
		if (sock == KNOT_EADDRNOTAVAIL) {
			udp_bind_flags |= NET_BIND_NONLOCAL;
			sock = net_bound_socket(SOCK_DGRAM, addr, udp_bind_flags, unix_mode, dev);
			if (sock >= 0 && warn_bind) {
				log_warning("address %s UDP bound, but required nonlocal bind", addr_str);
				warn_bind = false;
			}
		}

		if (sock < 0) {
			log_error("cannot bind address %s UDP (%s)", addr_str,
			          knot_strerror(sock));
			server_deinit_iface(new_if, true);
			return NULL;
		}

		if ((udp_bind_flags & NET_BIND_MULTIPLE) && socket_affinity) {
			assert(addr->ss_family != AF_UNIX);
			if (!server_attach_reuseport_bpf(sock, udp_socket_count) &&
			    warn_cbpf) {
				log_warning("cannot ensure optimal CPU locality for UDP");
				warn_cbpf = false;
			}
		}

		if (!enlarge_net_buffers(sock, UDP_MIN_RCVSIZE, UDP_MIN_SNDSIZE) &&
		    warn_bufsize) {
			log_warning("failed to set network buffer sizes for UDP");
			warn_bufsize = false;
		}

		if (sockaddr_is_any(addr)) {
			new_if->anyaddr = true;
			if (!enable_pktinfo(sock, addr->ss_family) && warn_pktinfo) {
				log_warning("failed to enable PKTINFO for ANY address interface");
				warn_pktinfo = false;
			}
		}

		int ret = disable_pmtudisc(sock, addr->ss_family);
		if (ret != KNOT_EOK && warn_flag_misc) {
			log_warning("failed to disable Path MTU discovery for IPv4/UDP (%s)",
			            knot_strerror(ret));
			warn_flag_misc = false;
		}

		if (tls) {
			ret = net_cmsg_ecn_enable(sock, addr->ss_family);
			if (ret != KNOT_EOK && ret != KNOT_ENOTSUP && warn_ecn) {
				log_warning("failed to enable ECN for QUIC");
				warn_ecn = false;
			}
		}

		new_if->fd_udp[new_if->fd_udp_count] = sock;
		new_if->fd_udp_count += 1;
	}

	warn_bind = true;
	warn_cbpf = true;
	warn_bufsize = true;
	warn_flag_misc = true;

	/* Create bound TCP sockets. */
	for (int i = 0; i < tcp_socket_count; i++) {
		int sock = net_bound_socket(SOCK_STREAM, addr, tcp_bind_flags, unix_mode, dev);
		if (sock == KNOT_EADDRNOTAVAIL) {
			tcp_bind_flags |= NET_BIND_NONLOCAL;
			sock = net_bound_socket(SOCK_STREAM, addr, tcp_bind_flags, unix_mode, dev);
			if (sock >= 0 && warn_bind) {
				log_warning("address %s TCP bound, but required nonlocal bind", addr_str);
				warn_bind = false;
			}
		}

		if (sock < 0) {
			log_error("cannot bind address %s TCP (%s)", addr_str,
			          knot_strerror(sock));
			server_deinit_iface(new_if, true);
			return NULL;
		}

		if (!enlarge_net_buffers(sock, TCP_MIN_RCVSIZE, TCP_MIN_SNDSIZE) &&
		    warn_bufsize) {
			log_warning("failed to set network buffer sizes for TCP");
			warn_bufsize = false;
		}

		new_if->fd_tcp[new_if->fd_tcp_count] = sock;
		new_if->fd_tcp_count += 1;

		/* Listen for incoming connections. */
		int ret = listen(sock, TCP_BACKLOG_SIZE);
		if (ret < 0) {
			log_error("failed to listen on TCP interface %s", addr_str);
			server_deinit_iface(new_if, true);
			return NULL;
		}

		if ((tcp_bind_flags & NET_BIND_MULTIPLE) && socket_affinity) {
			assert(addr->ss_family != AF_UNIX);
			if (!server_attach_reuseport_bpf(sock, tcp_socket_count) &&
			    warn_cbpf) {
				log_warning("cannot ensure optimal CPU locality for TCP");
				warn_cbpf = false;
			}
		}
	}

	return new_if;
}

static void log_sock_conf(conf_t *conf)
{
	char buf[128] = "";
#if defined(ENABLE_REUSEPORT)
	strlcat(buf, "UDP", sizeof(buf));
	if (conf->cache.srv_tcp_reuseport) {
		strlcat(buf, "/TCP", sizeof(buf));
	}
	strlcat(buf, " reuseport", sizeof(buf));
	if (conf->cache.srv_socket_affinity) {
		strlcat(buf, ", socket affinity", sizeof(buf));
	}
#endif
	if (buf[0] != '\0') {
		log_info("using %s", buf);
	}
}

static int check_file(const char *path, char *role)
{
	if (path == NULL) {
		return KNOT_EOK;
	}

	char *err_str;

	struct stat st;
	int ret = stat(path, &st);
	if (ret != 0) {
		err_str = "invalid file";
	} else if (!S_ISREG(st.st_mode)) {
		err_str = "not a file";
	} else if ((st.st_mode & S_IRUSR) == 0) {
		err_str = "not readable";
	} else {
		return KNOT_EOK;
	}

	log_error(QUIC_LOG "%s file '%s' (%s)", role, path, err_str);
	return KNOT_EINVAL;
}

static int init_creds(conf_t *conf, server_t *server)
{
	char *cert_file = conf_tls(conf, C_CERT_FILE);
	char *key_file = conf_tls(conf, C_KEY_FILE);
	conf_val_t cafiles_val = conf_get(conf, C_SERVER, C_CA_FILE);
	size_t nfiles = conf_val_count(&cafiles_val);
	const char *ca_files[nfiles + 1];
	bool system_ca = false;

	int ret = check_file(cert_file, "certificate");
	if (ret != KNOT_EOK) {
		goto failed;
	}

	ret = check_file(key_file, "key");
	if (ret != KNOT_EOK) {
		goto failed;
	}

	if (cert_file == NULL) {
		assert(key_file == NULL);
		char *kasp_dir = conf_db(conf, C_KASP_DB);
		ret = make_dir(kasp_dir, S_IRWXU | S_IRWXG, true);
		if (ret != KNOT_EOK) {
			log_error(QUIC_LOG "failed to create directory '%s'", kasp_dir);
			free(kasp_dir);
			goto failed;
		}
		key_file = abs_path(DFLT_QUIC_KEY_FILE, kasp_dir);
		free(kasp_dir);
		log_debug(QUIC_LOG "using self-generated key '%s' with "
		          "one-time certificate", key_file);
	}

	uint8_t prev_pin[128];
	size_t prev_pin_len = server_cert_pin(server, prev_pin, sizeof(prev_pin));

	int uid, gid;
	if (conf_user(conf, &uid, &gid) != KNOT_EOK) {
		log_error(QUIC_LOG "failed to get UID or GID");
		ret = KNOT_ERROR;
		goto failed;
	}

	memset(ca_files, 0, sizeof(ca_files));
	for (size_t i = 0; cafiles_val.code == KNOT_EOK; conf_val_next(&cafiles_val)) {
		const char *file = conf_str(&cafiles_val);
		if (*file == '\0') {
			system_ca = true;
		} else if ((ret = check_file(file, "ca")) != KNOT_EOK) {
			goto failed;
		} else {
			ca_files[i++] = file;
		}
	}

	if (server->quic_creds == NULL) {
		ret = knot_creds_init(&server->quic_creds, key_file, cert_file, ca_files,
		                      system_ca, uid, gid);
		if (ret != KNOT_EOK) {
			log_error(QUIC_LOG "failed to initialize credentials or to load certificates (%s)",
			          knot_strerror(ret));
			goto failed;
		}
	} else {
		ret = knot_creds_update(server->quic_creds, key_file, cert_file, ca_files,
		                        system_ca, uid, gid);
		if (ret != KNOT_EOK) {
			log_error(QUIC_LOG "failed to initialize credentials or to load certificates (%s)",
			          knot_strerror(ret));
			goto failed;
		}
	}

	knot_creds_free(conf->notify_creds);
	conf->notify_creds = knot_creds_snapshot(server->quic_creds);

	uint8_t pin[128];
	size_t pin_len = server_cert_pin(server, pin, sizeof(pin));
	if (pin_len > 0 && (pin_len != prev_pin_len || memcmp(pin, prev_pin, pin_len) != 0)) {
		log_info(QUIC_LOG "certificate public key %.*s", (int)pin_len, pin);
	}

	ret = KNOT_EOK;
failed:
	free(key_file);
	free(cert_file);

	return ret;
}

/*! \brief Initialize bound sockets according to configuration. */
static int configure_sockets(conf_t *conf, server_t *s)
{
	if (s->state & ServerRunning) {
		return KNOT_EOK;
	}

	conf_val_t listen_val = conf_get(conf, C_SRV, C_LISTEN);
	conf_val_t liquic_val = conf_get(conf, C_SRV, C_LISTEN_QUIC);
	conf_val_t listls_val = conf_get(conf, C_SRV, C_LISTEN_TLS);
	conf_val_t lisxdp_val = conf_get(conf, C_XDP, C_LISTEN);
	conf_val_t rundir_val = conf_get(conf, C_SRV, C_RUNDIR);
	uint16_t convent_quic = conf_val_count(&liquic_val);
	uint16_t convent_tls = conf_val_count(&listls_val);

	if (listen_val.code == KNOT_EOK || liquic_val.code == KNOT_EOK || listls_val.code == KNOT_EOK) {
		log_sock_conf(conf);
	} else if (lisxdp_val.code != KNOT_EOK) {
		log_warning("no network interface configured");
		return KNOT_EOK;
	}

#ifdef ENABLE_XDP
	if (lisxdp_val.code == KNOT_EOK && !linux_at_least(5, 11)) {
		struct rlimit min_limit = { RLIM_INFINITY, RLIM_INFINITY };
		struct rlimit cur_limit = { 0 };
		if (getrlimit(RLIMIT_MEMLOCK, &cur_limit) != 0 ||
		    cur_limit.rlim_cur != min_limit.rlim_cur ||
		    cur_limit.rlim_max != min_limit.rlim_max) {
			int ret = setrlimit(RLIMIT_MEMLOCK, &min_limit);
			if (ret != 0) {
				log_error("failed to increase RLIMIT_MEMLOCK (%s)",
				          knot_strerror(errno));
				return KNOT_ESYSTEM;
			}
		}
	}
#endif

	size_t real_nifs = 0;
	size_t nifs = conf_val_count(&listen_val) + conf_val_count(&liquic_val) +
	              conf_val_count(&listls_val) + conf_val_count(&lisxdp_val);
	iface_t *newlist = calloc(nifs, sizeof(*newlist));
	if (newlist == NULL) {
		log_error("failed to allocate memory for network sockets");
		return KNOT_ENOMEM;
	}

	/* Normal UDP and TCP sockets. */
	unsigned size_udp = s->handlers[IO_UDP].handler.unit->size;
	unsigned size_tcp = s->handlers[IO_TCP].handler.unit->size;
	bool tcp_reuseport = conf->cache.srv_tcp_reuseport;
	bool socket_affinity = conf->cache.srv_socket_affinity;
	char *rundir = conf_abs_path(&rundir_val, NULL);
	while (listen_val.code == KNOT_EOK) {
		const char *dev = NULL;
		struct sockaddr_storage addr = conf_addr(&listen_val, rundir, &dev);
		char addr_str[SOCKADDR_STRLEN] = { 0 };
		sockaddr_dev_tostr(addr_str, sizeof(addr_str), &addr, dev);
		log_info("binding to interface %s", addr_str);

		iface_t *new_if = server_init_iface(&addr, false, size_udp, size_tcp,
		                                    tcp_reuseport, socket_affinity, dev);
		if (new_if == NULL) {
			server_deinit_iface_list(newlist, nifs);
			free(rundir);
			return KNOT_ERROR;
		}
		memcpy(&newlist[real_nifs++], new_if, sizeof(*newlist));
		free(new_if);

		conf_val_next(&listen_val);
	}
	while (liquic_val.code == KNOT_EOK) {
		const char *dev = NULL;
		struct sockaddr_storage addr = conf_addr(&liquic_val, rundir, &dev);
		char addr_str[SOCKADDR_STRLEN] = { 0 };
		sockaddr_dev_tostr(addr_str, sizeof(addr_str), &addr, dev);
		log_info("binding to QUIC interface %s", addr_str);

		iface_t *new_if = server_init_iface(&addr, true, size_udp, 0,
		                                    false, socket_affinity, dev);
		if (new_if == NULL) {
			server_deinit_iface_list(newlist, nifs);
			free(rundir);
			return KNOT_ERROR;
		}
		new_if->tls = true;
		memcpy(&newlist[real_nifs++], new_if, sizeof(*newlist));
		free(new_if);

		conf_val_next(&liquic_val);
	}
	while (listls_val.code == KNOT_EOK) {
		const char *dev = NULL;
		struct sockaddr_storage addr = conf_addr(&listls_val, rundir, &dev);
		char addr_str[SOCKADDR_STRLEN] = { 0 };
		sockaddr_dev_tostr(addr_str, sizeof(addr_str), &addr, dev);
		log_info("binding to TLS interface %s", addr_str);

		iface_t *new_if = server_init_iface(&addr, true, 0, size_tcp,
		                                    tcp_reuseport, socket_affinity, dev);
		if (new_if == NULL) {
			server_deinit_iface_list(newlist, nifs);
			free(rundir);
			return KNOT_ERROR;
		}
		new_if->tls = true;
		memcpy(&newlist[real_nifs++], new_if, sizeof(*newlist));
		free(new_if);

		conf_val_next(&listls_val);
	}
	free(rundir);

	/* XDP sockets. */
#ifdef ENABLE_XDP
	knot_xdp_config_t xdp_config = {
		.ring_size = conf->cache.xdp_ring_size,
		.busy_poll_budget = conf->cache.xdp_busypoll_budget,
		.busy_poll_timeout = conf->cache.xdp_busypoll_timeout,
		.force_copy = !conf->cache.xdp_zero_copy,
	};
	unsigned dt_thread_id = 0;
	while (lisxdp_val.code == KNOT_EOK) {
		struct sockaddr_storage addr = conf_addr(&lisxdp_val, NULL, NULL);
		char addr_str[SOCKADDR_STRLEN] = { 0 };
		sockaddr_tostr(addr_str, sizeof(addr_str), &addr);
		log_info("binding to XDP interface %s", addr_str);

		iface_t *new_if = server_init_xdp_iface(&addr, conf->cache.xdp_route_check,
		                                        conf->cache.xdp_udp, conf->cache.xdp_tcp,
		                                        conf->cache.xdp_quic, &dt_thread_id,
		                                        &xdp_config);
		if (new_if == NULL) {
			server_deinit_iface_list(newlist, nifs);
			return KNOT_ERROR;
		}
		memcpy(&newlist[real_nifs++], new_if, sizeof(*newlist));
		free(new_if);

		conf_val_next(&lisxdp_val);
	}
#endif

	assert(real_nifs <= nifs);
	nifs = real_nifs;

	/* QUIC credentials initialization. */
	s->quic_active = conf->cache.xdp_quic > 0 || convent_quic > 0 || quic_rmt_count(conf, C_QUIC) > 0;
	s->tls_active = convent_tls > 0 || quic_rmt_count(conf, C_TLS) > 0;
	if (s->quic_active || s->tls_active) {
		if (init_creds(conf, s) != KNOT_EOK) {
			server_deinit_iface_list(newlist, nifs);
			return KNOT_ERROR;
		}
	}

	/* Publish new list. */
	s->ifaces = newlist;
	s->n_ifaces = nifs;

	/* Assign thread identifiers unique per all handlers. */
	unsigned thread_count = 0;
	for (unsigned proto = IO_UDP; proto <= IO_XDP; ++proto) {
		dt_unit_t *tu = s->handlers[proto].handler.unit;
		for (unsigned i = 0; tu != NULL && i < tu->size; ++i) {
			s->handlers[proto].handler.thread_id[i] = thread_count++;
		}
	}

	return KNOT_EOK;
}

void server_cancel_control_waits(server_t *server)
{
	pthread_mutex_lock(&server->ctl_notify_lock);
	server->ctl_notify_closed = true;
	pthread_cond_broadcast(&server->ctl_notify_cond);
	pthread_mutex_unlock(&server->ctl_notify_lock);

	pthread_mutex_lock(&server->validation_lock);
	server->validations_closed = true;
	ptrnode_t *waiter;
	WALK_LIST(waiter, server->validations) {
		knot_sem_post(waiter->d);
	}
	pthread_mutex_unlock(&server->validation_lock);
}

#ifdef ENABLE_REDIS
#include "contrib/openbsd/strlcpy.h"
#include "contrib/strtonum.h"
#include "redis/knot.h"
#include "knot/common/hiredis.h"

#define RDB_TIMESTAMP_SIZE 42 // 2x uint64_t as string (2x20) + dash separator + zero byte.

static void rdb_process_event(redisReply *reply, knot_zonedb_t *zone_db,
                              char since[static RDB_TIMESTAMP_SIZE])
{
	redisReply *timestamp = reply->element[0];
	redisReply *data = reply->element[1];
	if (data->type != REDIS_REPLY_ARRAY ||
	    data->elements % 2 != 0 ||
	    timestamp->len > RDB_TIMESTAMP_SIZE) {
		goto failed;
	}
	strlcpy(since, timestamp->str, RDB_TIMESTAMP_SIZE);

	uint8_t type = 0;
	uint8_t instance = 0;
	uint32_t serial = 0;
	const knot_dname_t *origin = NULL;

	for (int idx = 0; idx < data->elements; ++idx) {
		redisReply *key = data->element[idx++];
		redisReply *val = data->element[idx];
		if (key->type != REDIS_REPLY_STRING) {
			goto failed;
		}
		if (strcmp(key->str, RDB_EVENT_ARG_EVENT) == 0) {
			if (str_to_u8(val->str, &type) != KNOT_EOK) {
				goto failed;
			}
		} else if (strcmp(key->str, RDB_EVENT_ARG_ORIGIN) == 0) {
			origin = (const knot_dname_t *)val->str;
		} else if (strcmp(key->str, RDB_EVENT_ARG_INSTANCE) == 0) {
			if (str_to_u8(val->str, &instance) != KNOT_EOK) {
				goto failed;
			}
		} else if (strcmp(key->str, RDB_EVENT_ARG_SERIAL) == 0) {
			if (str_to_u32(val->str, &serial) != KNOT_EOK) {
				goto failed;
			}
		}
	}

	if (type == 0 || origin == NULL || instance == 0) {
		goto failed;
	}

	uint8_t db_instance = 0;
	bool db_enabled = conf_zone_rdb_enabled(conf(), origin, true, &db_instance);
	if (!db_enabled || db_instance != instance) {
		return;
	}
	zone_t *zone = knot_zonedb_find(zone_db, origin);
	if (zone == NULL) {
		return;
	}

	switch (type) {
	case RDB_EVENT_ZONE:
		zone_set_flag(zone, ZONE_RDB_RELOAD);
		// FALLTHROUGH
	case RDB_EVENT_UPD:
		log_zone_debug(zone->name, "rdb, event %s %s, serial %u",
		               since, (type == RDB_EVENT_ZONE ? "zone" : "update"), serial);
		zone_schedule_update(conf(), zone, ZONE_EVENT_LOAD, 0);
		break;
	default:
		break;
	}

	return;
failed:
	log_error("rdb, invalid event parameters");
}

static void rdb_process_events(redisReply *reply, knot_zonedb_t *zone_db,
                               char since[static RDB_TIMESTAMP_SIZE])
{
	if (reply->type != REDIS_REPLY_ARRAY) {
		log_error("rdb, unexpected response");
		return;
	}

	for (int idx = 0; idx < reply->elements; ++idx) {
		if (reply->element[idx]->type != REDIS_REPLY_ARRAY) {
			log_error("rdb, unexpected response");
			continue;
		}
		redisReply *events = reply->element[idx]->element[1];
		for (int event_idx = 0; event_idx < events->elements; ++event_idx) {
			rdb_process_event(events->element[event_idx], zone_db, since);
		}
	}
}

static int rdb_listener_run(struct dthread *thread)
{
	server_t *s = thread->data;

	s->rdb_ctx = NULL;

	const uint64_t prop_delay = 60; // Maximum considered propagation delay to all replicas.
	char since[RDB_TIMESTAMP_SIZE] = "$";
	(void)snprintf(since, sizeof(since), "%"PRIu64"-0", (knot_time() - prop_delay) * 1000);

	while (thread->state & ThreadActive) {
		if (s->rdb_ctx == NULL) {
			s->rdb_ctx = rdb_connect(conf(), false, " events");
			if (s->rdb_ctx == NULL) {
				log_error("rdb, failed to connect events");
				sleep(2);
				continue;
			} else if (!rdb_compatible(s->rdb_ctx)) {
				log_error("rdb, incompatible CPU endianness");
				break;
			}
		}

		// Note the timeout should be lower than the TLS timeout (see hiredis_attach_gnutls())
		redisReply *reply = redisCommand(s->rdb_ctx, "XREAD BLOCK %d STREAMS %b %s",
		                                 4000, RDB_KEY_EVENT, RDB_KEY_LEN, since);
		if (reply == NULL) {
			if (dt_is_cancelled(thread)) {
				break;
			}
			if (s->rdb_ctx != NULL && s->rdb_ctx->err != REDIS_OK) {
				log_error("rdb, failed to read events (%s)", s->rdb_ctx->errstr);
			}
			rdb_disconnect(s->rdb_ctx, false);
			s->rdb_ctx = NULL;
			sleep(1);
			continue;
		}
		if (reply->type == REDIS_REPLY_NIL) {
			freeReplyObject(reply);
			continue;
		}

		knot_zonedb_t *zone_db = s->zone_db;
		if (zone_db != NULL) {
			rdb_process_events(reply, zone_db, since);
		}
		freeReplyObject(reply);
	}

	rdb_disconnect(s->rdb_ctx, false);
	s->rdb_ctx = NULL;

	return KNOT_EOK;
}
#endif // ENABLE_REDIS

static void duration_to_str(char res[64], struct timespec *beg)
{
        struct timespec end = time_now();
        double duration = time_diff_ms(beg, &end) / 1000.0;
        if (duration >= 1.0) {
                snprintf(res, 64, " in %0.2f seconds", duration);
	}
}

int server_sync_timers(server_t *server)
{
	knot_zonedb_t *zones = rcu_dereference(server->zone_db);
	if (zones == NULL) {
		return KNOT_EOK;
	}
	bool force = ATOMIC_XCHG(server->timerdb_resync, false);
	int ret = zone_timers_write_all(&server->timerdb, zones, force);
	if (ret != KNOT_EOK) {
		// Even an ordinary batch may have cleared dirty flags before aborting.
		ATOMIC_SET(server->timerdb_resync, true);
	}
	return ret;
}

static int timer_db_do_sync(struct dthread *thread)
{
	server_t *s = thread->data;

	// Don't lose a reconfigure/stop signal between reading the interval and
	// going to sleep. dthreads unblocks SIGALRM; pselect restores that mask
	// atomically for the wait, not while a timer transaction is open.
	sigset_t alarm, wait_mask;
	sigemptyset(&alarm);
	sigaddset(&alarm, SIGALRM);
	pthread_sigmask(SIG_BLOCK, &alarm, &wait_mask);

	knot_millis_t last_sync = 0;
	while (!dt_is_cancelled(thread)) {
		rcu_read_lock();
		int32_t interval = conf()->cache.db_timer_db_sync;
		rcu_read_unlock();
		if (interval <= 0) {
			break;
		}
		// Keep the cadence relative to the last pass. An unrelated reload
		// neither forces a write nor starts the interval over.
		knot_millis_t due = last_sync + (knot_millis_t)interval * 1000;
		knot_millis_t now = knot_millis_now();
		if (last_sync != 0 && now < due) {
			struct timespec delay = knot_millis_to_timespec(due - now);
			if (pselect(0, NULL, NULL, NULL, &delay, &wait_mask) < 0 && errno != EINTR) {
				log_error("failed to wait for timer DB sync (%s)", knot_strerror(knot_map_errno()));
				sleep(1);
			}
			continue;
		}

		struct timespec beg = time_now();
		rcu_read_lock();
		int ret = server_sync_timers(s);
		rcu_read_unlock();
		char dur_str[64] = "";
		duration_to_str(dur_str, &beg);
		if (ret == KNOT_EOK) {
			log_info("updated persistent timer DB%s", dur_str);
		} else {
			log_error("failed to update persistent timer DB%s (%s)", dur_str, knot_strerror(ret));
		}

		last_sync = knot_millis_now();
	}

	pthread_sigmask(SIG_SETMASK, &wait_mask, NULL);
	return KNOT_EOK;
}

int server_init(server_t *server, int bg_workers)
{
	if (server == NULL) {
		return KNOT_EINVAL;
	}

	memset(server, 0, sizeof(server_t));

	int ret = conf_pin_notify(conf());
	if (ret != KNOT_EOK) {
		return ret;
	}

	stats_server_walk(STATS_SERVER_INIT);

	if (evsched_init(&server->sched, server) != KNOT_EOK) {
		return KNOT_ENOMEM;
	}

	server->workers = worker_pool_create(bg_workers);
	server->notify_workers = worker_pool_create(bg_workers);
	if (server->workers == NULL || server->notify_workers == NULL) {
		worker_pool_destroy(server->notify_workers);
		worker_pool_destroy(server->workers);
		evsched_deinit(&server->sched);
		return KNOT_ENOMEM;
	}

#ifdef ENABLE_REDIS
	conf_val_t rdb = conf_db_param(conf(), C_ZONE_DB_LISTEN);
	if (rdb.code == KNOT_EOK) {
		server->rdb_events = dt_create(1, rdb_listener_run, NULL, server);
		if (server->rdb_events == NULL) {
			worker_pool_destroy(server->notify_workers);
			worker_pool_destroy(server->workers);
			evsched_deinit(&server->sched);
			return KNOT_ENOMEM;
		}
	}
#endif // ENABLE_REDIS

	ret = catalog_update_init(&server->catalog_upd);
	if (ret != KNOT_EOK) {
		dt_delete(&server->rdb_events);
		worker_pool_destroy(server->notify_workers);
		worker_pool_destroy(server->workers);
		evsched_deinit(&server->sched);
		return ret;
	}
	ATOMIC_INIT(server->catalog_upd_signal, false);
	ATOMIC_INIT(server->timerdb_resync, false);

	knot_spin_init(&server->trash_gc.lock);
	pthread_rwlock_init(&server->ctl_lock, NULL);
	pthread_rwlock_init(&server->ctl_reload_lock, NULL);
	pthread_rwlock_init(&server->ctl_zonedb_lock, NULL);
	pthread_rwlock_init(&server->ctl_worker_lock, NULL);
	pthread_mutex_init(&server->ctl_notify_lock, NULL);
	pthread_cond_init(&server->ctl_notify_cond, NULL);

	pthread_mutex_init(&server->validation_lock, NULL);
	init_list(&server->validations);
	zone_backups_init(&server->backup_ctxs);

	char *catalog_dir = conf_db(conf(), C_CATALOG_DB);
	conf_val_t catalog_size = conf_db_param(conf(), C_CATALOG_DB_MAX_SIZE);
	catalog_init(&server->catalog, catalog_dir, conf_int(&catalog_size));
	free(catalog_dir);
	conf()->catalog = &server->catalog;

	char *journal_dir = conf_db(conf(), C_JOURNAL_DB);
	conf_val_t journal_size = conf_db_param(conf(), C_JOURNAL_DB_MAX_SIZE);
	conf_val_t journal_mode = conf_db_param(conf(), C_JOURNAL_DB_MODE);
	knot_lmdb_init(&server->journaldb, journal_dir, conf_int(&journal_size), journal_env_flags(conf_opt(&journal_mode), false), NULL);
	free(journal_dir);

	kasp_db_ensure_init(&server->kaspdb, conf());

	char *timer_dir = conf_db(conf(), C_TIMER_DB);
	conf_val_t timer_size = conf_db_param(conf(), C_TIMER_DB_MAX_SIZE);
	knot_lmdb_init(&server->timerdb, timer_dir, conf_int(&timer_size), 0, NULL);
	free(timer_dir);

	return KNOT_EOK;
}

void server_deinit(server_t *server)
{
	if (server == NULL) {
		return;
	}

	stats_server_walk(STATS_SERVER_DEINIT);

	zone_backups_deinit(&server->backup_ctxs);

	// A failed sync may still owe clean snapshots, even in immediate mode.
	int32_t sync = conf()->cache.db_timer_db_sync;
	bool should_sync = sync == TIMER_DB_SYNC_SHUTDOWN || sync > 0 ||
	                   (sync == TIMER_DB_SYNC_IMMEDIATE && ATOMIC_GET(server->timerdb_resync));
	if (should_sync && server->zone_db != NULL) {
		struct timespec beg = time_now();
		int ret = server_sync_timers(server);
		char dur_str[64] = "";
		duration_to_str(dur_str, &beg);
		if (ret != KNOT_EOK) {
			log_error("failed to update persistent timer DB%s (%s)",
			          dur_str, knot_strerror(ret));
		} else {
			log_info("updated persistent timer DB%s", dur_str);
		}
	}

	/* Free remaining interfaces. */
	server_deinit_iface_list(server->ifaces, server->n_ifaces);

	/* Free eventual timer DB syncing thread. */
	dt_delete(&server->timerdb_sync);

	/* Free optional zone DB event thread. */
	dt_delete(&server->rdb_events);

	/* Free zone database. */
	knot_zonedb_deep_free(&server->zone_db, true);

	/* Free threads and event handlers. */
	worker_pool_destroy(server->notify_workers);
	worker_pool_destroy(server->workers);

	/* Free remaining events. */
	evsched_deinit(&server->sched);

	/* Deinit locks. */
	knot_spin_destroy(&server->trash_gc.lock);
	pthread_rwlock_destroy(&server->ctl_lock);
	pthread_rwlock_destroy(&server->ctl_reload_lock);
	pthread_rwlock_destroy(&server->ctl_zonedb_lock);
	pthread_rwlock_destroy(&server->ctl_worker_lock);
	pthread_cond_destroy(&server->ctl_notify_cond);
	pthread_mutex_destroy(&server->ctl_notify_lock);
	pthread_mutex_destroy(&server->validation_lock);

	/* Free catalog zone context. */
	catalog_update_clear(&server->catalog_upd);
	catalog_update_deinit(&server->catalog_upd);
	catalog_deinit(&server->catalog);
	ATOMIC_DEINIT(server->catalog_upd_signal);
	ATOMIC_DEINIT(server->timerdb_resync);

	/* Close persistent timers DB. */
	knot_lmdb_deinit(&server->timerdb);

	/* Close kasp_db. */
	knot_lmdb_deinit(&server->kaspdb);

	/* Close journal database if open. */
	knot_lmdb_deinit(&server->journaldb);

	/* Close and deinit connection pool. */
	conn_pool_deinit(global_conn_pool);
	global_conn_pool = NULL;
	conn_pool_deinit(global_sessticket_pool);
	global_sessticket_pool = NULL;
	conn_pool_deinit(global_redis_pool);
	global_redis_pool = NULL;
	knot_unreachables_deinit(&global_unreachables);

	knot_creds_free(server->quic_creds);
}

static int server_init_handler(server_t *server, int index, int thread_count,
                               runnable_t runnable, runnable_t destructor)
{
	/* Initialize */
	iohandler_t *h = &server->handlers[index].handler;
	memset(h, 0, sizeof(iohandler_t));
	h->server = server;
	h->unit = dt_create(thread_count, runnable, destructor, h);
	if (h->unit == NULL) {
		return KNOT_ENOMEM;
	}

	h->thread_state = calloc(thread_count, sizeof(unsigned));
	if (h->thread_state == NULL) {
		dt_delete(&h->unit);
		return KNOT_ENOMEM;
	}

	h->thread_id = calloc(thread_count, sizeof(unsigned));
	if (h->thread_id == NULL) {
		free(h->thread_state);
		dt_delete(&h->unit);
		return KNOT_ENOMEM;
	}

	return KNOT_EOK;
}

static void server_free_handler(iohandler_t *h)
{
	if (h == NULL || h->server == NULL) {
		return;
	}

	/* Wait for threads to finish */
	dt_stop(h->unit);
	dt_join(h->unit);

	/* Destroy worker context. */
	dt_delete(&h->unit);
	free(h->thread_state);
	free(h->thread_id);
}

int server_start_answering(server_t *server)
{
	if (server == NULL) {
		return KNOT_EINVAL;
	}

	assert(server->state & ServerRunning);
	if (server->state & ServerAnswering) {
		return KNOT_EOK;
	}

	log_info("server started answering");
	server->state |= ServerAnswering;
	for (int proto = IO_UDP; proto <= IO_XDP; ++proto) {
		if (server->handlers[proto].size > 0) {
			int ret = dt_start(server->handlers[proto].handler.unit);
			if (ret != KNOT_EOK) {
				return ret;
			}
		}
	}

	knot_zonedb_foreach(server->zone_db, zone_events_start_answering);
	pthread_mutex_lock(&server->ctl_notify_lock);
	server->ctl_notify_ready = true;
	pthread_cond_broadcast(&server->ctl_notify_cond);
	pthread_mutex_unlock(&server->ctl_notify_lock);

	return KNOT_EOK;
}

int server_start(server_t *server, bool answering)
{
	if (server == NULL) {
		return KNOT_EINVAL;
	}

	/* Start workers. */
	int ret = worker_pool_start(server->workers);
	if (ret == KNOT_EOK) {
		ret = worker_pool_start(server->notify_workers);
	}
	if (ret != KNOT_EOK) {
		worker_pool_stop(server->workers);
		worker_pool_stop(server->notify_workers);
		return ret;
	}

	/* Start timer DB syncing thread. NOTE ignoring return code including KNOT_EINVAL when disabled (NULL). */
	dt_start(server->timerdb_sync);

	/* Start zone DB event loop. */
	dt_start(server->rdb_events);

	/* Start evsched handler. */
	evsched_start(&server->sched);

	server->state |= ServerRunning;

	/* Start I/O handlers. */
	if (answering) {
		return server_start_answering(server);
	}

	return KNOT_EOK;
}

void server_wait(server_t *server)
{
	if (server == NULL) {
		return;
	}

	assert(!(server->state & ServerRunning));
	evsched_join(&server->sched);
	worker_pool_join(server->workers);
	worker_pool_join(server->notify_workers);
	// No more dispatch. Drop the queue nodes once, before individual zones
	// try to unassign their tasks during destruction.
	worker_pool_clear(server->workers);
	worker_pool_clear(server->notify_workers);
	if (server->zone_db != NULL) {
		knot_zonedb_foreach(server->zone_db, zone_notify_sync);
	}

	for (int proto = IO_UDP; proto <= IO_XDP; ++proto) {
		if (server->handlers[proto].size > 0) {
			server_free_handler(&server->handlers[proto].handler);
		}
	}

	server->state &= ~ServerAnswering;
}

static int reload_conf(conf_t *new_conf, const char *filename)
{
	yp_schema_purge_dynamic(new_conf->schema);

	/* Re-load common modules. */
	int ret = conf_mod_load_common(new_conf);
	if (ret != KNOT_EOK) {
		return ret;
	}

	/* Re-import config file if specified. */
	if (filename != NULL) {
		log_info("reloading configuration file '%s'", filename);

		/* Import the configuration file. */
		ret = conf_import(new_conf, filename, IMPORT_FILE);
		if (ret != KNOT_EOK) {
			log_error("failed to load configuration file (%s)",
			          knot_strerror(ret));
			return ret;
		}
	} else {
		log_info("reloading configuration database '%s'",
		         knot_db_lmdb_get_path(new_conf->db));

		/* Re-load extra modules. */
		for (conf_iter_t iter = conf_iter(new_conf, C_MODULE);
		     iter.code == KNOT_EOK; conf_iter_next(new_conf, &iter)) {
			conf_val_t id = conf_iter_id(new_conf, &iter);
			conf_val_t file = conf_id_get(new_conf, C_MODULE, C_FILE, &id);
			ret = conf_mod_load_extra(new_conf, conf_str(&id), conf_str(&file),
			                          MOD_EXPLICIT);
			if (ret != KNOT_EOK) {
				conf_iter_finish(new_conf, &iter);
				return ret;
			}
		}
	}

	conf_mod_load_purge(new_conf, false);

	// Migrate from old schema.
	ret = conf_migrate(new_conf);
	if (ret != KNOT_EOK) {
		log_error("failed to migrate configuration (%s)", knot_strerror(ret));
	}

	return KNOT_EOK;
}

static bool addr_iface_match(struct sockaddr_storage *addr, const char *dev, iface_t *iface)
{
	return sockaddr_cmp(addr, &iface->addr, false) == 0 &&
	       ((dev == NULL && iface->dev == NULL) ||
	        (dev != NULL && iface->dev != NULL && strcmp(dev, iface->dev) == 0));
}

/*! \brief Check if parameter listen(-xdp,-quic) has been changed since knotd started. */
static bool listen_changed(conf_t *conf, server_t *server)
{
	assert(server->ifaces);

	conf_val_t listen_val = conf_get(conf, C_SRV, C_LISTEN);
	conf_val_t liquic_val = conf_get(conf, C_SRV, C_LISTEN_QUIC);
	conf_val_t listls_val = conf_get(conf, C_SRV, C_LISTEN_TLS);
	conf_val_t lisxdp_val = conf_get(conf, C_XDP, C_LISTEN);
	size_t new_count = conf_val_count(&listen_val) + conf_val_count(&liquic_val) +
	                   conf_val_count(&listls_val) + conf_val_count(&lisxdp_val);
	size_t old_count = server->n_ifaces;
	if (new_count != old_count) {
		return true;
	}

	conf_val_t rundir_val = conf_get(conf, C_SRV, C_RUNDIR);
	char *rundir = conf_abs_path(&rundir_val, NULL);
	size_t matches = 0;

	/* Find matching interfaces. */
	while (listen_val.code == KNOT_EOK) {
		const char *dev = NULL;
		struct sockaddr_storage addr = conf_addr(&listen_val, rundir, &dev);
		bool found = false;
		for (size_t i = 0; i < server->n_ifaces; i++) {
			iface_t *iface = &server->ifaces[i];
			if (addr_iface_match(&addr, dev, iface) &&
			    !iface->tls && iface->fd_xdp_count == 0) {
				matches++;
				found = true;
				break;
			}
		}
		if (!found) {
			break;
		}
		conf_val_next(&listen_val);
	}
	while (liquic_val.code == KNOT_EOK) {
		const char *dev = NULL;
		struct sockaddr_storage addr = conf_addr(&liquic_val, rundir, &dev);
		bool found = false;
		for (size_t i = 0; i < server->n_ifaces; i++) {
			iface_t *iface = &server->ifaces[i];
			if (addr_iface_match(&addr, dev, iface) &&
			    iface->tls && iface->fd_udp_count > 0) {
				matches++;
				found = true;
				break;
			}
		}
		if (!found) {
			break;
		}
		conf_val_next(&liquic_val);
	}
	while (listls_val.code == KNOT_EOK) {
		const char *dev = NULL;
		struct sockaddr_storage addr = conf_addr(&listls_val, rundir, &dev);
		bool found = false;
		for (size_t i = 0; i < server->n_ifaces; i++) {
			iface_t *iface = &server->ifaces[i];
			if (addr_iface_match(&addr, dev, iface) &&
			    iface->tls && iface->fd_tcp_count > 0) {
				matches++;
				found = true;
				break;
			}
		}
		if (!found) {
			break;
		}
		conf_val_next(&listls_val);
	}
	free(rundir);

	while (lisxdp_val.code == KNOT_EOK) {
		struct sockaddr_storage addr = conf_addr(&lisxdp_val, NULL, NULL);
		bool found = false;
		for (size_t i = 0; i < server->n_ifaces; i++) {
			iface_t *iface = &server->ifaces[i];
			if (sockaddr_cmp(&addr, &iface->addr, false) == 0 &&
			    iface->fd_xdp_count > 0) {
				matches++;
				found = true;
				break;
			}
		}
		if (!found) {
			break;
		}
		conf_val_next(&lisxdp_val);
	}

	return matches != old_count;
}

/*! \brief Log warnings if config change requires a restart. */
static void warn_server_reconfigure(conf_t *conf, server_t *server)
{
	const char *msg = "changes of %s require restart to take effect";

	static bool warn_tcp_reuseport = true;
	static bool warn_socket_affinity = true;
	static bool warn_udp = true;
	static bool warn_tcp = true;
	static bool warn_bg = true;
	static bool warn_listen = true;
	static bool warn_xdp_udp = true;
	static bool warn_xdp_tcp = true;
	static bool warn_xdp_quic = true;
	static bool warn_route_check = true;
	static bool warn_zero_copy = true;
	static bool warn_ring_size = true;
	static bool warn_busypoll_budget = true;
	static bool warn_busypoll_timeout = true;
	static bool warn_rmt_pool_limit = true;

	if (warn_tcp_reuseport && conf->cache.srv_tcp_reuseport != conf_get_bool(conf, C_SRV, C_TCP_REUSEPORT)) {
		log_warning(msg, &C_TCP_REUSEPORT[1]);
		warn_tcp_reuseport = false;
	}

	if (warn_socket_affinity && conf->cache.srv_socket_affinity != conf_get_bool(conf, C_SRV, C_SOCKET_AFFINITY)) {
		log_warning(msg, &C_SOCKET_AFFINITY[1]);
		warn_socket_affinity = false;
	}

	if (warn_udp && server->handlers[IO_UDP].size != conf_udp_threads(conf)) {
		log_warning(msg, &C_UDP_WORKERS[1]);
		warn_udp = false;
	}

	if (warn_tcp && server->handlers[IO_TCP].size != conf_tcp_threads(conf)) {
		log_warning(msg, &C_TCP_WORKERS[1]);
		warn_tcp = false;
	}

	if (warn_bg && conf->cache.srv_bg_threads != conf_bg_threads(conf)) {
		log_warning(msg, &C_BG_WORKERS[1]);
		warn_bg = false;
	}

	if (warn_listen && server->ifaces != NULL && listen_changed(conf, server)) {
		log_warning(msg, "listen(-xdp,-quic,-tls)");
		warn_listen = false;
	}

	if (warn_xdp_udp && conf->cache.xdp_udp != conf_get_bool(conf, C_XDP, C_UDP)) {
		log_warning(msg, &C_UDP[1]);
		warn_xdp_udp = false;
	}

	if (warn_xdp_tcp && conf->cache.xdp_tcp != conf_get_bool(conf, C_XDP, C_TCP)) {
		log_warning(msg, &C_TCP[1]);
		warn_xdp_tcp = false;
	}

	if (warn_xdp_quic && (bool)conf->cache.xdp_quic != conf_get_bool(conf, C_XDP, C_QUIC)) {
		log_warning(msg, &C_QUIC[1]);
		warn_xdp_quic = false;
	}

	if (warn_xdp_quic && conf->cache.xdp_quic > 0 &&
	    conf->cache.xdp_quic != conf_get_int(conf, C_XDP, C_QUIC_PORT)) {
		log_warning(msg, &C_QUIC_PORT[1]);
		warn_xdp_quic = false;
	}

	if (warn_route_check && conf->cache.xdp_route_check != conf_get_bool(conf, C_XDP, C_ROUTE_CHECK)) {
		log_warning(msg, &C_ROUTE_CHECK[1]);
		warn_route_check = false;
	}

	if (warn_zero_copy && conf->cache.xdp_zero_copy != conf_get_bool(conf, C_XDP, C_ZERO_COPY)) {
		log_warning(msg, &C_ZERO_COPY[1]);
		warn_zero_copy = false;
	}

	if (warn_ring_size && conf->cache.xdp_ring_size != conf_get_int(conf, C_XDP, C_RING_SIZE)) {
		log_warning(msg, &C_RING_SIZE[1]);
		warn_ring_size = false;
	}

	if (warn_busypoll_budget && conf->cache.xdp_busypoll_budget != conf_get_int(conf, C_XDP, C_BUSYPOLL_BUDGET)) {
		log_warning(msg, &C_BUSYPOLL_BUDGET[1]);
		warn_busypoll_budget = false;
	}

	if (warn_busypoll_timeout && conf->cache.xdp_busypoll_timeout != conf_get_int(conf, C_XDP, C_BUSYPOLL_TIMEOUT)) {
		log_warning(msg, &C_BUSYPOLL_TIMEOUT[1]);
		warn_busypoll_timeout = false;
	}

	if (warn_rmt_pool_limit && global_conn_pool != NULL &&
	    global_conn_pool->capacity != conf_get_int(conf, C_SRV, C_RMT_POOL_LIMIT)) {
		log_warning(msg, &C_RMT_POOL_LIMIT[1]);
		warn_rmt_pool_limit = false;
	}
}

struct notify_publication {
	conf_t *conf;
	conf_t *previous;
	knot_zonedb_t *db;
};

static int notify_catalog_member(const knot_dname_t *member, _unused_ const knot_dname_t *owner,
                                 const knot_dname_t *catz, _unused_ const char *group, void *ctx)
{
	const struct notify_publication *pub = ctx;
	if (trie_get_try(pub->conf->io.zones, catz, knot_dname_size(catz)) != NULL) {
		zone_t *zone = knot_zonedb_find(pub->db, member);
		if (zone != NULL) {
			zone_notify_configured(zone, pub->conf, pub->previous);
		}
	}
	return KNOT_EOK;
}

static int notify_configured_zone(trie_val_t *val, void *ctx)
{
	const struct notify_publication *pub = ctx;
	zone_notify_configured(*val, pub->conf, pub->previous);
	return KNOT_EOK;
}

// Notify owners of a configuration publication, before any drain. The flags
// scope the walk, not the decision about receipts or inherited timers.
static void update_notify_config(conf_t *conf, conf_t *previous, knot_zonedb_t *db, bool full)
{
	if (db == NULL) {
		return;
	}
	struct notify_publication pub = { conf, previous, db };
	if (full || (conf->io.flags & (CONF_IO_FNOTIFY_ZONES | CONF_IO_FDIFF_ZONES | CONF_IO_FRLD_ZONES))) {
		trie_apply(db->trie, notify_configured_zone, &pub);
	} else if (conf->io.zones != NULL) {
		bool catalog = false;
		trie_it_t *changed = trie_it_begin(conf->io.zones);
		if (changed == NULL) {
			// Publication already happened. Reconcile conservatively without an iterator.
			trie_apply(db->trie, notify_configured_zone, &pub);
			return;
		}
		for (; !trie_it_finished(changed); trie_it_next(changed)) {
			zone_t *zone = knot_zonedb_find(db, trie_it_key(changed, NULL));
			if (zone != NULL) {
				zone_notify_configured(zone, conf, previous);
				catalog |= zone->is_catalog_flag;
			}
		}
		trie_it_free(changed);
		// Member template selection goes through the catalog, which can be the
		// only zone named in the commit. Walk membership once, before draining.
		if (catalog && conf->catalog != NULL && conf->catalog->ro_txn != NULL) {
			if (catalog_apply(conf->catalog, NULL, notify_catalog_member, &pub, false) != KNOT_EOK) {
				trie_apply(db->trie, notify_configured_zone, &pub);
			}
		}
	}
}

static int reconfigure(conf_t *conf, server_t *server, const char *timer_dir, bool sync_changed);

bool server_reload_drains_zones(reload_t mode, yp_flag_t flags)
{
	return mode == RELOAD_FULL || !(flags & CONF_IO_FACTIVE) || (flags & (CONF_IO_FRLD_ZONES | CONF_IO_FRLD_ZONE));
}

int server_reload(server_t *server, reload_t mode, bool unlock_drain)
{
	if (server == NULL) {
		return KNOT_EINVAL;
	}

	systemd_reloading_notify();

	/* Check for no edit mode. */
	if (conf()->io.txn != NULL) {
		log_warning("reload aborted due to active configuration transaction");
		systemd_ready_notify();
		return KNOT_TXN_EEXISTS;
	}

	conf_t *new_conf = NULL;
	int ret = conf_clone(&new_conf);
	if (ret != KNOT_EOK) {
		log_error("failed to initialize configuration (%s)",
		          knot_strerror(ret));
		goto failed;
	}

	yp_flag_t flags = conf()->io.flags;
	bool full = mode == RELOAD_FULL || !(flags & CONF_IO_FACTIVE);
	bool reuse_modules = !full && !(flags & CONF_IO_FRLD_MOD);

	/* Reload configuration and modules if full reload or a module change. */
	if (!reuse_modules) {
		// Even a full reconciliation of a control commit must read the
		// committed database, not re-import a possibly different file.
		ret = reload_conf(new_conf, mode == RELOAD_FULL ? conf()->filename : NULL);
		if (ret != KNOT_EOK) {
			goto failed;
		}
	}

	ret = conf_pin_notify(new_conf);
	if (ret != KNOT_EOK) {
		log_error("failed to pin configuration for NOTIFY (%s)", knot_strerror(ret));
		goto failed;
	}
	if (!reuse_modules) {
		ret = conf_activate_modules(new_conf, server, NULL, new_conf->query_modules,
		                            &new_conf->query_plan);
		if (ret != KNOT_EOK) {
			goto failed;
		}
		stats_server_walk(STATS_SERVER_RESET);
	}

	conf_update_flag_t upd_flags = CONF_UPD_FNOFREE;
	if (!full) {
		upd_flags |= CONF_UPD_FCONFIO;
	}
	if (reuse_modules) {
		upd_flags |= CONF_UPD_FMODULES;
	}

	bool reconfigure_server = full || (flags & CONF_IO_FRLD_SRV);
	char *timer_dir = reconfigure_server ? conf_db(new_conf, C_TIMER_DB) : NULL;
	if (reconfigure_server && timer_dir == NULL) {
		ret = KNOT_ENOMEM;
		goto failed;
	}

	// Bind the credentials actually installed (not their configured paths) to
	// the publication. A failed rotation leaves the old client snapshot in use.
	if (reconfigure_server && (server->quic_active || server->tls_active)) {
		ret = init_creds(new_conf, server);
		if (ret != KNOT_EOK) {
			log_error("failed to reconfigure server credentials (%s)", knot_strerror(ret));
		}
	}
	bool shared_policy = full || new_conf->notify_creds != conf()->notify_creds;

	// The old DB belongs to the old recipients. Stop snapshot writes before
	// any worker can see the new policy, not merely during the config walk.
	bool moving_timers = timer_dir != NULL && strcmp(timer_dir, server->timerdb.path) != 0;
	if (moving_timers) {
		zone_timers_set_snapshot_mode(&server->timerdb, TIMER_SNAPSHOTS_PAUSED);
	}

	/* Update to the new config. */
	conf_t *old_conf = conf_update(new_conf, upd_flags);

	/* Reload each component if full reload or a specific one if required. */
	if (full || (flags & CONF_IO_FRLD_LOG)) {
		log_reconfigure(conf());
	}
	// Reconcile before selecting a new timer DB: even its first snapshot must
	// reflect the published recipients, whether written by the move or a worker.
	if (shared_policy || (flags & (CONF_IO_FNOTIFY_ZONE | CONF_IO_FNOTIFY_ZONES |
	                               CONF_IO_FRLD_ZONE | CONF_IO_FRLD_ZONES))) {
		update_notify_config(conf(), old_conf, server->zone_db, shared_policy);
	}
	if (reconfigure_server) {
		bool sync_changed = old_conf->cache.db_timer_db_sync != conf()->cache.db_timer_db_sync;
		(void)reconfigure(conf(), server, timer_dir, sync_changed);
		free(timer_dir);
		warn_server_reconfigure(conf(), server);
		stats_reconfigure(conf(), server);
	}
	if (server_reload_drains_zones(mode, flags)) {
		server_update_zones(server, full ? RELOAD_FULL : mode,
		                    unlock_drain ? ZONE_RELOAD_UNLOCK_FULL : ZONE_RELOAD_SERIALIZED);
	}
	if (moving_timers) {
		zone_timers_set_snapshot_mode(&server->timerdb, TIMER_SNAPSHOTS_ALL);
	}

	/* Free old config needed for module unload in zone reload. */
	conf_free(old_conf);

	if (full) {
		log_info("configuration reloaded");
	} else {
		// Reset confio reload context.
		conf()->io.flags = YP_FNONE;
		if (conf()->io.zones != NULL) {
			trie_clear(conf()->io.zones);
		}
	}

	systemd_ready_notify();

	return KNOT_EOK;
failed:
	conf_free(new_conf);
	systemd_ready_notify();
	return ret;
}

void server_stop(server_t *server)
{
	if (server == NULL || !(server->state & ServerRunning)) {
		return;
	}

	log_info("stopping server");
	systemd_stopping_notify();

#ifdef ENABLE_REDIS
	/* Interrupt and stop XREAD BLOCK loop. */
	dt_stop(server->rdb_events);
	if (server->rdb_ctx != NULL) {
		shutdown(server->rdb_ctx->fd, SHUT_RDWR);
	}
	dt_join(server->rdb_events);
#endif // ENABLE_REDIS

	/* Stop scheduler. */
	evsched_stop(&server->sched);
	/* Mark the server is shutting down. */
	server->state |= ServerShutting;
	/* Stop timer DB syncing thread */
	dt_stop(server->timerdb_sync);
	dt_join(server->timerdb_sync);
	/* Interrupt background workers. */
	server_cancel_control_waits(server);
	worker_pool_stop(server->workers);
	worker_pool_stop(server->notify_workers);

	/* Clear 'running' flag. */
	server->state &= ~ServerRunning;
}

static int set_handler(server_t *server, int index, unsigned size, runnable_t run)
{
	/* Initialize I/O handlers. */
	int ret = server_init_handler(server, index, size, run, NULL);
	if (ret != KNOT_EOK) {
		return ret;
	}

	server->handlers[index].size = size;

	return KNOT_EOK;
}

static int configure_threads(conf_t *conf, server_t *server)
{
	int ret = set_handler(server, IO_UDP, conf->cache.srv_udp_threads, udp_master);
	if (ret != KNOT_EOK) {
		return ret;
	}

	if (conf->cache.srv_xdp_threads > 0) {
		ret = set_handler(server, IO_XDP, conf->cache.srv_xdp_threads, udp_master);
		if (ret != KNOT_EOK) {
			return ret;
		}
	}

	return set_handler(server, IO_TCP, conf->cache.srv_tcp_threads, tcp_master);
}

static int reconfigure_journal_db(conf_t *conf, server_t *server)
{
	char *journal_dir = conf_db(conf, C_JOURNAL_DB);
	conf_val_t journal_size = conf_db_param(conf, C_JOURNAL_DB_MAX_SIZE);
	conf_val_t journal_mode = conf_db_param(conf, C_JOURNAL_DB_MODE);
	int ret = knot_lmdb_reinit(&server->journaldb, journal_dir, conf_int(&journal_size),
	                           journal_env_flags(conf_opt(&journal_mode), false));
	if (ret != KNOT_EOK) {
		log_warning("ignored reconfiguration of journal DB (%s)", knot_strerror(ret));
	}
	free(journal_dir);

	return KNOT_EOK; // not "ret"
}

static int reconfigure_kasp_db(conf_t *conf, server_t *server)
{
	char *kasp_dir = conf_db(conf, C_KASP_DB);
	conf_val_t kasp_size = conf_db_param(conf, C_KASP_DB_MAX_SIZE);
	int ret = knot_lmdb_reinit(&server->kaspdb, kasp_dir, conf_int(&kasp_size), 0);
	if (ret != KNOT_EOK) {
		log_warning("ignored reconfiguration of KASP DB (%s)", knot_strerror(ret));
	}
	free(kasp_dir);

	return KNOT_EOK; // not "ret"
}

static int reconfigure_timer_db(conf_t *conf, server_t *server, const char *timer_dir, bool sync_changed)
{
	conf_val_t timer_size = conf_db_param(conf, C_TIMER_DB_MAX_SIZE);
	if (timer_dir == NULL) {
		return KNOT_ENOMEM;
	}
	bool periodic = conf->cache.db_timer_db_sync > 0;
	if (!periodic && server->timerdb_sync != NULL) {
		// A final batch using the old policy must not write the new destination.
		dt_stop(server->timerdb_sync);
		dt_join(server->timerdb_sync);
		dt_delete(&server->timerdb_sync);
	}
	bool moved = strcmp(server->timerdb.path, timer_dir) != 0;
	int ret = knot_lmdb_reconfigure(&server->timerdb, timer_dir, conf_int(&timer_size), 0);
	if (moved) {
		zone_timers_set_snapshot_mode(&server->timerdb, TIMER_SNAPSHOTS_CONFIGURED);
		ATOMIC_SET(server->timerdb_resync, true);
	}
	// Even if the destination failed to open, run the periodic writer so
	// its next pass can retry the pending copy without another reload.
	if (periodic && server->timerdb_sync == NULL) {
		server->timerdb_sync = dt_create(1, timer_db_do_sync, NULL, server);
		if (server->timerdb_sync == NULL) {
			return KNOT_ENOMEM;
		}
	}
	if (periodic && (server->state & ServerRunning)) {
		dthread_t *thread = server->timerdb_sync->threads[0];
		int start = (thread->state & ThreadActive) ? dt_signalize(thread, SIGALRM)
		                                          : dt_start(server->timerdb_sync);
		if (ret == KNOT_EOK) {
			ret = start;
		}
	}
	if (ret != KNOT_EOK) {
		return ret;
	}

	// A path change isn't a restore: carry the zones' published snapshots to
	// the new destination, at the configured sync point, not their private transactions.
	// Entering immediate is also a sync point for dirty snapshots left
	// by the previous mode, even when the destination did not move.
	if (conf->cache.db_timer_db_sync == TIMER_DB_SYNC_IMMEDIATE && (sync_changed || ATOMIC_GET(server->timerdb_resync))) {
		ret = server_sync_timers(server);
	}
	return ret;
}

static void free_sess_ticket(intptr_t ptr)
{
	if (ptr != CONN_POOL_FD_INVALID) {
		knot_tls_session_load(NULL, (void *)ptr);
	}
}

#ifdef ENABLE_REDIS
static void free_redis_conn(intptr_t ptr)
{
	if (ptr != CONN_POOL_FD_INVALID) {
		zone_redis_disconnect((void *)ptr, false);
	}
}

static bool invalid_redis_conn(intptr_t ptr)
{
	return ptr == CONN_POOL_FD_INVALID || rdb_disconnected((void *)ptr);
}

static uint64_t db_listen_hash(conf_val_t *val)
{
	SIPHASH_CTX ctx;
	SIPHASH_KEY key = { 0 };
	SipHash24_Init(&ctx, &key);
	SipHash24_Update(&ctx, val->blob, val->blob_len);
	return SipHash24_End(&ctx);
}
#endif // ENABLE_REDIS

static int reconfigure_remote_pool(conf_t *conf, server_t *server)
{
	conf_val_t val = conf_get(conf, C_SRV, C_RMT_POOL_LIMIT);
	size_t limit = conf_int(&val);
	val = conf_get(conf, C_SRV, C_RMT_POOL_TIMEOUT);
	knot_timediff_t timeout = conf_int(&val);
	if (global_conn_pool == NULL && limit > 0) {
		conn_pool_t *new_pool = conn_pool_init(limit, timeout,
		                                       conn_pool_close_cb_dflt,
		                                       conn_pool_invalid_cb_dflt);
		if (new_pool == NULL) {
			return KNOT_ENOMEM;
		}
		global_conn_pool = new_pool;
	} else {
		(void)conn_pool_timeout(global_conn_pool, timeout);
	}

	if (global_sessticket_pool == NULL && (server->quic_active || server->tls_active)) {
		size_t rmt_count = quic_rmt_count(conf, C_QUIC) + quic_rmt_count(conf, C_TLS);
		if (rmt_count > 0) {
			size_t max_tickets = conf_bg_threads(conf) * rmt_count * 2; // Two addresses per remote.
			conn_pool_t *new_pool =
				conn_pool_init(max_tickets, KNOT_TLS_TICKET_EXPIRATION,
				               free_sess_ticket, NULL);
			if (new_pool == NULL) {
				return KNOT_ENOMEM;
			}
			global_sessticket_pool = new_pool;
		}
	} else if (server->quic_creds != NULL) {
		static uint64_t hash = 0;
		uint64_t curr_hash = knot_creds_hash(server->quic_creds);
		if (hash != curr_hash) {
			conn_pool_purge(global_sessticket_pool);
		}
		hash = curr_hash;
	}

#ifdef ENABLE_REDIS
	val = conf_get(conf, C_DB, C_ZONE_DB_LISTEN);
	if (val.code == KNOT_EOK) {
		static uint64_t hash = 0;
		uint64_t curr_hash = db_listen_hash(&val);

		if (global_redis_pool == NULL) {
			size_t bg_wrkrs = conf_bg_threads(conf);
			conn_pool_t *new_pool = conn_pool_init(bg_wrkrs + 1, REDIS_CONN_POOL_TIMEOUT,
			                                       free_redis_conn, invalid_redis_conn);
			if (new_pool == NULL) {
				return KNOT_ENOMEM;
			}
			global_redis_pool = new_pool;
		}
		if (hash != curr_hash) {
			conn_pool_purge(global_redis_pool);
			if (server->rdb_ctx != NULL) {
				// Interrupt XREAD BLOCK and reconnect events.
				shutdown(server->rdb_ctx->fd, SHUT_RDWR);
			}
		}
		hash = curr_hash;
	}
#endif // ENABLE_REDIS

	val = conf_get(conf, C_SRV, C_RMT_RETRY_DELAY);
	int delay_ms = conf_int(&val);
	if (global_unreachables == NULL && delay_ms > 0) {
		global_unreachables = knot_unreachables_init(delay_ms);
	} else {
		(void)knot_unreachables_ttl(global_unreachables, delay_ms);
	}

	return KNOT_EOK;
}

static int reconfigure(conf_t *conf, server_t *server, const char *timer_dir, bool sync_changed)
{
	int ret;

	/* First reconfiguration. */
	if (!(server->state & ServerRunning)) {
		log_info("Knot DNS %s starting", PACKAGE_VERSION);

		size_t mapsize = conf->mapsize / (1024 * 1024);
		if (conf->filename != NULL) {
			log_info("loaded configuration file '%s', mapsize %zu MiB",
			         conf->filename, mapsize);
		} else {
			log_info("loaded configuration database '%s', mapsize %zu MiB",
			         knot_db_lmdb_get_path(conf->db), mapsize);
		}

		/* Configure server threads. */
		if ((ret = configure_threads(conf, server)) != KNOT_EOK) {
			log_error("failed to configure server threads (%s)",
			          knot_strerror(ret));
			return ret;
		}

		/* Configure sockets. */
		if ((ret = configure_sockets(conf, server)) != KNOT_EOK) {
			return ret;
		}

		if (conf_lmdb_readers(conf) > CONF_MAX_DB_READERS) {
			log_warning("config, exceeded number of database readers");
		}
	}

	/* Reconfigure journal DB. */
	if ((ret = reconfigure_journal_db(conf, server)) != KNOT_EOK) {
		log_error("failed to reconfigure journal DB (%s)",
		          knot_strerror(ret));
	}

	/* Reconfigure KASP DB. */
	if ((ret = reconfigure_kasp_db(conf, server)) != KNOT_EOK) {
		log_error("failed to reconfigure KASP DB (%s)",
		          knot_strerror(ret));
	}

	/* Reconfigure Timer DB. */
	if ((ret = reconfigure_timer_db(conf, server, timer_dir, sync_changed)) != KNOT_EOK) {
		log_error("failed to reconfigure timer DB (%s)",
		          knot_strerror(ret));
	}

	/* Reconfigure connection pool. */
	if ((ret = reconfigure_remote_pool(conf, server)) != KNOT_EOK) {
		log_error("failed to reconfigure remote pool (%s)",
		          knot_strerror(ret));
	}

	return KNOT_EOK;
}

int server_reconfigure(conf_t *conf, server_t *server)
{
	if (conf == NULL || server == NULL) {
		return KNOT_EINVAL;
	}
	char *timer_dir = conf_db(conf, C_TIMER_DB);
	int ret = reconfigure(conf, server, timer_dir, false);
	free(timer_dir);
	return ret;
}

void server_update_zones(server_t *server, reload_t mode, zone_reload_lock_t locking)
{
	if (server == NULL) {
		return;
	}

	/* Prevent emitting of new zone events. */
	if (server->zone_db) {
		rcu_read_lock();
		knot_zonedb_foreach(server->zone_db, zone_events_freeze,
		                    mode == RELOAD_CATALOG ? ZONE_EVENTS_CATALOG_DRAIN : ZONE_EVENTS_FROZEN);
		rcu_read_unlock();
	}

	/* Suspend adding events to worker pool queue, wait for queued events. */
	log_debug("suspending zone events");
	evsched_pause(&server->sched);
	server->state |= ServerShutting;
	if (locking != ZONE_RELOAD_SERIALIZED) {
		// ctl_reload_lock excludes replacement. Drop the full reload's other
		// locks so control can still approve or abort a blocked worker.
		if (locking == ZONE_RELOAD_UNLOCK_FULL) {
			pthread_rwlock_unlock(&server->ctl_lock);
			pthread_rwlock_unlock(&server->ctl_zonedb_lock);
		}
		// The signal handler only sets a flag. Check it even when a
		// validator with an unlimited deadline never wakes the pool.
		for (;;) {
			if (signals_req_stop) {
				server_cancel_control_waits(server);
				worker_pool_wait(server->workers);
				break;
			}
			struct timespec until = time_now_opt(CLOCK_REALTIME, 200);
			if (worker_pool_wait_until(server->workers, &until)) {
				break;
			}
		}
	} else {
		worker_pool_wait(server->workers);
	}
	worker_pool_wait(server->notify_workers);
	log_debug("suspended zone events");

	/* Take the membership lock only after the drain. A named batch can
	 * still pin the old DB to inspect zones or release a blocked worker. */
	if (locking != ZONE_RELOAD_SERIALIZED) {
		pthread_rwlock_wrlock(&server->ctl_zonedb_lock);
		pthread_rwlock_wrlock(&server->ctl_lock);
	}
	zonedb_reload(conf(), server, mode);
	if (locking == ZONE_RELOAD_SIGNAL_ZONES) {
		pthread_rwlock_unlock(&server->ctl_lock);
		pthread_rwlock_unlock(&server->ctl_zonedb_lock);
	}

	/* Trim extra heap. */
	mem_trim();

	/* Resume processing events on new zones. */
	evsched_resume(&server->sched);
	if (server->zone_db) {
		rcu_read_lock();
		knot_zonedb_foreach(server->zone_db, zone_events_start);
		rcu_read_unlock();
	}
	server->state &= ~ServerShutting;
	log_debug("resumed zone events");
}

size_t server_cert_pin(server_t *server, uint8_t *out, size_t out_size)
{
	int pin_size = 0;

	uint8_t bin_pin[KNOT_TLS_PIN_LEN];
	size_t bin_pin_size = sizeof(bin_pin);
	gnutls_x509_crt_t cert = NULL;
	if (server->quic_creds != NULL &&
	    knot_creds_cert(server->quic_creds, &cert) == KNOT_EOK &&
	    gnutls_x509_crt_get_key_id(cert, GNUTLS_KEYID_USE_SHA256,
	                               bin_pin, &bin_pin_size) == GNUTLS_E_SUCCESS) {
		pin_size = knot_base64_encode(bin_pin, bin_pin_size, out, out_size);
	}
	gnutls_x509_crt_deinit(cert);

	return (pin_size >= 0) ? pin_size : 0;
}
