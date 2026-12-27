/* SPDX-License-Identifier: MPL-2.0 */
#ifndef NK_LWIPOPTS_H
#define NK_LWIPOPTS_H

/* lwIP configuration for nekocore's TUN inbound.
 *
 * Single-threaded raw API: our own thread feeds packets from the Android TUN
 * fd and services callbacks. Dual-stack TCP is terminated by lwIP, UDP is
 * forwarded by tun.c itself. */

#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define LWIP_SOCKET 0
#define LWIP_NETCONN 0
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS 1
#define LWIP_TIMERS 1

/* TUN has no Ethernet header. Avoid its 14-byte offset, which misaligns
 * lwIP's 32-bit TCP options on strict-alignment CPUs. */
#define PBUF_LINK_HLEN 0
#if __SIZEOF_POINTER__ == 8
#define MEM_ALIGNMENT 8
#else
#define MEM_ALIGNMENT 4
#endif
/* The single TUN owner is the only lwIP allocator. Keep a build-time
 * escape hatch for large concurrent send windows. The heap is lazy BSS. */
#ifndef NK_LWIP_LIBC
#define NK_LWIP_LIBC 0
#endif
#define MEM_LIBC_MALLOC NK_LWIP_LIBC
#define MEMP_MEM_MALLOC NK_LWIP_LIBC
#define MEM_SIZE (1024 * 1024)
#define PBUF_POOL_SIZE 192
#define PBUF_POOL_BUFSIZE 1600
#define MEMP_NUM_PBUF 128
#define MEMP_NUM_TCP_PCB 96
#define MEMP_NUM_TCP_PCB_LISTEN 1
#define TCP_LISTEN_BACKLOG 1
#define MEMP_NUM_TCP_SEG 1024

#define TCP_MSS 1400
#define LWIP_WND_SCALE 1
#define TCP_RCV_SCALE 2
#define TCP_WND (128 * 1024)
#define TCP_SND_BUF (128 * 1024)
#define TCP_SNDLOWAT (16 * TCP_MSS)
#define TCP_SND_QUEUELEN 256
#define TCP_QUEUE_OOSEQ 1
#define LWIP_TCP_SACK_OUT 1

#define LWIP_IPV4 1
#define LWIP_IPV6 1
/* Point-to-point TUN. The host manages addresses and routing, and the
 * packet loop only passes complete TCP segments to lwIP. */
#define LWIP_IPV6_NUM_ADDRESSES 1
#define LWIP_IPV6_AUTOCONFIG 0
#define LWIP_IPV6_DUP_DETECT_ATTEMPTS 0
#define LWIP_IPV6_SEND_ROUTER_SOLICIT 0
#define LWIP_IPV6_MLD 0
#define LWIP_ND6_ALLOW_RA_UPDATES 0
#define LWIP_ND6_QUEUEING 0
#define LWIP_ND6_NUM_NEIGHBORS 1
#define LWIP_ND6_NUM_DESTINATIONS 1
#define LWIP_ND6_NUM_PREFIXES 1
#define LWIP_ND6_NUM_ROUTERS 1
#define LWIP_ND6_TCP_REACHABILITY_HINTS 0
#define LWIP_IPV6_FRAG 0
#define LWIP_IPV6_REASS 0
#define IP_FRAG 0
#define IP_REASSEMBLY 0
#define LWIP_ARP 0
#define LWIP_ETHERNET 0
#define LWIP_DHCP 0
#define LWIP_AUTOIP 0
#define LWIP_IGMP 0
#define LWIP_ICMP 0
#define LWIP_DNS 0
#define LWIP_RAW 0
#define LWIP_UDP 0
#define LWIP_TCP 1

#define LWIP_SINGLE_NETIF 0
#define LWIP_NETIF_LOOPBACK 0
#define LWIP_HAVE_LOOPIF 0
#define LWIP_NETIF_HOSTNAME 0
#define LWIP_NETIF_STATUS_CALLBACK 0
#define LWIP_NETIF_LINK_CALLBACK 0
#define LWIP_NETIF_TX_SINGLE_PBUF 1

#define LWIP_STATS 0
/* TUN packets may arrive with checksum offload (partial checksums). */
#define CHECKSUM_CHECK_TCP 0
#define CHECKSUM_CHECK_UDP 0
#define CHECKSUM_CHECK_IP 0
#define LWIP_DEBUG 0
#define LWIP_TCP_KEEPALIVE 1

/* Provided by tun.c (wraps nk_rand32). */
unsigned int nk_lwip_rand(void);
#define LWIP_RAND() nk_lwip_rand()

/* nekocore's TUN netif must accept packets for every destination. */
struct netif;
int nk_tun_lwip_accept(struct netif *netif);
#define NK_LWIP_TUN 1

#endif
