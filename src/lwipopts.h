#ifndef NK_LWIPOPTS_H
#define NK_LWIPOPTS_H

/* lwIP configuration for nekocore's TUN inbound.
 *
 * Single-threaded raw API: our own thread feeds packets from the Android TUN
 * fd and services callbacks. IPv4 only; TCP is terminated by lwIP, UDP is
 * forwarded by tun.c itself. */

#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define LWIP_SOCKET 0
#define LWIP_NETCONN 0
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS 1
#define LWIP_TIMERS 1

/* libc allocation keeps the footprint predictable; pbufs still come from a
 * small fixed pool. */
#define MEM_LIBC_MALLOC 1
#define MEMP_MEM_MALLOC 1
#define MEM_SIZE (8 * 1024)
#define PBUF_POOL_SIZE 16
#define PBUF_POOL_BUFSIZE 1600
#define MEMP_NUM_PBUF 16
#define MEMP_NUM_TCP_PCB 16
#define MEMP_NUM_TCP_PCB_LISTEN 24
#define MEMP_NUM_TCP_SEG 48

#define TCP_MSS 1400
#define TCP_WND (6 * TCP_MSS)
#define TCP_SND_BUF (6 * TCP_MSS)
#define TCP_SND_QUEUELEN 12
#define TCP_QUEUE_OOSEQ 0

#define LWIP_IPV4 1
#define LWIP_IPV6 0
#define LWIP_ARP 0
#define LWIP_ETHERNET 0
#define LWIP_DHCP 0
#define LWIP_AUTOIP 0
#define LWIP_IGMP 0
#define LWIP_ICMP 0
#define LWIP_DNS 0
#define LWIP_RAW 0
#define LWIP_UDP 1
#define LWIP_TCP 1

#define LWIP_SINGLE_NETIF 1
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
#define LWIP_WND_SCALE 0
#define LWIP_TCP_SACK_OUT 0
#define LWIP_TCP_KEEPALIVE 1

/* Provided by tun.c (wraps nk_rand32). */
unsigned int nk_lwip_rand(void);
#define LWIP_RAND() nk_lwip_rand()

/* nekocore's TUN netif must accept packets for every destination. */
struct netif;
int nk_tun_lwip_accept(struct netif *netif);
#define NK_LWIP_TUN 1

#endif
