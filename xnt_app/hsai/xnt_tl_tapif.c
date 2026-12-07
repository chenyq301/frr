#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <poll.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include "sal.h"
#include "sal_task.h"
#include "ctc_linklist.h"
#include "xnt_tl_api.h"
#include "xnt_tl_common.h"
#include "xnt_tl_tapif.h"

#define MAX_TAP_FD 64

static sal_task_t *xnt_tapif_pkt_tx_task = NULL;

struct xnt_tapif {
    char name[IFNAMSIZ + 1];
    int port_index;
    int vlan;
    int fd;
    int destroy; // mark it as destroy
};

static struct ctc_linklist* xnt_tapif_list = NULL;

static struct pollfd xnt_tapif_poll_fds[MAX_TAP_FD];

int xnt_tapif_kernel_set_state(const char *ifname, int up)
{
    int sockfd;
    struct ifreq ifr;

    if ((sockfd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        perror("socket");
        return -1;
    }

    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);

    // 获取当前标志
    if (ioctl(sockfd, SIOCGIFFLAGS, &ifr) < 0) {
        perror("ioctl SIOCGIFFLAGS");
        close(sockfd);
        return -1;
    }

    if (up)
        ifr.ifr_flags |= IFF_UP;
    else
        ifr.ifr_flags &= ~IFF_UP;

    // 应用新标志
    if (ioctl(sockfd, SIOCSIFFLAGS, &ifr) < 0) {
        perror("ioctl SIOCSIFFLAGS");
        close(sockfd);
        return -1;
    }

    close(sockfd);
    printf("Interface %s is now %s\n", ifname, up ? "UP" : "DOWN");
    return 0;
}

static int xnt_tapif_kernel_create(char *dev, int flags)
{
    struct ifreq ifr;
    int fd, err;

    if (!dev || strlen(dev) == 0)
        return -1;

    // 打开TUN/TAP设备文件
    if ((fd = sal_open("/dev/net/tun", O_RDWR)) < 0) {
        perror("Opening /dev/net/tun");
        return fd;
    }

    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = flags;

    sal_strncpy(ifr.ifr_name, dev, IFNAMSIZ);

    // 创建TAP设备
    if ((err = ioctl(fd, TUNSETIFF, (void *)&ifr)) < 0) {
        sal_close(fd);
        return err;
    }

    sal_strcpy(dev, ifr.ifr_name);
    return fd;
}

int xnt_tapif_list_init(void)
{
    xnt_tapif_list = ctc_list_new();
    if (!xnt_tapif_list)
        return -1;
    return 0;
}

struct xnt_tapif *xnt_tapif_new(void)
{
    struct xnt_tapif *tapif;

    tapif = sal_malloc(sizeof(*tapif));
    if (!tapif)
        return NULL;
    sal_memset(tapif, 0, sizeof(*tapif));

    tapif->port_index = -1;
    tapif->fd = -1;

    return tapif;
}

static struct xnt_tapif *xnt_tapif_lookup_by_port(int port_index, int vlan)
{
    struct ctc_listnode* node;
    struct xnt_tapif *tapif;

    CTC_LIST_LOOP(xnt_tapif_list, tapif, node)
    {
        if (tapif->port_index == port_index && tapif->vlan == vlan)
            return tapif;
    }
    return NULL;
}


static struct xnt_tapif *xnt_tapif_lookup_by_fd(int tap_fd)
{
    struct ctc_listnode* node;
    struct xnt_tapif *tapif;

    CTC_LIST_LOOP(xnt_tapif_list, tapif, node)
    {
        if (tapif->fd == tap_fd)
            return tapif;
    }
    return NULL;
}

int xnt_strip_vlan_tag(uint8_t *pkt, uint32_t *pkt_len, uint16_t *vlan)
{
    uint16_t tpid;
    if(pkt == NULL || pkt_len == NULL || vlan == NULL)
    {
        return 0;
    }
    if(*pkt_len < 19)
    {
        return 0;
    }
    // copy 13-14 byte tpid
    sal_memcpy(&tpid, pkt + 12, sizeof(tpid));
    tpid = sal_ntohs(tpid);
    printf("%s: tpid %0x\n", __func__, tpid);

    // if(tpid != XNT_TL_TPID_8021Q && tpid != XNT_TL_TPID_8021AD && tpid != XNT_TL_TPID_LEGACY)
    if(tpid != XNT_TL_TPID_8021Q)
    {
        return 0;
    }
    *vlan = ((pkt[14] << 8 ) | pkt[15]) & 0x0FFF;
    sal_memmove(pkt + 12, pkt + 16, *pkt_len - 16);

    *pkt_len -= 4;

    return 1;
}

void xnt_tl_tapif_packet_rx(xnt_tl_packet_rx_t *rx)
{
    struct xnt_tapif *tapif;
    int i, ret;
    uint16_t vlan = 0;

    printf("%s: enter port = %d\n", __func__, rx->port_index);

    // 这里可以处理或修改数据包
    ret = xnt_strip_vlan_tag(rx->pkt, &rx->len, &vlan);
    if(1 == ret)
    {
        printf("Port %d receive pkt with vlan %d, strip the vlan tag\n", rx->port_index, vlan);
    }
    else
    {
        printf("Port %d receive pkt without vlan tag\n", rx->port_index);
    }
    tapif = xnt_tapif_lookup_by_port(rx->port_index, vlan);
    if (!tapif) {
        fprintf(stderr, "tapif for port %d vlan %d not found", rx->port_index, vlan);
        return;
    }
    // 例如：打印前32字节的十六进制
    for (i = 0; i < (rx->len < 32 ? rx->len : 32); i++) {
        printf("%02x ", rx->pkt[i]);
        if ((i + 1) % 16 == 0)
            printf("\n");
    }
    printf("\n");

    if (tapif->fd != -1) {
        ret = sal_write(tapif->fd, rx->pkt, rx->len);
        if (ret > 0)
            printf("send %d bytes to %s\n", ret, tapif->name);
        else
            fprintf(stderr, "send to %s failed\n", tapif->name);
    }
    return;
}

int xnt_tl_tapif_pkt_tx_one(int tap_fd)
{
    static uint8 buffer[16 * 1024];
    struct xnt_tapif *tapif;
    xnt_tl_packet_tx_t tx_pkt;
    int nread;
    int ret;
    int i;
    // uint16_t eth_type;

    printf("%s: enter for fd %d\n", __func__, tap_fd);

    tapif = xnt_tapif_lookup_by_fd(tap_fd);
    if (!tapif) {
        fprintf(stderr, "tapif not found for fd\n");
        return -1;
    }

    nread = sal_read(tap_fd, buffer, sizeof(buffer));
    if (nread < 0) {
        perror("Reading from interface");
        return -1;
    }

    printf("Received %d bytes from %s (port %d vlan %d)\n", nread, tapif->name, tapif->port_index, tapif->vlan);

    // 这里可以处理或修改数据包
    // 添加VLAN标签
    if (tapif->vlan > 0) {
        // 检查数据包长度是否足够插入VLAN标签, 以太网头部至少14字节
        if (nread < 14) {
            fprintf(stderr, "Invalid ethernet header length: %d\n", nread);
            return -1;
        }
        // eth_type = (buffer[12] << 8) | buffer[13];
        // if (eth_type != XNT_TL_TPID_8021Q && eth_type != XNT_TL_TPID_8021AD && eth_type != XNT_TL_TPID_LEGACY) {
        if (nread + 4 > sizeof(buffer)) {
            fprintf(stderr, "No enough space for VLAN tag\n");
            return -1;
        }
        sal_memmove(buffer + 16, buffer + 12, nread - 12);
        buffer[12] = 0x81;
        buffer[13] = 0x00;
        buffer[14] = (tapif->vlan >> 8) & 0x0F;
        buffer[15] = tapif->vlan & 0xFF;
        nread += 4;
        // }
    }
    // 例如：打印前32字节的十六进制
    for (i = 0; i < (nread < 32 ? nread : 32); i++) {
        printf("%02x ", buffer[i]);
        if ((i + 1) % 16 == 0)
            printf("\n");
    }
    printf("\n");

    sal_memset(&tx_pkt, 0, sizeof(tx_pkt));

    tx_pkt.port_index = tapif->port_index;
    tx_pkt.vlan = tapif->vlan;
    tx_pkt.len = nread;
    tx_pkt.pkt = buffer;

    printf("send %d bytes via port %d \n", nread, tapif->port_index);

    ret = xnt_tl_packet_tx(&tx_pkt);
    if (ret) {
        fprintf(stderr, "send err(%d)\n", ret);
        return -1;
    }

    return 0;
}

static int xnt_tapif_pollfd_init(void)
{
    struct ctc_listnode* node;
    struct xnt_tapif *tapif;
    int i = 0;
    int num = 0;

    CTC_LIST_LOOP(xnt_tapif_list, tapif, node)
    {
        if (tapif->destroy)
            continue;
        if (i < MAX_TAP_FD) {
            xnt_tapif_poll_fds[i].fd = tapif->fd;
            xnt_tapif_poll_fds[i].events = POLLIN;
            i++;
        }
        else {
            fprintf(stderr, "error: max interface number larger than MAX_TAP_FD(%d)\n", MAX_TAP_FD);
            break;
        }
    }
    num = i;

    for (; i < MAX_TAP_FD; i++) {
        xnt_tapif_poll_fds[i].fd = -1;
    }

    return num;

}
static void xnt_tl_tapif_pkt_tx_thread(void *data)
{
    int ret;
    int nfd;
    int i;

    while (1) {
        //printf("%s enter reading\n", __func__);

        nfd = xnt_tapif_pollfd_init();
        if (nfd == 0) {
            sleep(1);
            continue;
        }

        ret = poll(xnt_tapif_poll_fds, nfd, 1000);
        // error happen
        if (ret == -1) {
            if (errno == EINTR)
                continue;
            perror("poll error");
            break;
        }
        // timeout
        if (ret == 0) {
            continue;
        }
        // we have something to send
        for (i = 0; i < nfd; i++) {
            if (xnt_tapif_poll_fds[i].revents & POLLIN) {
                xnt_tl_tapif_pkt_tx_one(xnt_tapif_poll_fds[i].fd);
            }
        }
    }

    printf("%s leave\n", __func__);
    return;
}

int xnt_tapif_set_mac_address(char *name, mac_addr_t mac_addr)
{
    char cmd[128];

    snprintf(cmd, sizeof(cmd), "ip link set %s down", name);
    printf("%s\n", cmd);
    if (system(cmd) != 0) {
        return -1;
    }

    snprintf(cmd, sizeof(cmd), "ip link set %s address %02x:%02x:%02x:%02x:%02x:%02x", 
             name, 
             mac_addr[0], mac_addr[1], mac_addr[2], 
             mac_addr[3], mac_addr[4], mac_addr[5]);
    printf("%s\n", cmd);
    if (system(cmd) != 0) {
        return -1;
    }

    snprintf(cmd, sizeof(cmd), "ip link set %s up", name);
    printf("%s\n", cmd);
    if (system(cmd) != 0) {
        return -1;
    }

    return 0;
}

int xnt_tl_tapif_set_mac_address(int port_index, int vlan, mac_addr_t mac_addr)
{
    struct xnt_tapif *tapif;
    int ret;

    if (!xnt_tapif_list) {
        if (xnt_tapif_list_init() < 0)
            return -1;
    }

    tapif = xnt_tapif_lookup_by_port(port_index, vlan);
    if (!tapif || !tapif->name) {
        printf("tapif for port %d vlan %d is not exist!\n", port_index, vlan);
        return -1;
    }
    /* l3if set mac the same as router-mac
       linux kernel cli:
       ip link set eth-0-x(.x) down
       ip link set eth-0-x(.x) address (router-mac)
       ip link set eth-0-x(.x) up
    */
    ret = xnt_tapif_set_mac_address(tapif->name, mac_addr);
    if(ret)
    {
        fprintf(stderr, "Failed to set tapif %s mac address\n", tapif->name);
        return -1;
    }

    return 0;
}

// now only support create, delete is not supported yet.
int xnt_tl_tapif_create(int port_index, int vlan)
{
    struct xnt_tapif *tapif = NULL;

    if (!xnt_tapif_list) {
        if (xnt_tapif_list_init() < 0)
            return -1;
    }

    // now not support delete. if according device has been created, not create again.
    tapif = xnt_tapif_lookup_by_port(port_index, vlan);
    if (tapif) {
        printf("tapif for port %d vlan %d already exist!\n", port_index, vlan);
        tapif->destroy = 0;
        xnt_tapif_kernel_set_state(tapif->name, 1);
        return 0;
    }

    tapif = xnt_tapif_new();
    if (!tapif)
        return -1;

    if(vlan != 0)
    {
        sal_snprintf(tapif->name, sizeof(tapif->name), "eth-0-%d.%d", port_index, vlan);
    }
    else
    {
        sal_snprintf(tapif->name, sizeof(tapif->name), "eth-0-%d", port_index);
    }
    tapif->port_index = port_index;
    tapif->vlan = vlan;

    // 创建TAP设备 (IFF_TAP表示创建TAP，IFF_NO_PI表示不包含包信息)
    tapif->fd = xnt_tapif_kernel_create(tapif->name, IFF_TAP | IFF_NO_PI);
    if (tapif->fd < 0) {
        fprintf(stderr, "Failed to create TAP device\n");
        return -1;
    }

    printf("TAP device %s created, fd=%d\n", tapif->name, tapif->fd);

    ctc_listnode_add(xnt_tapif_list, tapif);

    if (!xnt_tapif_pkt_tx_task
        && sal_task_create(&xnt_tapif_pkt_tx_task, "xnt_tapif_pkt_tx_task", 1024 * 1024, 0, 
                xnt_tl_tapif_pkt_tx_thread, NULL)) {
        return -1;
    }

    return 0;
}

int xnt_tl_tapif_destroy(int port_index, int vlan)
{
    struct xnt_tapif *tapif = NULL;
    // now not support delete. if according device has been created, not create again.
    tapif = xnt_tapif_lookup_by_port(port_index, vlan);
    if (tapif) {
        tapif->destroy = 1;
        xnt_tapif_kernel_set_state(tapif->name, 0);
    }
    return 0;
}

int xnt_tl_tapif_add_ip_address(int port_index, int vlan, ip_addr_t ip, uint8 mask_len)
{
    struct xnt_tapif *tapif = NULL;
    char cmd[128];
    tapif = xnt_tapif_lookup_by_port(port_index, vlan);
    if(!tapif || !tapif->name){
        fprintf(stderr, "Failed to lookup TAP device with port_index %d vlan %d\n", port_index, vlan);
        return -1;
    }
    ip = sal_ntohl(ip);
    snprintf(cmd, sizeof(cmd), "ip addr add %u.%u.%u.%u/%u dev %s",
             (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF,
             mask_len, tapif->name);
    printf("%s\n", cmd);
    if (system(cmd) != 0) {
        return -1;
    }
    return 0;
}

int xnt_tl_tapif_del_ip_address(int port_index, int vlan, ip_addr_t ip, uint8 mask_len)
{
    struct xnt_tapif *tapif = NULL;
    char cmd[128];
    tapif = xnt_tapif_lookup_by_port(port_index, vlan);
    if(!tapif || !tapif->name){
        fprintf(stderr, "Failed to lookup TAP device with port_index %d vlan %d\n", port_index, vlan);
        return -1;
    }
    ip = sal_ntohl(ip);
    snprintf(cmd, sizeof(cmd), "ip addr del %u.%u.%u.%u/%u dev %s",
             (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF,
             mask_len, tapif->name);
    printf("%s\n", cmd);
    if (system(cmd) != 0) {
        fprintf(stderr, "Failed to set TAP device %s ip address\n", tapif->name);
        return -1;
    }

    return 0;
}

int xnt_tl_tapif_add_ipv6_address(int port_index, int vlan, ipv6_addr_t ip, uint8 mask_len)
{
    struct xnt_tapif *tapif = NULL;
    char ip_str[INET6_ADDRSTRLEN];
    ipv6_addr_t ip_addr;
    char cmd[128];

    sal_memset(&ip_addr, 0, sizeof(ipv6_addr_t));

    tapif = xnt_tapif_lookup_by_port(port_index, vlan);
    if(!tapif || !tapif->name){
        fprintf(stderr, "Failed to lookup TAP device with port_index %d vlan %d\n", port_index, vlan);
        return -1;
    }
    ip_addr[0] = sal_ntohl(ip[0]);
    ip_addr[1] = sal_ntohl(ip[1]);
    ip_addr[2] = sal_ntohl(ip[2]);
    ip_addr[3] = sal_ntohl(ip[3]);
    if (!sal_inet_ntop(AF_INET6, &ip_addr, ip_str, sizeof(ip_str))) {
        perror("inet_ntop failed");
        return -1;
    }
    snprintf(cmd, sizeof(cmd), "ip -6 addr add %s/%u dev %s", ip_str, mask_len, tapif->name);
    printf("%s\n", cmd);
    if (system(cmd) != 0) {
        fprintf(stderr, "Failed to add TAP device %s ipv6 address\n", tapif->name);
        return -1;
    }
    return 0;
}

int xnt_tl_tapif_del_ipv6_address(int port_index, int vlan, ipv6_addr_t ip, uint8 mask_len)
{
    struct xnt_tapif *tapif = NULL;
    char ip_str[INET6_ADDRSTRLEN];
    ipv6_addr_t ip_addr;
    char cmd[128];

    sal_memset(&ip_addr, 0, sizeof(ipv6_addr_t));

    tapif = xnt_tapif_lookup_by_port(port_index, vlan);
    if(!tapif || !tapif->name){
        fprintf(stderr, "Failed to lookup TAP device with port_index %d vlan %d\n", port_index, vlan);
        return -1;
    }
    ip_addr[0] = sal_ntohl(ip[0]);
    ip_addr[1] = sal_ntohl(ip[1]);
    ip_addr[2] = sal_ntohl(ip[2]);
    ip_addr[3] = sal_ntohl(ip[3]);
    if (!sal_inet_ntop(AF_INET6, &ip_addr, ip_str, sizeof(ip_str))) {
        perror("inet_ntop failed");
        return -1;
    }
    snprintf(cmd, sizeof(cmd), "ip -6 addr del %s/%u dev %s", ip_str, mask_len, tapif->name);
    printf("%s\n", cmd);
    if (system(cmd) != 0) {
        fprintf(stderr, "Failed to del TAP device %s ipv6 address\n", tapif->name);
        return -1;
    }
    return 0;
}

