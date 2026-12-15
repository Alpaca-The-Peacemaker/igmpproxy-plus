#define _LINUX_IN_H
#define _GNU_SOURCE
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/igmp.h>
#include <sys/types.h>
#include <linux/types.h>
#include <linux/mroute.h>

#define IGMP_V3_MEMBERSHIP_REPORT 0x22

#define INADDR_ALLIGMPV3_GROUP ((in_addr_t) 0xe0000016)

static inline int ip_data_len(const struct ip *ip)
{
    int tot = ntohs(ip->ip_len);
    int hdr = ip->ip_hl << 2;
    return tot >= hdr ? tot - hdr : -1;
}

static inline void ip_set_len(struct ip *ip, unsigned short len)
{
    ip->ip_len = htons(len);
}
