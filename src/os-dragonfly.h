#define __BSD_VISIBLE 1
#include <net/route.h>
#include <net/ip_mroute/ip_mroute.h>
#include <netinet/ip.h>
#include <netinet/igmp.h>

#define IGMP_V3_MEMBERSHIP_REPORT 0x22

#define INADDR_ALLIGMPV3_GROUP ((in_addr_t) 0xe0000016)

static inline int ip_data_len(const struct ip *ip)
{
    return (int)ip->ip_len;
}

static inline void ip_set_len(struct ip *ip, unsigned short len)
{
    ip->ip_len = len;
}
