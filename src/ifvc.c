/*
**  igmpproxy - IGMP proxy based multicast router
**  Copyright (C) 2005 Johnny Egeland <johnny@rlo.org>
**
**  This program is free software; you can redistribute it and/or modify
**  it under the terms of the GNU General Public License as published by
**  the Free Software Foundation; either version 2 of the License, or
**  (at your option) any later version.
**
**  This program is distributed in the hope that it will be useful,
**  but WITHOUT ANY WARRANTY; without even the implied warranty of
**  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
**  GNU General Public License for more details.
**
**  You should have received a copy of the GNU General Public License
**  along with this program; if not, write to the Free Software
**  Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
**
**----------------------------------------------------------------------------
**
**  This software is derived work from the following software. The original
**  source code has been modified from it's original state by the author
**  of igmpproxy.
**
**  smcroute 0.92 - Copyright (C) 2001 Carsten Schill <carsten@cschill.de>
**  - Licensed under the GNU General Public License, either version 2 or
**    any later version.
**
**  mrouted 3.9-beta3 - Copyright (C) 2002 by The Board of Trustees of
**  Leland Stanford Junior University.
**  - Licensed under the 3-clause BSD license, see Stanford.txt file.
**
*/

#include "igmpproxy.h"

/* We need a temporary copy to not break strict aliasing rules */
static inline uint32_t s_addr_from_sockaddr(const struct sockaddr *addr) {
    struct sockaddr_in addr_in;
    memcpy(&addr_in, addr, sizeof(addr_in));
    return addr_in.sin_addr.s_addr;
}

struct IfDesc IfDescVc[ MAX_IF ], *IfDescEp = IfDescVc;

void freeSubnetList(struct SubnetList *list) {
    struct SubnetList *n;
    while (list) {
        n = list->next;
        free(list);
        list = n;
    }
}

struct SubnetList *cloneSubnetList(const struct SubnetList *src) {
    struct SubnetList *head = NULL, **tail = &head;
    for (; src; src = src->next) {
        struct SubnetList *node = (struct SubnetList *)malloc(sizeof(*node));
        if (!node) {
            freeSubnetList(head);
            return NULL;
        }
        *node = *src;
        node->next = NULL;
        *tail = node;
        tail = &node->next;
    }
    return head;
}

static void addOwnSubnet(struct IfDesc *Dp, uint32_t subnet, uint32_t mask) {
    struct SubnetList *sn, **tail;
    subnet &= mask;
    for (tail = &Dp->allowednets; (sn = *tail) != NULL; tail = &sn->next) {
        if (sn->own && sn->subnet_addr == subnet && sn->subnet_mask == mask)
            return;
    }
    sn = (struct SubnetList *)calloc(1, sizeof(*sn));
    if (!sn)
        my_log(LOG_ERR, 0, "Out of memory !");
    sn->subnet_addr = subnet;
    sn->subnet_mask = mask;
    sn->own = true;
    /* Insert own subnets at the head so configureVifs / reload keep them first */
    sn->next = Dp->allowednets;
    Dp->allowednets = sn;
}

static void stripOwnSubnets(struct IfDesc *Dp) {
    struct SubnetList **pp = &Dp->allowednets, *sn;
    while ((sn = *pp) != NULL) {
        if (sn->own) {
            *pp = sn->next;
            free(sn);
        } else {
            pp = &sn->next;
        }
    }
}

/*
** Scans all IPv4 interfaces via getifaddrs(). One IfDesc is kept per interface
** name: secondary IPv4 addresses / CARP VIPs contribute their subnets to the
** same IfDesc instead of creating duplicate VIFs, and AF_LINK / AF_INET6
** entries are skipped cleanly on both Linux and FreeBSD.
*/
static void scanInterfaces(bool initial, bool dynamicRescan) {
    struct ifaddrs *ifap = NULL, *ifa;
    struct Config *config = getCommonConfig();
    bool seen[MAX_IF];
    size_t i;

    memset(seen, 0, sizeof(seen));

    if (getifaddrs(&ifap) < 0) {
        if (initial)
            my_log(LOG_ERR, errno, "getifaddrs");
        my_log(LOG_WARNING, errno, "getifaddrs");
        return;
    }

    if (dynamicRescan) {
        for (i = 0; &IfDescVc[i] < IfDescEp; i++) {
            if (IfDescVc[i].state == IF_STATE_DOWNSTREAM)
                IfDescVc[i].state = IF_STATE_LOST;
        }
    }

    if (!initial) {
        for (i = 0; &IfDescVc[i] < IfDescEp; i++)
            stripOwnSubnets(&IfDescVc[i]);
    }

    for (ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        struct IfDesc *Dp;
        uint32_t addr, mask, subnet;
        unsigned int ifIdx;
        bool isNew = false;
        size_t slot;
        char FmtBu[32];

        if (!ifa->ifa_name || !ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
            continue;

        addr = s_addr_from_sockaddr(ifa->ifa_addr);
        mask = ifa->ifa_netmask && ifa->ifa_netmask->sa_family == AF_INET
             ? s_addr_from_sockaddr(ifa->ifa_netmask)
             : 0xffffffffU;
        subnet = addr & mask;

        ifIdx = if_nametoindex(ifa->ifa_name);
        if (ifIdx == 0) {
            my_log(LOG_WARNING, errno, "if_nametoindex for %s", ifa->ifa_name);
            continue;
        }

        Dp = getIfByName(ifa->ifa_name);
        if (Dp == NULL) {
            if (IfDescEp >= VCEP(IfDescVc)) {
                my_log(LOG_WARNING, 0, "Too many interfaces (MAX_IF=%d), ignoring %s",
                       MAX_IF, ifa->ifa_name);
                continue;
            }
            Dp = IfDescEp++;
            memset(Dp, 0, sizeof(*Dp));
            snprintf(Dp->Name, sizeof(Dp->Name), "%s", ifa->ifa_name);
            Dp->index = (unsigned int)-1;
            Dp->state = config->defaultInterfaceState;
            ifTuningDefaults(Dp);
            Dp->threshold = DEFAULT_THRESHOLD;
            Dp->ratelimit = DEFAULT_RATELIMIT;
            isNew = true;
        }

        slot = (size_t)(Dp - IfDescVc);
        if (!seen[slot]) {
            seen[slot] = true;
            Dp->InAdr.s_addr = addr;
            Dp->ifIndex = (int)ifIdx;
            Dp->Flags = (short)ifa->ifa_flags;
        }

        addOwnSubnet(Dp, subnet, mask);

        if ((ifa->ifa_flags & IFF_POINTOPOINT) &&
            ifa->ifa_dstaddr && ifa->ifa_dstaddr->sa_family == AF_INET) {
            uint32_t dst = s_addr_from_sockaddr(ifa->ifa_dstaddr);
            if (dst)
                addOwnSubnet(Dp, dst & mask, mask);
        }

        if (dynamicRescan) {
            if (Dp->state == IF_STATE_LOST) {
                Dp->state = IF_STATE_DOWNSTREAM;
            } else if (Dp->state == IF_STATE_HIDDEN) {
                my_log(LOG_NOTICE, 0, "%s [Hidden -> Downstream]", Dp->Name);
                Dp->state = IF_STATE_DOWNSTREAM;
                addVIF(Dp);
                k_join(Dp, allrouters_group);
                k_join(Dp, alligmp3_group);
            } else if (isNew && Dp->InAdr.s_addr && !(Dp->Flags & IFF_LOOPBACK) &&
                       Dp->state != IF_STATE_DISABLED) {
                my_log(LOG_NOTICE, 0, "%s [New]", Dp->Name);
                addVIF(Dp);
                if (Dp->state == IF_STATE_DOWNSTREAM || Dp->state == IF_STATE_QUERIER) {
                    k_join(Dp, allrouters_group);
                    k_join(Dp, alligmp3_group);
                }
            }
        }

        my_log(LOG_DEBUG, 0, "%s: Interface %s Index: %d Addr: %s, Flags: 0x%04x, Network: %s",
               initial ? "buildIfVc" : (dynamicRescan ? "rebuildIfVc" : "refreshIfVc"),
               Dp->Name, Dp->ifIndex, fmtInAdr(FmtBu, Dp->InAdr),
               (unsigned short)Dp->Flags, inetFmts(subnet, mask, s1));
    }

    if (!initial) {
        for (i = 0; &IfDescVc[i] < IfDescEp; i++) {
            struct IfDesc *Dp = &IfDescVc[i];
            if (!seen[i])
                Dp->InAdr.s_addr = 0;
            if (dynamicRescan && Dp->state == IF_STATE_LOST) {
                my_log(LOG_NOTICE, 0, "%s [Downstream -> Hidden]", Dp->Name);
                Dp->state = IF_STATE_HIDDEN;
                if (Dp->index < MAXVIFS)
                    routeDropDownstreamVif(Dp->index);
                k_leave(Dp, allrouters_group);
                k_leave(Dp, alligmp3_group);
                delVIF(Dp);
            }
        }
    }

    freeifaddrs(ifap);
}

void buildIfVc(void) {
    IfDescEp = IfDescVc;
    scanInterfaces(true, false);
}

void refreshIfVc(void) {
    scanInterfaces(false, false);
}

void rebuildIfVc(void) {
    scanInterfaces(false, true);
}

/*
** Returns a pointer to the IfDesc of the interface 'IfName'
*/
struct IfDesc *getIfByName( const char *IfName ) {
    struct IfDesc *Dp;

    for ( Dp = IfDescVc; Dp < IfDescEp; Dp++ )
        if ( ! strcmp( IfName, Dp->Name ) )
            return Dp;

    return NULL;
}

/*
** Returns a pointer to the IfDesc of the interface 'Ix'
*/
struct IfDesc *getIfByIx( unsigned Ix ) {
    if (Ix >= MAX_IF)
        return NULL;
    struct IfDesc *Dp = &IfDescVc[ Ix ];
    return Dp < IfDescEp ? Dp : NULL;
}

/**
*   Returns a pointer to the active IfDesc whose subnet best matches
*   the supplied IP address (longest prefix match). Disabled, hidden,
*   loopback, and unaddressed interfaces are skipped.
*/
struct IfDesc *getIfByAddress( uint32_t ipaddr ) {
    struct IfDesc       *Dp;
    struct SubnetList   *currsubnet;
    struct IfDesc       *res = NULL;
    uint32_t            best_mask_h = 0;
    bool                matched = false;

    for ( Dp = IfDescVc; Dp < IfDescEp; Dp++ ) {
        if (!Dp->InAdr.s_addr || (Dp->Flags & IFF_LOOPBACK) ||
            Dp->state == IF_STATE_DISABLED || Dp->state == IF_STATE_HIDDEN ||
            Dp->state == IF_STATE_LOST)
            continue;

        for (currsubnet = Dp->allowednets; currsubnet != NULL; currsubnet = currsubnet->next) {
            if ((ipaddr & currsubnet->subnet_mask) == (currsubnet->subnet_addr & currsubnet->subnet_mask)) {
                uint32_t mask_h = ntohl(currsubnet->subnet_mask);
                if (!matched || mask_h > best_mask_h ||
                    (mask_h == best_mask_h && res && res->state == IF_STATE_UPSTREAM && Dp->state != IF_STATE_UPSTREAM)) {
                    res = Dp;
                    best_mask_h = mask_h;
                    matched = true;
                }
            }
        }
    }
    return res;
}

/**
*   Returns a pointer to the IfDesc for a kernel VIF index.
*/
struct IfDesc *getIfByVifIndex( unsigned vifindex ) {
    struct IfDesc       *Dp;
    if (vifindex == (unsigned)-1)
        return NULL;
    for ( Dp = IfDescVc; Dp < IfDescEp; Dp++ ) {
        if(Dp->index == vifindex && Dp->state != IF_STATE_DISABLED) {
            return Dp;
        }
    }
    return NULL;
}

/**
*   Checks if a given ipaddress is valid for the supplied VIF.
*/
int isAdressValidForIf( struct IfDesc* intrface, uint32_t ipaddr ) {
    struct SubnetList   *currsubnet;

    if(intrface == NULL) {
        return 0;
    }

    for(currsubnet = intrface->allowednets; currsubnet != NULL; currsubnet = currsubnet->next) {
        if((ipaddr & currsubnet->subnet_mask) == (currsubnet->subnet_addr & currsubnet->subnet_mask)) {
            return 1;
        }
    }
    return 0;
}
