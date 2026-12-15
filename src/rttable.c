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
/**
*   rttable.c
*
*   igmpproxy-plus: group membership state machine.
*/

#include "igmpproxy.h"

#define MAX_ORIGINS           4
#define MAX_PASSIVE_ROUTES   64
#define PASSIVE_ROUTE_TTL_MS 30000
#define WRONGVIF_COOLDOWN_MS  5000
#define JOIN_RETRY_MS        10000

struct HostEntry {
    struct HostEntry   *next;
    uint32_t            addr;
    msec_t              expires;
    msec_t              heard;      // last report from this host itself
};

struct VifState {
    msec_t              expires;    // membership timer, 0 = not a member
    msec_t              lmqNext;    // next last member query
    unsigned int        lmqLeft;    // last member queries still to send
    unsigned int        nhosts;
    bool                overflow;   // more hosts than hostlimit: untracked
    msec_t              olderHost;  // RFC 3376 7.3.2: v1/v2 host present until
    uint32_t            leftBy;     // host whose leave started the member check
    struct HostEntry   *hosts;
};

struct RouteTable {
    struct RouteTable   *nextroute;
    struct RouteTable   *prevroute;
    uint32_t            group;
    uint32_t            originAddrs[MAX_ORIGINS];
    int                 originVifs[MAX_ORIGINS];
    uint64_t            originRawPkts[MAX_ORIGINS];
    uint64_t            originRawBytes[MAX_ORIGINS];
    uint64_t            originAccPkts[MAX_ORIGINS];
    uint64_t            originAccBytes[MAX_ORIGINS];
    msec_t              originWrongVifAt[MAX_ORIGINS];
    uint64_t            evictedPkts;
    uint64_t            evictedBytes;
    bool                originCounted[MAX_ORIGINS];
    uint32_t            vifBits;    // VIFs currently installed in the kernel

    short               upstrState;
    uint32_t            upstrJoined;  // bit per upStreamIfIdx[] slot
    int                 upstrVif;

    msec_t              created;
    msec_t              leaveAt;     // pending upstream leave / removal, 0 = none
    msec_t              joinRetryAt; // an upstream join failed: retry then
    msec_t              joinedAt;    // last successful upstream join
    int                 startDelay;  // ms from that join to the first packet, -1 = not seen

    // stalled stream detection (kernel byte counters, sampled every 2 s)
    uint64_t            lastBytes;      // counter when it last grew
    msec_t              lastBytesAt;    // when it last grew, 0 = no sample yet
    msec_t              sampleAt;       // last sample
    msec_t              stalledSince;   // data stopped then, 0 = not stalled
    uint64_t            peakBps;        // highest bit rate seen while forwarding
    unsigned long       reports;
    unsigned long       leaves;

    struct VifState     vif[MAXVIFS];
};

static struct RouteTable   *routing_table;
static unsigned long upstreamJoinFailures;
static unsigned int routeCount;
static unsigned long groupLimitRefused, deviceLimitRefused;

static void logRouteTable(const char *header);
static int internUpdateKernelRoute(struct RouteTable *route, int activate);
static int internUpdateSingleOrigin(struct RouteTable *route, uint32_t origin, int inVif, int activate);
static void removeRoute(struct RouteTable *croute);

/**
*   Initializes the routing table.
*/
void initRouteTable(void) {
    unsigned Ix;
    struct IfDesc *Dp;

    routing_table = NULL;
    routeCount = 0;

    for (Ix = 0; (Dp = getIfByIx(Ix)); Ix++) {
        if (Dp->InAdr.s_addr && !(Dp->Flags & IFF_LOOPBACK) &&
            (Dp->state == IF_STATE_DOWNSTREAM || Dp->state == IF_STATE_QUERIER)) {
            my_log(LOG_DEBUG, 0, "Joining all-routers group %s on vif %s",
                         inetFmt(allrouters_group, s1), inetFmt(Dp->InAdr.s_addr, s2));
            k_join(Dp, allrouters_group);

            my_log(LOG_DEBUG, 0, "Joining all igmpv3 multicast routers group %s on vif %s",
                         inetFmt(alligmp3_group, s1), inetFmt(Dp->InAdr.s_addr, s2));
            k_join(Dp, alligmp3_group);
        }
    }
}

/**
*   Send join or leave requests for a route on all upstream interfaces.
*/
static void sendJoinLeaveUpstream(struct RouteTable* route, int join) {
    struct IfDesc*      upstrIf;
    int i, failed = 0;

    for (i = 0; i < MAX_UPS_VIFS && upStreamIfIdx[i] != -1; i++) {
        upstrIf = getIfByIx((unsigned)upStreamIfIdx[i]);
        if (upstrIf == NULL) {
            my_log(LOG_WARNING, 0, "Unable to get Upstream IF #%d", upStreamIfIdx[i]);
            continue;
        }

        if (!groupAllowedOn(upstrIf, route->group)) {
            if (BIT_TST(route->upstrJoined, i)) {
                my_log(LOG_INFO, 0, "Leaving newly filtered group %s upstream on %s",
                       inetFmt(route->group, s1), upstrIf->Name);
                k_leave(upstrIf, route->group);
                BIT_CLR(route->upstrJoined, i);
                eventLog("upstream_leave", route->group, upstrIf, 0, NULL);
            } else if (join) {
                my_log(LOG_INFO, 0, "The group address %s may not be forwarded upstream on %s. Ignoring.",
                       inetFmt(route->group, s1), upstrIf->Name);
            }
            continue;
        }

        if (join && !BIT_TST(route->upstrJoined, i)) {
            int err;
            my_log(LOG_INFO, 0, "Joining group %s upstream on %s",
                   inetFmt(route->group, s1), upstrIf->Name);
            if ((err = k_join(upstrIf, route->group)) == 0) {
                BIT_SET(route->upstrJoined, i);
                route->joinedAt = now_ms();
                route->startDelay = -1;
                eventLog("upstream_join", route->group, upstrIf, 0, NULL);
                if (route->originAddrs[0]) {
                    route->startDelay = 0;
                    eventLog("first_packet", route->group, upstrIf, route->originAddrs[0],
                             "\"delay_ms\":0,\"already_flowing\":true");
                }
            } else {
                char errbuf[128];
                failed = 1;
                upstreamJoinFailures++;
                eventLog("upstream_join_failed", route->group, upstrIf, 0,
                         "\"error\":\"%s\",\"retry_ms\":%u",
                         jsonEscapeBuf(errbuf, sizeof(errbuf), strerror(err)), JOIN_RETRY_MS);
            }
        } else if (!join && BIT_TST(route->upstrJoined, i)) {
            my_log(LOG_INFO, 0, "Leaving group %s upstream on %s",
                   inetFmt(route->group, s1), upstrIf->Name);
            k_leave(upstrIf, route->group);
            BIT_CLR(route->upstrJoined, i);
            eventLog("upstream_leave", route->group, upstrIf, 0, NULL);
        }
    }
    route->upstrState = (join && !failed) ? ROUTESTATE_JOINED : ROUTESTATE_NOTJOINED;
    route->joinRetryAt = (join && failed) ? now_ms() + JOIN_RETRY_MS : 0;
}

/*
 * Host list helpers
 */
static void freeHosts(struct VifState *v) {
    struct HostEntry *h, *n;
    for (h = v->hosts; h; h = n) {
        n = h->next;
        free(h);
    }
    v->hosts = NULL;
    v->nhosts = 0;
    v->overflow = false;
}

static int touchHost(struct VifState *v, uint32_t addr, msec_t expires, msec_t now) {
    struct Config *conf = getCommonConfig();
    struct HostEntry *h;

    for (h = v->hosts; h; h = h->next) {
        if (h->addr == addr) {
            h->expires = expires;
            h->heard = now;
            return 0;
        }
    }
    if (v->nhosts >= conf->hostLimit) {
        if (!v->overflow)
            my_log(LOG_INFO, 0, "Host limit (%u) reached, host tracking disabled for this group/interface",
                   conf->hostLimit);
        v->overflow = true;
        return 0;
    }
    h = (struct HostEntry *)malloc(sizeof(*h));
    if (h == NULL) {
        v->overflow = true;
        return 0;
    }
    h->addr = addr;
    h->expires = expires;
    h->heard = now;
    h->next = v->hosts;
    v->hosts = h;
    v->nhosts++;
    return 1;
}

static void removeHost(struct VifState *v, uint32_t addr) {
    struct HostEntry **pp, *h;
    for (pp = &v->hosts; (h = *pp); pp = &h->next) {
        if (h->addr == addr) {
            *pp = h->next;
            free(h);
            v->nhosts--;
            return;
        }
    }
}

static uint32_t memberBits(const struct RouteTable *r) {
    uint32_t bits = 0;
    int i;
    for (i = 0; i < MAXVIFS && i < 32; i++)
        if (r->vif[i].expires)
            BIT_SET(bits, i);
    return bits;
}

static uint32_t activeOrCheckingBits(const struct RouteTable *r) {
    uint32_t bits = 0;
    int i;
    for (i = 0; i < MAXVIFS && i < 32; i++)
        if (r->vif[i].expires || r->vif[i].lmqLeft)
            BIT_SET(bits, i);
    return bits;
}

static bool isPassiveRoute(const struct RouteTable *r) {
    return activeOrCheckingBits(r) == 0 &&
           r->upstrState != ROUTESTATE_JOINED &&
           r->upstrJoined == 0 &&
           r->joinRetryAt == 0;
}

/*
 * Evicts the oldest unjoined data-only route so unsolicited upstream
 * multicast traffic can never exhaust memory or starve downstream joins.
 */
static bool evictPassiveRouteIfNeeded(unsigned int maxPassive) {
    struct RouteTable *r, *oldest = NULL;
    unsigned int passive = 0;

    for (r = routing_table; r; r = r->nextroute) {
        if (isPassiveRoute(r)) {
            passive++;
            if (oldest == NULL || r->created < oldest->created)
                oldest = r;
        }
    }
    if (oldest != NULL && passive > maxPassive) {
        removeRoute(oldest);
        return true;
    }
    return false;
}

static void syncRoute(struct RouteTable *r, msec_t now) {
    struct Config *conf = getCommonConfig();
    uint32_t bits = memberBits(r);

    if (bits != r->vifBits) {
        my_log(LOG_DEBUG, 0, "Group %s: forwarding VIFs 0x%08x -> 0x%08x",
               inetFmt(r->group, s1), r->vifBits, bits);
        r->vifBits = bits;
        internUpdateKernelRoute(r, 1);
    }

    if (bits) {
        r->leaveAt = 0;
        if (r->upstrState != ROUTESTATE_JOINED && r->joinRetryAt <= now)
            sendJoinLeaveUpstream(r, 1);
    } else if (r->leaveAt == 0) {
        r->joinRetryAt = 0;
        if (r->upstrState == ROUTESTATE_JOINED || r->upstrJoined) {
            r->leaveAt = now + conf->upstreamLeaveDelay;
        } else {
            unsigned int ttl = conf->queryInterval < PASSIVE_ROUTE_TTL_MS
                             ? conf->queryInterval : PASSIVE_ROUTE_TTL_MS;
            r->leaveAt = now + ttl;
        }
        if (r->leaveAt == 0)
            r->leaveAt = 1;
    }
}

/**
*   Clear all routes from routing table, and alerts Leaves upstream.
*/
void clearAllRoutes(void) {
    struct RouteTable *croute, *remainroute;
    int i;

    for (croute = routing_table; croute; croute = remainroute) {
        remainroute = croute->nextroute;

        my_log(LOG_DEBUG, 0, "Removing route entry for %s", inetFmt(croute->group, s1));

        internUpdateKernelRoute(croute, 0);
        if (croute->upstrState == ROUTESTATE_JOINED || croute->upstrJoined)
            sendJoinLeaveUpstream(croute, 0);

        for (i = 0; i < MAXVIFS; i++)
            freeHosts(&croute->vif[i]);
        free(croute);
    }
    routing_table = NULL;
    routeCount = 0;

    my_log(LOG_NOTICE, 0, "All routes removed. Routing table is empty.");
}

static struct RouteTable *findRoute(uint32_t group) {
    struct RouteTable *croute;

    for (croute = routing_table; croute; croute = croute->nextroute) {
        if (croute->group == group)
            return croute;
        if (croute->group > group)
            break;
    }
    return NULL;
}

static struct RouteTable *createRoute(uint32_t group) {
    struct RouteTable *r, *c;
    int i;

    r = (struct RouteTable *)calloc(1, sizeof(*r));
    if (r == NULL) {
        my_log(LOG_WARNING, 0, "Out of memory creating route for %s", inetFmt(group, s1));
        return NULL;
    }
    r->group = group;
    r->upstrVif = -1;
    for (i = 0; i < MAX_ORIGINS; i++)
        r->originVifs[i] = -1;
    r->upstrState = ROUTESTATE_NOTJOINED;
    r->startDelay = -1;
    r->created = now_ms();

    if (routing_table == NULL || routing_table->group > group) {
        r->nextroute = routing_table;
        if (routing_table)
            routing_table->prevroute = r;
        routing_table = r;
    } else {
        for (c = routing_table; c->nextroute && c->nextroute->group < group; c = c->nextroute)
            ;
        r->nextroute = c->nextroute;
        r->prevroute = c;
        if (c->nextroute)
            c->nextroute->prevroute = r;
        c->nextroute = r;
    }

    routeCount++;
    my_log(LOG_INFO, 0, "Created route table entry for %s", inetFmt(group, s1));
    return r;
}

static unsigned int hostGroupCount(int ifx, uint32_t src) {
    struct RouteTable *r;
    struct HostEntry *h;
    unsigned int n = 0;

    for (r = routing_table; r; r = r->nextroute) {
        if (!r->vif[ifx].expires)
            continue;
        for (h = r->vif[ifx].hosts; h; h = h->next) {
            if (h->addr == src) {
                n++;
                break;
            }
        }
    }
    return n;
}

static int hostTracked(const struct VifState *v, uint32_t src) {
    const struct HostEntry *h;
    for (h = v->hosts; h; h = h->next)
        if (h->addr == src)
            return 1;
    return 0;
}

static void limitRefused(const char *ev, uint32_t group, struct IfDesc *Dp, uint32_t src,
                         unsigned long *counter, unsigned int limit) {
    static msec_t lastLogs[2];
    static unsigned long sinceLogs[2];
    int k = strcmp(ev, "group_limit") ? 1 : 0;
    msec_t now = now_ms();

    (*counter)++;
    sinceLogs[k]++;
    if (lastLogs[k] && now - lastLogs[k] < 10000)
        return;
    if (!k)
        my_log(LOG_WARNING, 0, "Group limit (%u groups) reached: %s from %s refused (%lu refused in the last 10 s). Option maxgroups.",
               limit, inetFmt(group, s1), inetFmt(src, s2), sinceLogs[k]);
    else
        my_log(LOG_WARNING, 0, "%s asks for more than %u groups on %s: %s refused (%lu refused in the last 10 s). Option maxgroupsperhost.",
               inetFmt(src, s1), limit, Dp ? Dp->Name : "?", inetFmt(group, s2), sinceLogs[k]);
    eventLog(ev, group, Dp, src, "\"limit\":%u,\"refused\":%lu", limit, sinceLogs[k]);
    lastLogs[k] = now;
    sinceLogs[k] = 0;
}

/**
*   A membership report for 'group' from host 'src' arrived on VIF 'ifx'.
*/
int insertRoute(uint32_t group, int ifx, uint32_t src, int version) {
    struct RouteTable *r;
    struct IfDesc *Dp;
    struct VifState *v;
    msec_t now = now_ms(), exp;

    if (!IN_MULTICAST(ntohl(group))) {
        my_log(LOG_WARNING, 0, "The group address %s is not a valid Multicast group. Table insert failed.",
            inetFmt(group, s1));
        return 0;
    }

    if (ifx >= MAXVIFS || ifx >= 32) {
        my_log(LOG_WARNING, 0, "The VIF Ix %d is out of range (0-%d). Table insert failed.", ifx, MAXVIFS - 1);
        return 0;
    }

    r = findRoute(group);

    if (ifx >= 0 && src) {
        struct Config *conf = getCommonConfig();
        Dp = getIfByVifIndex((unsigned)ifx);
        if (conf->maxGroupsPerHost && (r == NULL || !hostTracked(&r->vif[ifx], src)) &&
            hostGroupCount(ifx, src) >= conf->maxGroupsPerHost) {
            limitRefused("device_limit", group, Dp, src, &deviceLimitRefused, conf->maxGroupsPerHost);
            return 0;
        }
        if (r == NULL && conf->maxGroups && routeCount >= conf->maxGroups) {
            // Reclaim any passive data-only entry before refusing a real LAN viewer
            evictPassiveRouteIfNeeded(0);
            if (routeCount >= conf->maxGroups) {
                limitRefused("group_limit", group, Dp, src, &groupLimitRefused, conf->maxGroups);
                return 0;
            }
        }
    }

    if (r == NULL && (r = createRoute(group)) == NULL)
        return 0;

    if (ifx >= 0) {
        Dp = getIfByVifIndex((unsigned)ifx);
        v = &r->vif[ifx];
        exp = now + ifGroupMembershipInterval(Dp);

        if (!v->expires) {
            my_log(LOG_INFO, 0, "Group %s: start forwarding on %s (report from %s)",
                   inetFmt(group, s1), Dp ? Dp->Name : "?", inetFmt(src, s2));
            eventLog("forward_start", group, Dp, src, "\"igmp\":%d", version);
        } else if (v->leftBy) {
            eventLog("leave_answered", group, Dp, src, "\"igmp\":%d,\"left\":\"%s\"",
                     version, inetFmt(v->leftBy, s3));
        }

        v->expires = exp;
        v->lmqLeft = 0;
        v->leftBy = 0;
        if (version < 3) {
            if (!v->olderHost || v->olderHost <= now) {
                my_log(LOG_INFO, 0, "Group %s: IGMPv%d host %s on %s, IGMPv2 compatibility",
                       inetFmt(group, s1), version, inetFmt(src, s2), Dp ? Dp->Name : "?");
                eventLog("compat_v2", group, Dp, src, "\"igmp\":%d", version);
            }
            v->olderHost = now + ifGroupMembershipInterval(Dp);
        }
        if (src) {
            if (touchHost(v, src, exp, now))
                eventLog("join", group, Dp, src, "\"igmp\":%d,\"hosts\":%u", version, v->nhosts);
            else if (eventLogReports())
                eventLog("report", group, Dp, src, "\"igmp\":%d", version);
        }
        if (version < 3) {
            struct HostEntry *h;
            for (h = v->hosts; h; h = h->next)
                h->expires = exp;
        }
        r->reports++;
    }

    syncRoute(r, now);
    logRouteTable("Insert Route");
    return 1;
}

/**
*   A leave (IGMPv2 leave or IGMPv3 TO_IN{}) from host 'src' for 'group'
*   arrived on VIF 'ifx'.
*/
void routeLeave(uint32_t group, int ifx, uint32_t src) {
    struct RouteTable *r;
    struct IfDesc *Dp;
    struct VifState *v;
    msec_t now = now_ms();
    unsigned int lmqi, lmqc;
    int mode;
    bool drop, others, alreadyChecking;
    unsigned int nothers = 0;

    if (ifx < 0 || ifx >= MAXVIFS || ifx >= 32)
        return;
    r = findRoute(group);
    if (r == NULL)
        return;
    v = &r->vif[ifx];
    // Note: check !v->expires (even if follow-up lmqLeft > 0 after fast leave)
    // so standard IGMPv3 robustness repeat leaves do not log a duplicate forward_stop.
    if (!v->expires) {
        eventLog("leave", group, getIfByVifIndex((unsigned)ifx), src, "\"action\":\"not_forwarded\"");
        return;
    }

    Dp = getIfByVifIndex((unsigned)ifx);
    mode = ifFastLeave(Dp);
    lmqi = ifLastMemberQueryInterval(Dp);
    lmqc = ifLastMemberQueryCount(Dp);
    alreadyChecking = (v->leftBy != 0);

    removeHost(v, src);
    r->leaves++;

    {
        struct HostEntry *h;
        for (h = v->hosts; h; h = h->next)
            nothers++;
        others = nothers > 0;
    }

    bool v2hosts = ifQueryVersion(Dp) == 2 || (v->olderHost > now);
    bool onUnsafe = (mode == FASTLEAVE_ON) && v2hosts;
    drop = !others && !v->overflow &&
           (mode == FASTLEAVE_ON || mode == FASTLEAVE_AUTO) && !v2hosts;
    if (onUnsafe && !others && !alreadyChecking)
        eventLog("fastleave_downgraded", group, Dp, src,
                 "\"mode\":\"on\",\"reason\":\"igmpv2_hosts\",\"check_ms\":%u", lmqi * lmqc);

    eventLog("leave", group, Dp, src,
             "\"action\":\"%s\",\"others\":%u,\"untracked\":%s,\"mode\":\"%s\",\"compat_v2\":%s,\"check_ms\":%u",
             drop ? "stopped" : others ? "keeps" : "checking", nothers,
             v->overflow ? "true" : "false", fastLeaveName(mode),
             v->olderHost > now ? "true" : "false", drop || others ? 0 : lmqi * lmqc);

    if (drop) {
        my_log(LOG_WARNING, 0, "Group %s: stopped on %s, fast leave (last host %s left, mode %s)",
               inetFmt(group, s1), Dp ? Dp->Name : "?", inetFmt(src, s2), fastLeaveName(mode));
        eventLog("forward_stop", group, Dp, src, "\"reason\":\"fast_leave\"");
        v->expires = 0;
        freeHosts(v);
    } else if (others) {
        my_log(LOG_INFO, 0, "Group %s: leave from %s on %s, still watched by %u other host(s), keeps flowing",
               inetFmt(group, s1), inetFmt(src, s2), Dp ? Dp->Name : "?", nothers);
    } else if (!alreadyChecking) {
        msec_t lmqt = now + (msec_t)lmqi * lmqc;
        my_log(LOG_INFO, 0, "Group %s: leave from %s on %s, checking for other members (%ux%ums)",
               inetFmt(group, s1), inetFmt(src, s2), Dp ? Dp->Name : "?", lmqc, lmqi);
        if (v->expires > lmqt)
            v->expires = lmqt;
        v->leftBy = src;
    }

    if (Dp && lmqc > 0 && (drop || !alreadyChecking) && !others) {
        sendGroupSpecificQuery(Dp, group, v->olderHost > now);
        v->lmqLeft = lmqc - 1;
        v->lmqNext = now + lmqi;
    }

    syncRoute(r, now);
    logRouteTable("Leave");
}

/**
*   IGMPv3 BLOCK_OLD_SOURCES: query the group on this interface to see if any
*   receiver still includes sources (ignored in IGMPv2 compatibility mode per RFC 3376 7.3.2).
*/
void routeBlockSources(uint32_t group, int ifx, uint32_t src) {
    struct RouteTable *r;
    struct IfDesc *Dp;
    struct VifState *v;
    msec_t now = now_ms(), lmqt;
    unsigned int lmqi, lmqc;

    if (ifx < 0 || ifx >= MAXVIFS || ifx >= 32)
        return;
    r = findRoute(group);
    if (r == NULL)
        return;
    v = &r->vif[ifx];
    if (!v->expires || v->olderHost > now || v->leftBy != 0)
        return;

    Dp = getIfByVifIndex((unsigned)ifx);
    if (Dp == NULL || ifQueryVersion(Dp) == 2)
        return;

    lmqi = ifLastMemberQueryInterval(Dp);
    lmqc = ifLastMemberQueryCount(Dp);
    if (lmqc == 0)
        return;

    lmqt = now + (msec_t)lmqi * lmqc;
    if (v->expires > lmqt)
        v->expires = lmqt;
    v->leftBy = src;
    sendGroupSpecificQuery(Dp, group, 0);
    v->lmqLeft = lmqc - 1;
    v->lmqNext = now + lmqi;
}

static void swapOriginSlots(struct RouteTable *r, int a, int b) {
    uint32_t ta = r->originAddrs[a]; r->originAddrs[a] = r->originAddrs[b]; r->originAddrs[b] = ta;
    int tv = r->originVifs[a]; r->originVifs[a] = r->originVifs[b]; r->originVifs[b] = tv;
    uint64_t t1 = r->originRawPkts[a]; r->originRawPkts[a] = r->originRawPkts[b]; r->originRawPkts[b] = t1;
    uint64_t t2 = r->originRawBytes[a]; r->originRawBytes[a] = r->originRawBytes[b]; r->originRawBytes[b] = t2;
    uint64_t t3 = r->originAccPkts[a]; r->originAccPkts[a] = r->originAccPkts[b]; r->originAccPkts[b] = t3;
    uint64_t t4 = r->originAccBytes[a]; r->originAccBytes[a] = r->originAccBytes[b]; r->originAccBytes[b] = t4;
    msec_t tw = r->originWrongVifAt[a]; r->originWrongVifAt[a] = r->originWrongVifAt[b]; r->originWrongVifAt[b] = tw;
    bool tc = r->originCounted[a]; r->originCounted[a] = r->originCounted[b]; r->originCounted[b] = tc;
}

/*
 * Accumulates 64-bit packet and byte totals across 32-bit unsigned long
 * SIOCGETSGCNT wraparounds and origin replacements.
 */
static int sampleRouteCounters(struct RouteTable *r, uint64_t *outPkts, uint64_t *outBytes) {
    uint64_t totalPkts = r->evictedPkts, totalBytes = r->evictedBytes;
    int i, counted = (r->evictedPkts > 0 || r->evictedBytes > 0) ? 1 : 0;

    for (i = 0; i < MAX_ORIGINS; i++) {
        uint64_t p = 0, b = 0;
        if (!r->originAddrs[i] || r->originVifs[i] < 0)
            continue;
        if (getSGCount(r->originAddrs[i], r->group, &p, &b) != 0)
            continue;
        counted = 1;
        if (!r->originCounted[i]) {
            r->originCounted[i] = true;
            r->originAccPkts[i] += p;
            r->originAccBytes[i] += b;
        } else {
            if (p >= r->originRawPkts[i])
                r->originAccPkts[i] += (p - r->originRawPkts[i]);
            else if (r->originRawPkts[i] <= 0xffffffffULL && r->originRawPkts[i] > 0x80000000ULL)
                r->originAccPkts[i] += (0x100000000ULL - r->originRawPkts[i]) + p;
            else
                r->originAccPkts[i] += p;

            if (b >= r->originRawBytes[i])
                r->originAccBytes[i] += (b - r->originRawBytes[i]);
            else if (r->originRawBytes[i] <= 0xffffffffULL && r->originRawBytes[i] > 0x80000000ULL)
                r->originAccBytes[i] += (0x100000000ULL - r->originRawBytes[i]) + b;
            else
                r->originAccBytes[i] += b;
        }
        r->originRawPkts[i] = p;
        r->originRawBytes[i] = b;
        totalPkts += r->originAccPkts[i];
        totalBytes += r->originAccBytes[i];
    }
    if (outPkts)
        *outPkts = totalPkts;
    if (outBytes)
        *outBytes = totalBytes;
    return counted;
}

/**
*   Activates a route upon kernel IGMPMSG_NOCACHE or IGMPMSG_WRONGVIF upcall.
*/
int activateRoute(uint32_t group, uint32_t originAddr, int upstrVif, bool wrongVif) {
    struct RouteTable *croute;
    struct Config *conf = getCommonConfig();
    msec_t now = now_ms();
    int i;

    croute = findRoute(group);
    if (croute == NULL) {
        if (wrongVif)
            return 0;
        // Cap unjoined passive entries and never exceed maxGroups
        evictPassiveRouteIfNeeded(MAX_PASSIVE_ROUTES - 1);
        if (conf->maxGroups && routeCount >= conf->maxGroups) {
            if (!evictPassiveRouteIfNeeded(0) && routeCount >= conf->maxGroups)
                return 0;
        }
        my_log(LOG_DEBUG, 0, "No table entry for %s [From: %s]. Inserting route.",
            inetFmt(group, s1), inetFmt(originAddr, s2));
        croute = createRoute(group);
        if (croute == NULL)
            return 0;
    }

    if (originAddr > 0) {
        for (i = 0; i < MAX_ORIGINS; i++) {
            if (croute->originAddrs[i] == originAddr || croute->originAddrs[i] == 0)
                break;
        }

        if (wrongVif) {
            struct IfDesc *inIf = getIfByVifIndex((unsigned)upstrVif);
            if (i >= MAX_ORIGINS || croute->originAddrs[i] != originAddr)
                return 0;
            if (croute->originVifs[i] == upstrVif)
                return 0;
            if (!groupAllowedOn(inIf, group))
                return 0;
            // Cooldown prevents MFC thrashing if two upstreams carry duplicate feeds
            if (!croute->stalledSince && croute->originWrongVifAt[i] &&
                now - croute->originWrongVifAt[i] < WRONGVIF_COOLDOWN_MS)
                return 0;
            sampleRouteCounters(croute, NULL, NULL);
            if (croute->originVifs[i] >= 0)
                internUpdateSingleOrigin(croute, originAddr, croute->originVifs[i], 0);
            croute->originVifs[i] = upstrVif;
            croute->originRawPkts[i] = 0;
            croute->originRawBytes[i] = 0;
            croute->originCounted[i] = false;
            croute->originWrongVifAt[i] = now;
        } else {
            if (i == MAX_ORIGINS) {
                i = MAX_ORIGINS - 1;
                my_log(LOG_WARNING, 0, "Too many origins for route %s; replacing %s with %s",
                    inetFmt(croute->group, s1),
                    inetFmt(croute->originAddrs[i], s2),
                    inetFmt(originAddr, s3));
                sampleRouteCounters(croute, NULL, NULL);
                croute->evictedPkts += croute->originAccPkts[i];
                croute->evictedBytes += croute->originAccBytes[i];
                if (croute->originVifs[i] >= 0)
                    internUpdateSingleOrigin(croute, croute->originAddrs[i], croute->originVifs[i], 0);
                croute->originAccPkts[i] = 0;
                croute->originAccBytes[i] = 0;
                croute->originRawPkts[i] = 0;
                croute->originRawBytes[i] = 0;
                croute->originCounted[i] = false;
            } else if (croute->originAddrs[i] == originAddr &&
                       croute->originVifs[i] >= 0 && croute->originVifs[i] != upstrVif) {
                sampleRouteCounters(croute, NULL, NULL);
                internUpdateSingleOrigin(croute, originAddr, croute->originVifs[i], 0);
                croute->originRawPkts[i] = 0;
                croute->originRawBytes[i] = 0;
                croute->originCounted[i] = false;
            }

            croute->originAddrs[i] = originAddr;
            croute->originVifs[i] = upstrVif;
            croute->originWrongVifAt[i] = now;
        }

        while (i > 0) {
            swapOriginSlots(croute, i - 1, i);
            i--;
        }
    }
    croute->upstrVif = croute->originVifs[0] >= 0 ? croute->originVifs[0] : upstrVif;

    if (originAddr > 0 && croute->joinedAt && croute->startDelay < 0) {
        croute->startDelay = (int)(now - croute->joinedAt);
        eventLog("first_packet", croute->group, getIfByVifIndex((unsigned)croute->upstrVif), originAddr,
                 "\"delay_ms\":%d", croute->startDelay);
    }

    internUpdateKernelRoute(croute, 1);
    syncRoute(croute, now);

    logRouteTable("Activate Route");
    return 1;
}

/**
*   Stops forwarding on a downstream VIF that was disabled or changed role.
*/
void routeDropDownstreamVif(unsigned int vifIdx) {
    struct RouteTable *r;
    msec_t now = now_ms();

    if (vifIdx >= MAXVIFS || vifIdx >= 32)
        return;

    for (r = routing_table; r; r = r->nextroute) {
        struct VifState *v = &r->vif[vifIdx];
        if (!v->expires && !v->lmqLeft)
            continue;
        if (v->expires)
            eventLog("forward_stop", r->group, getIfByVifIndex(vifIdx), 0, "\"reason\":\"config_reload\"");
        v->expires = 0;
        v->lmqLeft = 0;
        v->leftBy = 0;
        v->olderHost = 0;
        freeHosts(v);
        syncRoute(r, now);
    }
}

/**
*   Reconciles upstream memberships, filters, and kernel MFC routes after a live SIGHUP reload.
*/
void routeTableOnReload(const int oldUpStreamIfIdx[MAX_UPS_VIFS]) {
    struct RouteTable *r;
    msec_t now = now_ms();
    int i, j;

    for (r = routing_table; r; r = r->nextroute) {
        uint32_t newJoined = 0;

        // Remap joined upstream slots; leave any upstream removed from config
        for (i = 0; i < MAX_UPS_VIFS && oldUpStreamIfIdx[i] != -1; i++) {
            int oldIx = oldUpStreamIfIdx[i];
            int newSlot = -1;
            struct IfDesc *upIf;

            if (!BIT_TST(r->upstrJoined, i))
                continue;
            for (j = 0; j < MAX_UPS_VIFS && upStreamIfIdx[j] != -1; j++) {
                if (upStreamIfIdx[j] == oldIx) {
                    newSlot = j;
                    break;
                }
            }
            upIf = getIfByIx((unsigned)oldIx);
            if (newSlot >= 0 && upIf && upIf->state == IF_STATE_UPSTREAM &&
                groupAllowedOn(upIf, r->group)) {
                BIT_SET(newJoined, newSlot);
            } else if (upIf) {
                my_log(LOG_INFO, 0, "Leaving group %s on former/filtered upstream %s",
                       inetFmt(r->group, s1), upIf->Name);
                k_leave(upIf, r->group);
                eventLog("upstream_leave", r->group, upIf, 0, NULL);
            }
        }
        r->upstrJoined = newJoined;

        // Drop origin entries belonging to interfaces that are no longer upstream
        for (i = 0; i < MAX_ORIGINS; i++) {
            if (!r->originAddrs[i] || r->originVifs[i] < 0)
                continue;
            struct IfDesc *oIf = getIfByVifIndex((unsigned)r->originVifs[i]);
            if (oIf == NULL || oIf->state != IF_STATE_UPSTREAM ||
                !isAdressValidForIf(oIf, r->originAddrs[i])) {
                internUpdateSingleOrigin(r, r->originAddrs[i], r->originVifs[i], 0);
                r->evictedPkts += r->originAccPkts[i];
                r->evictedBytes += r->originAccBytes[i];
                r->originAddrs[i] = 0;
                r->originVifs[i] = -1;
                r->originAccPkts[i] = r->originAccBytes[i] = 0;
                r->originRawPkts[i] = r->originRawBytes[i] = 0;
                r->originCounted[i] = false;
            }
        }
        // Compact origin slots so slot 0 remains valid when others survive
        for (i = 0; i < MAX_ORIGINS; i++) {
            if (r->originAddrs[i] == 0) {
                for (j = i + 1; j < MAX_ORIGINS; j++) {
                    if (r->originAddrs[j] != 0) {
                        swapOriginSlots(r, i, j);
                        break;
                    }
                }
            }
        }
        r->upstrVif = r->originAddrs[0] ? r->originVifs[0] : -1;

        // Apply new downstream whitelists / blacklists to active memberships
        for (i = 0; i < MAXVIFS && i < 32; i++) {
            struct VifState *v = &r->vif[i];
            struct IfDesc *Dp;
            if (!v->expires && !v->lmqLeft)
                continue;
            Dp = getIfByVifIndex((unsigned)i);
            if (Dp == NULL || Dp->state != IF_STATE_DOWNSTREAM || !groupAllowedOn(Dp, r->group)) {
                if (v->expires)
                    eventLog("forward_stop", r->group, Dp, 0, "\"reason\":\"config_reload\"");
                v->expires = 0;
                v->lmqLeft = 0;
                v->leftBy = 0;
                v->olderHost = 0;
                freeHosts(v);
            }
        }

        // Force upstream join check in case a new second upstream was added
        if (memberBits(r)) {
            r->upstrState = ROUTESTATE_NOTJOINED;
            r->joinRetryAt = 0;
        } else if (!r->upstrJoined) {
            r->upstrState = ROUTESTATE_NOTJOINED;
        }
        r->vifBits = memberBits(r);
        internUpdateKernelRoute(r, 1);
        syncRoute(r, now);
    }
}

static void removeRoute(struct RouteTable* croute) {
    int i;

    my_log(LOG_INFO, 0, "Removing group %s from table.", inetFmt(croute->group, s1));

    internUpdateKernelRoute(croute, 0);

    if (croute->upstrState == ROUTESTATE_JOINED || croute->upstrJoined)
        sendJoinLeaveUpstream(croute, 0);

    if (croute->prevroute == NULL) {
        if (croute->nextroute != NULL)
            croute->nextroute->prevroute = NULL;
        routing_table = croute->nextroute;
    } else {
        croute->prevroute->nextroute = croute->nextroute;
        if (croute->nextroute != NULL)
            croute->nextroute->prevroute = croute->prevroute;
    }

    for (i = 0; i < MAXVIFS; i++)
        freeHosts(&croute->vif[i]);
    free(croute);
    if (routeCount)
        routeCount--;

    logRouteTable("Remove route");
}

static inline void minDeadline(msec_t *next, msec_t t) {
    if (t && (*next == 0 || t < *next))
        *next = t;
}

#define STALL_SAMPLE_MS 2000
#define STALL_MIN_BPS   500000

static void stallCheck(struct RouteTable *r, msec_t now, msec_t *next) {
    unsigned int timeout = getCommonConfig()->stallTimeout;
    uint64_t total = 0;
    int counted;

    if (!timeout || r->upstrState != ROUTESTATE_JOINED || !r->upstrJoined ||
        !r->vifBits || r->upstrVif < 0) {
        r->stalledSince = 0;
        r->lastBytesAt = 0;
        r->sampleAt = 0;
        r->peakBps = 0;
        return;
    }
    if (r->sampleAt && now - r->sampleAt < STALL_SAMPLE_MS) {
        minDeadline(next, r->sampleAt + STALL_SAMPLE_MS);
        return;
    }
    r->sampleAt = now;
    minDeadline(next, now + STALL_SAMPLE_MS);

    counted = sampleRouteCounters(r, NULL, &total);
    if (!counted)
        return;

    if (!r->lastBytesAt || total < r->lastBytes) {
        r->lastBytes = total;
        r->lastBytesAt = now;
        return;
    }
    if (total > r->lastBytes && now > r->lastBytesAt) {
        uint64_t bps = (total - r->lastBytes) * 8000 / (now - r->lastBytesAt);
        if (bps > r->peakBps)
            r->peakBps = bps;
        if (r->stalledSince) {
            unsigned int s = (unsigned int)((now - r->stalledSince) / 1000);
            my_log(LOG_NOTICE, 0, "Group %s: data from the provider again after %us",
                   inetFmt(r->group, s1), s);
            eventLog("stream_resumed", r->group, getIfByVifIndex((unsigned)r->upstrVif), 0,
                     "\"stalled_s\":%u", s);
            r->stalledSince = 0;
        }
        r->lastBytes = total;
        r->lastBytesAt = now;
    } else if (!r->stalledSince && r->peakBps >= STALL_MIN_BPS &&
               now - r->lastBytesAt >= timeout) {
        unsigned int s = (unsigned int)((now - r->lastBytesAt) / 1000);
        struct IfDesc *up = getIfByVifIndex((unsigned)r->upstrVif);
        r->stalledSince = r->lastBytesAt;
        my_log(LOG_WARNING, 0, "Group %s: no data from the provider on %s for %us, devices are still receiving it",
               inetFmt(r->group, s1), up ? up->Name : "?", s);
        eventLog("stream_stalled", r->group, up, 0, "\"silent_s\":%u", s);
    }
}

msec_t routeTableTick(msec_t now) {
    struct Config *conf = getCommonConfig();
    struct RouteTable *r, *nr;
    msec_t next = 0;
    int i;

    for (r = routing_table; r; r = nr) {
        nr = r->nextroute;

        for (i = 0; i < MAXVIFS && i < 32; i++) {
            struct VifState *v = &r->vif[i];
            struct HostEntry **pp, *h;

            if (!v->expires && !v->lmqLeft)
                continue;

            for (pp = &v->hosts; (h = *pp); ) {
                if (h->expires <= now) {
                    my_log(LOG_DEBUG, 0, "Group %s: host %s timed out",
                           inetFmt(r->group, s1), inetFmt(h->addr, s2));
                    eventLog("host_timeout", r->group, getIfByVifIndex((unsigned)i), h->addr, NULL);
                    *pp = h->next;
                    free(h);
                    v->nhosts--;
                } else {
                    minDeadline(&next, h->expires);
                    pp = &h->next;
                }
            }
            if (v->overflow && v->nhosts == 0)
                v->overflow = false;
            else if (v->overflow && conf->hostLimit > 1 && v->nhosts <= conf->hostLimit / 2)
                v->overflow = false;

            if (v->lmqLeft && v->lmqNext <= now) {
                struct IfDesc *Dp = getIfByVifIndex((unsigned)i);
                if (Dp)
                    sendGroupSpecificQuery(Dp, r->group, v->olderHost > now);
                v->lmqLeft--;
                v->lmqNext = now + ifLastMemberQueryInterval(Dp);
            }
            if (v->lmqLeft)
                minDeadline(&next, v->lmqNext);

            if (v->expires && v->expires <= now) {
                struct IfDesc *Dp = getIfByVifIndex((unsigned)i);
                if (v->leftBy) {
                    my_log(r->originAddrs[0] ? LOG_WARNING : LOG_INFO, 0, "Group %s: stopped on %s, no member answered after leave from %s",
                           inetFmt(r->group, s1), Dp ? Dp->Name : "?", inetFmt(v->leftBy, s2));
                    eventLog("forward_stop", r->group, Dp, v->leftBy, "\"reason\":\"no_answer\"");
                } else {
                    my_log(r->originAddrs[0] ? LOG_WARNING : LOG_INFO, 0, "Group %s: stopped on %s, no report for %us (membership timeout)",
                           inetFmt(r->group, s1), Dp ? Dp->Name : "?", ifGroupMembershipInterval(Dp) / 1000);
                    eventLog("forward_stop", r->group, Dp, 0, "\"reason\":\"timeout\",\"timeout_s\":%u",
                             ifGroupMembershipInterval(Dp) / 1000);
                }
                v->leftBy = 0;
                v->expires = 0;
                v->lmqLeft = 0;
                v->olderHost = 0;
                freeHosts(v);
            }
            if (v->expires)
                minDeadline(&next, v->expires);
        }

        syncRoute(r, now);
        stallCheck(r, now, &next);

        if (r->leaveAt && r->leaveAt <= now)
            removeRoute(r);
        else {
            minDeadline(&next, r->leaveAt);
            minDeadline(&next, r->joinRetryAt);
        }
    }
    return next;
}

static int internUpdateSingleOrigin(struct RouteTable *route, uint32_t origin, int inVif, int activate) {
    struct MRouteDesc mrDesc;
    struct IfDesc *Dp;
    unsigned Ix;

    if (origin == 0 || inVif < 0)
        return 0;

    mrDesc.McAdr.s_addr     = route->group;
    mrDesc.OriginAdr.s_addr = origin;
    memset(mrDesc.TtlVc, 0, sizeof(mrDesc.TtlVc));
    mrDesc.InVif = (short)inVif;

    for (Ix = 0; (Dp = getIfByIx(Ix)); Ix++) {
        if (Dp->state == IF_STATE_UPSTREAM)
            continue;
        if (Dp->index < 32 && BIT_TST(route->vifBits, Dp->index))
            mrDesc.TtlVc[Dp->index] = Dp->threshold;
    }

    if (activate)
        return addMRoute(&mrDesc);
    return delMRoute(&mrDesc);
}

static int internUpdateKernelRoute(struct RouteTable *route, int activate) {
    int i;
    for (i = 0; i < MAX_ORIGINS; i++) {
        int vif = route->originVifs[i] >= 0 ? route->originVifs[i] : route->upstrVif;
        if (route->originAddrs[i] == 0 || vif < 0)
            continue;
        internUpdateSingleOrigin(route, route->originAddrs[i], vif, activate);
    }
    return 1;
}

static void logRouteTable(const char *header) {
    struct RouteTable *croute;
    unsigned rcount = 0;

    if (LogLevel < LOG_DEBUG)
        return;

    my_log(LOG_DEBUG, 0, "Current routing table (%s):", header);
    for (croute = routing_table; croute; croute = croute->nextroute, rcount++) {
        my_log(LOG_DEBUG, 0, "#%u: %s src %s, %s, OutVifs 0x%08x",
            rcount, inetFmt(croute->group, s1),
            croute->originAddrs[0] ? inetFmt(croute->originAddrs[0], s2) : "-",
            croute->upstrState == ROUTESTATE_JOINED ? "joined" : "not joined",
            croute->vifBits);
    }
    if (!rcount)
        my_log(LOG_DEBUG, 0, "No routes in table...");
}

/*
 * JSON status
 */
static void jsonStr(FILE *f, const char *s) {
    fputc('"', f);
    for (; s && *s; s++) {
        if (*s == '"' || *s == '\\')
            fputc('\\', f);
        if ((unsigned char)*s >= 0x20)
            fputc(*s, f);
    }
    fputc('"', f);
}

static long long remainMs(msec_t t, msec_t now) {
    if (!t)
        return -1;
    return t > now ? (long long)(t - now) : 0;
}

void routeTableDumpJson(FILE *f, msec_t now) {
    struct Config *conf = getCommonConfig();
    struct RouteTable *r;
    struct IfDesc *Dp;
    unsigned Ix;
    int i, first;
    char buf[32];

    fprintf(f, "{\"daemon\":\"igmpproxy-plus\",\"version\":\"%s\",\"uptime_ms\":%llu,"
               "\"upstream_join_failures\":%lu,\"group_count\":%u,\"group_limit_refused\":%lu,"
               "\"device_limit_refused\":%lu,",
            PACKAGE_VERSION, (unsigned long long)(now - startTime), upstreamJoinFailures,
            routeCount, groupLimitRefused, deviceLimitRefused);

    fprintf(f, "\"config\":{\"robustness\":%u,\"query_interval_ms\":%u,"
               "\"query_response_interval_ms\":%u,\"startup_query_interval_ms\":%u,"
               "\"last_member_query_interval_ms\":%u,\"last_member_query_count\":%u,"
               "\"fastleave\":\"%s\",\"upstream_leave_delay_ms\":%u,\"host_limit\":%u,"
               "\"query_version\":%u,\"querier_election\":%s,\"stall_timeout_ms\":%u,"
               "\"max_groups\":%u,\"max_groups_per_host\":%u},",
            conf->robustnessValue, conf->queryInterval, conf->queryResponseInterval,
            conf->startupQueryInterval, conf->lastMemberQueryInterval,
            conf->lastMemberQueryCount, fastLeaveName(conf->fastLeave),
            conf->upstreamLeaveDelay, conf->hostLimit, conf->queryVersion,
            conf->querierElection ? "true" : "false", conf->stallTimeout,
            conf->maxGroups, conf->maxGroupsPerHost);

    fputs("\"interfaces\":[", f);
    first = 1;
    for (Ix = 0; (Dp = getIfByIx(Ix)); Ix++) {
        const char *st;
        if (!Dp->InAdr.s_addr || (Dp->Flags & IFF_LOOPBACK))
            continue;
        switch (Dp->state) {
        case IF_STATE_UPSTREAM:   st = "upstream"; break;
        case IF_STATE_DOWNSTREAM: st = "downstream"; break;
        case IF_STATE_QUERIER:    st = "querier"; break;
        case IF_STATE_DISABLED:   continue;
        default:                  st = "hidden"; break;
        }
        fprintf(f, "%s{\"name\":", first ? "" : ",");
        jsonStr(f, Dp->Name);
        fprintf(f, ",\"address\":\"%s\",\"vif\":%d,\"state\":\"%s\"",
                inetFmt(Dp->InAdr.s_addr, buf), (int)Dp->index, st);
        if (Dp->state == IF_STATE_DOWNSTREAM || Dp->state == IF_STATE_QUERIER) {
            fprintf(f, ",\"querier_election\":%s,\"querier\":",
                    ifQuerierElection(Dp) ? "true" : "false");
            if (Dp->otherQuerierUntil > now)
                fprintf(f, "\"%s\"", inetFmt(Dp->otherQuerier, buf));
            else
                fputs("\"self\"", f);
        }
        if (Dp->state == IF_STATE_DOWNSTREAM || Dp->state == IF_STATE_QUERIER)
            fprintf(f, ",\"fastleave\":\"%s\",\"last_member_query_interval_ms\":%u,"
                       "\"last_member_query_count\":%u,\"group_membership_interval_ms\":%u,"
                       "\"query_version\":%u",
                    fastLeaveName(ifFastLeave(Dp)), ifLastMemberQueryInterval(Dp),
                    ifLastMemberQueryCount(Dp), ifGroupMembershipInterval(Dp),
                    ifQueryVersion(Dp));
        if (Dp->state == IF_STATE_QUERIER)
            querierGroupsJson(f, Dp, now);
        fputc('}', f);
        first = 0;
    }
    fputs("],\"groups\":[", f);

    for (r = routing_table; r; r = r->nextroute) {
        int j, firstSrc = 1, firstMember = 1;
        struct IfDesc *up = r->upstrVif >= 0 ? getIfByVifIndex((unsigned)r->upstrVif) : NULL;

        fprintf(f, "%s{\"group\":\"%s\",\"upstream\":\"%s\",\"upstream_if\":",
                r == routing_table ? "" : ",", inetFmt(r->group, buf),
                r->upstrState == ROUTESTATE_JOINED ? "joined" : "not-joined");
        if (up) jsonStr(f, up->Name); else fputs("null", f);
        fprintf(f, ",\"age_ms\":%llu,\"reports\":%lu,\"leaves\":%lu,\"leave_in_ms\":%lld,\"start_delay_ms\":%d,\"stalled_ms\":%lld,\"sources\":[",
                (unsigned long long)(now - r->created), r->reports, r->leaves,
                remainMs(r->leaveAt, now), r->startDelay,
                r->stalledSince ? (long long)(now - r->stalledSince) : -1LL);
        {
            uint64_t pk = 0, by = 0;
            int counted;
            for (j = 0; j < MAX_ORIGINS; j++) {
                if (!r->originAddrs[j])
                    continue;
                fprintf(f, "%s\"%s\"", firstSrc ? "" : ",", inetFmt(r->originAddrs[j], buf));
                firstSrc = 0;
            }
            fputs("]", f);
            counted = sampleRouteCounters(r, &pk, &by);
            if (counted)
                fprintf(f, ",\"packets\":%llu,\"bytes\":%llu",
                        (unsigned long long)pk, (unsigned long long)by);
        }
        fputs(",\"members\":[", f);

        for (i = 0; i < MAXVIFS && i < 32; i++) {
            struct VifState *v = &r->vif[i];
            struct HostEntry *h;
            struct IfDesc *Dv;
            int firstHost = 1;

            if (!v->expires && !v->lmqLeft)
                continue;
            Dv = getIfByVifIndex((unsigned)i);
            fprintf(f, "%s{\"interface\":", firstMember ? "" : ",");
            jsonStr(f, Dv ? Dv->Name : "?");
            fprintf(f, ",\"forwarding\":%s,\"expires_in_ms\":%lld,\"last_member_queries_left\":%u,"
                       "\"hosts_untracked\":%s,\"compat\":\"%s\",\"hosts\":[",
                    v->expires ? "true" : "false", remainMs(v->expires, now), v->lmqLeft,
                    v->overflow ? "true" : "false",
                    (ifQueryVersion(Dv) == 2 || v->olderHost > now) ? "v2" : "v3");
            for (h = v->hosts; h; h = h->next) {
                fprintf(f, "%s{\"address\":\"%s\",\"expires_in_ms\":%lld,\"heard_ms_ago\":%llu}",
                        firstHost ? "" : ",", inetFmt(h->addr, buf), remainMs(h->expires, now),
                        (unsigned long long)(now - h->heard));
                firstHost = 0;
            }
            fputs("]}", f);
            firstMember = 0;
        }
        fputs("]}", f);
    }
    fputs("]}\n", f);
}
