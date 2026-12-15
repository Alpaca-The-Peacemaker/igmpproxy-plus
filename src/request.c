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
*   request.c
*
*   Functions for receiving and processing IGMP requests and queries.
*/

#include "igmpproxy.h"

static void sendQuery(struct IfDesc *Dp, uint32_t dst, uint32_t group, unsigned int maxRespMs, int forceV2);
static void querierLeave(struct IfDesc *Dp, uint32_t group);
static void querierReport(struct IfDesc *Dp, uint32_t group, uint32_t src);
static msec_t querierGroupsTick(msec_t now);
static unsigned int igmpv3Decode(unsigned char c);

/**
*   Handles incoming membership reports, and
*   appends them to the routing table.
*/
void acceptGroupReport(uint32_t src, uint32_t group, int version) {
    struct IfDesc  *sourceVif;

    if (!IN_MULTICAST(ntohl(group))) {
        my_log(LOG_WARNING, 0, "The group address %s is not a valid Multicast group.",
            inetFmt(group, s1));
        return;
    }

    if (linkLocalGroup(group)) {
        my_log(LOG_DEBUG, 0, "Ignoring link-local group %s", inetFmt(group, s1));
        return;
    }

    sourceVif = getIfByAddress(src);
    if (sourceVif == NULL) {
        my_log(LINKLOCAL_SRC(src) ? LOG_INFO : LOG_WARNING, 0, "No interfaces found for source %s",
            inetFmt(src, s1));
        return;
    }

    if (sourceVif->InAdr.s_addr == src) {
        my_log(LOG_DEBUG, 0, "The IGMP message was from myself. Ignoring.");
        return;
    }

    if (sourceVif->state == IF_STATE_QUERIER) {
        if (eventLogReports())
            eventLog("report", group, sourceVif, src, "\"igmp\":%d,\"role\":\"querier\"", version);
        querierReport(sourceVif, group, src);
        return;
    }

    if (sourceVif->state != IF_STATE_DOWNSTREAM) {
        my_log(LOG_INFO, 0, "Membership report was received on %s. Ignoring.",
            sourceVif->state == IF_STATE_UPSTREAM ? "the upstream interface" : "a disabled interface");
        return;
    }

    if (!groupAllowedOn(sourceVif, group)) {
        my_log(LOG_INFO, 0, "The group address %s may not be requested from this interface. Ignoring.",
               inetFmt(group, s1));
        return;
    }

    my_log(LOG_DEBUG, 0, "Report for %s from %s on %s (VIF %d)",
        inetFmt(group, s1), inetFmt(src, s2), sourceVif->Name, sourceVif->index);
    insertRoute(group, sourceVif->index, src, version);
}

/**
*   Receives and handles a group leave message (IGMPv2 leave or IGMPv3 TO_IN{}).
*/
void acceptLeaveMessage(uint32_t src, uint32_t group) {
    struct IfDesc   *sourceVif;

    if (!IN_MULTICAST(ntohl(group))) {
        my_log(LOG_WARNING, 0, "The group address %s is not a valid Multicast group.",
            inetFmt(group, s1));
        return;
    }

    if (linkLocalGroup(group)) {
        my_log(LOG_DEBUG, 0, "Ignoring link-local group %s", inetFmt(group, s1));
        return;
    }

    sourceVif = getIfByAddress(src);
    if (sourceVif == NULL) {
        my_log(LINKLOCAL_SRC(src) ? LOG_INFO : LOG_WARNING, 0, "No interfaces found for source %s",
            inetFmt(src, s1));
        return;
    }

    if (sourceVif->InAdr.s_addr == src)
        return;

    if (sourceVif->state == IF_STATE_QUERIER) {
        eventLog("leave", group, sourceVif, src, "\"role\":\"querier\"");
        querierLeave(sourceVif, group);
        return;
    }

    if (sourceVif->state != IF_STATE_DOWNSTREAM) {
        my_log(LOG_DEBUG, 0, "The found if for %s was not downstream. Ignoring leave request.",
               inetFmt(src, s1));
        return;
    }

    my_log(LOG_DEBUG, 0, "Leave for %s from %s on %s",
        inetFmt(group, s1), inetFmt(src, s2), sourceVif->Name);
    routeLeave(group, sourceVif->index, src);
}

/**
*   IGMPv3 BLOCK_OLD_SOURCES: sent when an INCLUDE({S}) receiver leaves a
*   source-specific stream (RFC 3376 5.1). Triggers a group-specific query
*   check so forwarding stops within LMQC*LMQI if no sources remain wanted.
*/
void acceptBlockSources(uint32_t src, uint32_t group) {
    struct IfDesc *sourceVif;

    if (!IN_MULTICAST(ntohl(group)) || linkLocalGroup(group))
        return;
    sourceVif = getIfByAddress(src);
    if (sourceVif == NULL || sourceVif->InAdr.s_addr == src)
        return;
    if (sourceVif->state == IF_STATE_QUERIER) {
        querierLeave(sourceVif, group);
        return;
    }
    if (sourceVif->state != IF_STATE_DOWNSTREAM)
        return;
    routeBlockSources(group, sourceVif->index, src);
}

/**
*   Converts milliseconds into an IGMPv2 max response code (1/10 s).
*/
static int maxRespCode(unsigned int ms) {
    unsigned int code = (ms + 99) / 100;
    if (code < 1)
        code = 1;
    if (code > 255)
        code = 255;
    return (int)code;
}

/**
*   RFC 3376 4.1.1 / 4.1.7: values from 128 on use an 8 bit floating point
*   format, value = (mant | 0x10) << (exp + 3).
*   Max Resp Code rounds down (hosts answer before our deadline);
*   QQIC rounds up (snooping switches never expire ports before our next query).
*/
static int igmpv3CodeFloor(unsigned int v) {
    unsigned int exp = 0;

    if (v < 128)
        return (int)v;
    while (exp < 7 && (v >> (exp + 3)) > 0x1f)
        exp++;
    if ((v >> (exp + 3)) > 0x1f)
        return 0xff;
    return (int)(0x80 | (exp << 4) | ((v >> (exp + 3)) & 0x0f));
}

static int igmpv3CodeCeil(unsigned int v) {
    int c = igmpv3CodeFloor(v);
    if (c < 0xff && igmpv3Decode((unsigned char)c) < v)
        c++;
    return c;
}

/**
*   Sends a membership query on one interface: general (group 0) or group
*   specific. IGMPv3 queries (RFC 3376 4.1) add S/QRV, QQIC and a zero
*   source count after the IGMPv2 header.
*/
static void sendQuery(struct IfDesc *Dp, uint32_t dst, uint32_t group, unsigned int maxRespMs, int forceV2) {
    struct Config *conf = getCommonConfig();
    unsigned int tenths = (maxRespMs + 99) / 100;

    if (tenths < 1)
        tenths = 1;

    if (ifQueryVersion(Dp) == 3 && !forceV2) {
        unsigned char *data = (unsigned char *)send_buf + IP_HEADER_RAOPT_LEN + IGMP_MINLEN;
        unsigned int qrv = Dp->robustness ? Dp->robustness : conf->robustnessValue;

        data[0] = (unsigned char)(qrv > 7 ? 0 : qrv);          /* Resv | S=0 | QRV */
        data[1] = (unsigned char)igmpv3CodeCeil(conf->queryInterval / 1000); /* QQIC */
        data[2] = 0;                                            /* number of sources */
        data[3] = 0;
        sendIgmp(Dp->InAdr.s_addr, dst, IGMP_MEMBERSHIP_QUERY,
                 igmpv3CodeFloor(tenths), group, 4, Dp->ifIndex);
    } else {
        sendIgmp(Dp->InAdr.s_addr, dst, IGMP_MEMBERSHIP_QUERY,
                 maxRespCode(maxRespMs), group, 0, Dp->ifIndex);
    }
}

/**
*   Group specific queries go out in IGMPv2 format when an IGMPv1/v2 host
*   reported the group on this interface (forceV2): some IPTV set-top boxes
*   do not answer IGMPv3 group specific queries.
*/
void sendGroupSpecificQuery(struct IfDesc *Dp, uint32_t group, int forceV2) {
    unsigned int lmqi = ifLastMemberQueryInterval(Dp);

    if (!Dp->InAdr.s_addr || (Dp->state != IF_STATE_DOWNSTREAM && Dp->state != IF_STATE_QUERIER))
        return;

    sendQuery(Dp, group, group, lmqi, forceV2);

    my_log(LOG_DEBUG, 0, "Sent group specific query for %s on %s. Max resp: %ums",
           inetFmt(group, s1), Dp->Name, lmqi);
    eventLog("query", group, Dp, 0, "\"kind\":\"group\",\"igmp\":%d,\"max_resp_ms\":%u",
             (ifQueryVersion(Dp) == 3 && !forceV2) ? 3 : 2, lmqi);
}

/**
*   Sends a general query on one downstream or querier interface.
*/
void sendGeneralQueryOnIf(struct IfDesc *Dp, const char *why) {
    struct Config *conf = getCommonConfig();

    if (!Dp || !Dp->InAdr.s_addr || (Dp->Flags & IFF_LOOPBACK) ||
        (Dp->state != IF_STATE_DOWNSTREAM && Dp->state != IF_STATE_QUERIER))
        return;

    sendQuery(Dp, allhosts_group, 0, conf->queryResponseInterval, 0);

    my_log(LOG_DEBUG, 0, "Sent membership query from %s ifIndex %d to %s. Max resp: %ums",
        inetFmt(Dp->InAdr.s_addr, s1), Dp->ifIndex,
        inetFmt(allhosts_group, s2), conf->queryResponseInterval);
    if (eventLogReports() || strcmp(why, "periodic"))
        eventLog("query", 0, Dp, 0, "\"kind\":\"general\",\"igmp\":%u,\"max_resp_ms\":%u,\"why\":\"%s\"",
                 ifQueryVersion(Dp), conf->queryResponseInterval, why);
}

/*
 * General query on every downstream and querier interface. force: also
 * where another querier is active ("igmpproxy -Q" / refresh button).
 */
static void sendGeneralQueries(const char *why, int force) {
    struct IfDesc *Dp;
    unsigned Ix;
    msec_t now = now_ms();

    for (Ix = 0; (Dp = getIfByIx(Ix)); Ix++) {
        if (!Dp->InAdr.s_addr || (Dp->Flags & IFF_LOOPBACK) ||
            (Dp->state != IF_STATE_DOWNSTREAM && Dp->state != IF_STATE_QUERIER))
            continue;
        if (!force && Dp->otherQuerierUntil > now) {
            my_log(LOG_DEBUG, 0, "Not the querier on %s (%s is): no general query",
                   Dp->Name, inetFmt(Dp->otherQuerier, s1));
            continue;
        }
        sendGeneralQueryOnIf(Dp, why);
    }
}

/**
*   "igmpproxy -Q" / refresh button: ask every member to report now.
*/
void sendGeneralQueriesNow(const char *why) {
    my_log(LOG_INFO, 0, "General query on all downstream interfaces (%s)", why);
    sendGeneralQueries(why, 1);
}

/**
*   Sends a general membership query on downstream VIFs and schedules the next one.
*/
void sendGeneralMembershipQuery(void) {
    struct Config *conf = getCommonConfig();

    sendGeneralQueries(conf->startupQueryCount > 0 ? "startup" : "periodic", 0);

    if (conf->startupQueryCount > 1) {
        conf->startupQueryCount--;
        timer_setTimer((int)conf->startupQueryInterval, (timer_f)sendGeneralMembershipQuery, NULL);
    } else {
        conf->startupQueryCount = 0;
        timer_setTimer((int)conf->queryInterval, (timer_f)sendGeneralMembershipQuery, NULL);
    }
}

/**
*   Updates the periodic general query callout after a live SIGHUP reload.
*/
void rescheduleGeneralQuery(void) {
    struct Config *conf = getCommonConfig();
    conf->startupQueryCount = 0;
    timer_clearByFunc((timer_f)sendGeneralMembershipQuery);
    timer_setTimer((int)conf->queryInterval, (timer_f)sendGeneralMembershipQuery, NULL);
}

/**
*   RFC 3376 4.1.7: max resp code and QQIC from 128 on are floating point.
*/
static unsigned int igmpv3Decode(unsigned char c) {
    if (c < 128)
        return c;
    return ((c & 0x0f) | 0x10) << (((c >> 4) & 0x07) + 3);
}

/**
*   A query from another router. With querier election on, the router
*   with the lowest address is the querier (RFC 2236 3, RFC 3376 6.6.2).
*/
void acceptQuery(uint32_t src, uint32_t group, const unsigned char *igmp, int len) {
    struct IfDesc *Dp;
    msec_t now = now_ms();
    unsigned int maxResp, qi = 0, qrv = 0;

    if (src == 0)
        return;
    Dp = getIfByAddress(src);
    if (Dp == NULL || Dp->InAdr.s_addr == src)
        return;
    if (Dp->state != IF_STATE_DOWNSTREAM && Dp->state != IF_STATE_QUERIER)
        return;
    if (!ifQuerierElection(Dp))
        return;
    if (ntohl(src) >= ntohl(Dp->InAdr.s_addr)) {
        my_log(LOG_DEBUG, 0, "Query from %s on %s: higher address, we stay the querier",
               inetFmt(src, s1), Dp->Name);
        return;
    }
    // Ignore queries from an intermediate third router with a higher IP than the elected querier
    if (Dp->otherQuerierUntil > now && Dp->otherQuerier &&
        ntohl(src) > ntohl(Dp->otherQuerier)) {
        my_log(LOG_DEBUG, 0, "Query from %s on %s: higher than active querier %s, ignoring",
               inetFmt(src, s1), Dp->Name, inetFmt(Dp->otherQuerier, s2));
        return;
    }

    if (len >= 12) {                       /* IGMPv3 query */
        maxResp = igmpv3Decode(igmp[1]) * 100;
        qrv = igmp[8] & 0x07;
        qi = igmpv3Decode(igmp[9]) * 1000;
    } else {
        maxResp = igmp[1] * 100;           /* IGMPv2 (1/10 s); 0 = IGMPv1 */
    }
    if (maxResp == 0)
        maxResp = 10000;

    if (Dp->otherQuerier != src || Dp->otherQuerierUntil <= now) {
        my_log(LOG_NOTICE, 0, "%s: %s is the querier (lower address than ours), no general queries from us",
               Dp->Name, inetFmt(src, s1));
        eventLog("querier_lost", 0, Dp, src, NULL);
        Dp->otherQuerier = src;
        Dp->otherLastGeneral = 0;
        Dp->otherQueryInterval = 0;
        Dp->otherMaxResp = 0;
        Dp->otherRobustness = 0;
    }

    if (qi > 0) {
        Dp->otherQueryInterval = qi;
    } else if (group == 0 && Dp->otherLastGeneral) {
        // IGMPv1/v2 has no QQIC field: estimate from general query spacing,
        // without ratcheting permanently upward on a single dropped query.
        msec_t gap = now - Dp->otherLastGeneral;
        if (gap >= 1000 && gap <= 3600000) {
            if (!Dp->otherQueryInterval || gap <= (msec_t)Dp->otherQueryInterval * 3 / 2)
                Dp->otherQueryInterval = (unsigned int)gap;
        }
    }
    if (group == 0) {
        Dp->otherLastGeneral = now;
        Dp->otherMaxResp = maxResp;
    } else if (!Dp->otherMaxResp) {
        Dp->otherMaxResp = maxResp;
    }
    if (qrv > 0)
        Dp->otherRobustness = qrv;

    Dp->otherQuerierUntil = now + ifOtherQuerierPresentInterval(Dp);
}

/**
*   The other querier went quiet for the Other Querier Present Interval:
*   we are the querier again and ask at once. Returns the next deadline.
*/
msec_t querierTick(msec_t now) {
    struct IfDesc *Dp;
    msec_t next = querierGroupsTick(now);
    unsigned Ix;

    for (Ix = 0; (Dp = getIfByIx(Ix)); Ix++) {
        if (!Dp->otherQuerierUntil)
            continue;
        if (Dp->otherQuerierUntil > now) {
            if (!next || Dp->otherQuerierUntil < next)
                next = Dp->otherQuerierUntil;
            continue;
        }
        my_log(LOG_NOTICE, 0, "%s: no query from %s for %us, we are the querier again",
               Dp->Name, inetFmt(Dp->otherQuerier, s1), ifOtherQuerierPresentInterval(Dp) / 1000);
        eventLog("querier_resumed", 0, Dp, Dp->otherQuerier, NULL);
        Dp->otherQuerier = 0;
        Dp->otherQuerierUntil = 0;
        Dp->otherLastGeneral = 0;
        Dp->otherQueryInterval = 0;
        Dp->otherMaxResp = 0;
        Dp->otherRobustness = 0;
        if (Dp->InAdr.s_addr && (Dp->state == IF_STATE_DOWNSTREAM || Dp->state == IF_STATE_QUERIER))
            sendGeneralQueryOnIf(Dp, "querier");
    }
    return next;
}

/*
 * Groups on querier interfaces. Nothing is forwarded there; the table only
 * lets us behave like a querier for the snooping switches.
 */
struct QuerierGroup {
    char         ifName[IF_NAMESIZE];
    uint32_t     group;
    uint32_t     lastReporter;
    msec_t       expires;
    msec_t       nextQuery;
    unsigned int left;
    int          checking;
    struct QuerierGroup *next;
};

static struct QuerierGroup *querierGroups;
static unsigned int querierGroupCount;

void clearQuerierGroups(void) {
    struct QuerierGroup *q, *n;
    for (q = querierGroups; q; q = n) {
        n = q->next;
        free(q);
    }
    querierGroups = NULL;
    querierGroupCount = 0;
}

static struct QuerierGroup *findQuerierGroup(const struct IfDesc *Dp, uint32_t group) {
    struct QuerierGroup *q;
    for (q = querierGroups; q; q = q->next)
        if (q->group == group && !strcmp(q->ifName, Dp->Name))
            return q;
    return NULL;
}

static void querierReport(struct IfDesc *Dp, uint32_t group, uint32_t src) {
    struct QuerierGroup *q = findQuerierGroup(Dp, group);

    if (q == NULL) {
        if (querierGroupCount >= getCommonConfig()->maxGroups)
            return;
        q = (struct QuerierGroup *)calloc(1, sizeof(*q));
        if (q == NULL)
            return;
        snprintf(q->ifName, sizeof(q->ifName), "%s", Dp->Name);
        q->group = group;
        q->next = querierGroups;
        querierGroups = q;
        querierGroupCount++;
        eventLog("join", group, Dp, src, "\"role\":\"querier\"");
    }
    q->lastReporter = src;
    q->expires = now_ms() + ifGroupMembershipInterval(Dp);
    q->left = 0;
    q->checking = 0;
}

static void querierLeave(struct IfDesc *Dp, uint32_t group) {
    struct QuerierGroup *q = findQuerierGroup(Dp, group);
    msec_t now = now_ms();

    if (q == NULL || q->checking)
        return;
    if (Dp->otherQuerierUntil > now)
        return;
    q->checking = 1;
    q->left = ifLastMemberQueryCount(Dp);
    q->nextQuery = now;
    q->expires = now + (msec_t)q->left * ifLastMemberQueryInterval(Dp);
}

static msec_t querierGroupsTick(msec_t now) {
    struct QuerierGroup **pp, *q;
    msec_t next = 0;

    for (pp = &querierGroups; (q = *pp); ) {
        struct IfDesc *Dp = getIfByName(q->ifName);

        if (Dp == NULL || Dp->state != IF_STATE_QUERIER || q->expires <= now) {
            *pp = q->next;
            free(q);
            if (querierGroupCount)
                querierGroupCount--;
            continue;
        }
        if (q->left && q->nextQuery <= now) {
            if (Dp->otherQuerierUntil <= now)
                sendGroupSpecificQuery(Dp, q->group, 0);
            q->left--;
            q->nextQuery = now + ifLastMemberQueryInterval(Dp);
        }
        if (q->left && (!next || q->nextQuery < next))
            next = q->nextQuery;
        if (!next || q->expires < next)
            next = q->expires;
        pp = &q->next;
    }
    return next;
}

void querierGroupsJson(FILE *f, const struct IfDesc *Dp, msec_t now) {
    struct QuerierGroup *q;
    char a[32], b[32];
    int first = 1;

    fputs(",\"groups\":[", f);
    for (q = querierGroups; q; q = q->next) {
        if (strcmp(q->ifName, Dp->Name))
            continue;
        fprintf(f, "%s{\"group\":\"%s\",\"last_reporter\":\"%s\",\"expires_in_ms\":%lld,\"checking\":%s}",
                first ? "" : ",", inetFmt(q->group, a), inetFmt(q->lastReporter, b),
                q->expires > now ? (long long)(q->expires - now) : 0LL, q->checking ? "true" : "false");
        first = 0;
    }
    fputc(']', f);
}
