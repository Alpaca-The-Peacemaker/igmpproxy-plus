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
*   igmp.c - Receives IGMP requests and kernel upcalls, and handles them.
*/

#include "igmpproxy.h"
#include "igmpv3.h"

// Globals
uint32_t     allhosts_group;            /* All hosts addr in net order */
uint32_t     allrouters_group;          /* All routers addr in net order */
uint32_t     alligmp3_group;            /* IGMPv3 addr in net order */

extern int MRouterFD;

/*
 * Open and initialize the igmp socket, and fill in the non-changing
 * IP header fields in the output packet buffer.
 */
void initIgmp(void) {
    struct ip *ip;

    recv_buf = malloc(RECV_BUF_SIZE);
    send_buf = malloc(RECV_BUF_SIZE);
    if (recv_buf == NULL || send_buf == NULL)
        my_log(LOG_ERR, 0, "Out of memory allocating IGMP packet buffers");

    k_hdr_include(true);    /* include IP header when sending */
    k_set_rcvbuf(2*1024*1024,48*1024); /* bursts of reports after a query */
    k_set_ttl(1);           /* restrict multicasts to one hop */
    k_set_loop(false);      /* disable multicast loopback     */

    ip         = (struct ip *)send_buf;
    memset(ip, 0, sizeof(struct ip));
    ip->ip_v   = IPVERSION;
    ip->ip_hl  = (sizeof(struct ip) + 4) >> 2; /* +4 for Router Alert option */
    ip->ip_tos = 0xc0;      /* Internet Control */
    ip->ip_ttl = MAXTTL;    /* applies to unicasts only */
    ip->ip_p   = IPPROTO_IGMP;

    allhosts_group   = htonl(INADDR_ALLHOSTS_GROUP);
    allrouters_group = htonl(INADDR_ALLRTRS_GROUP);
    alligmp3_group   = htonl(INADDR_ALLIGMPV3_GROUP);
}

/**
*   Finds the textual name of the supplied IGMP request.
*/
static const char *igmpPacketKind(unsigned int type, unsigned int code) {
    static char unknown[24];

    switch (type) {
    case IGMP_MEMBERSHIP_QUERY:     return "Membership query  ";
    case IGMP_V1_MEMBERSHIP_REPORT: return "V1 member report  ";
    case IGMP_V2_MEMBERSHIP_REPORT: return "V2 member report  ";
    case IGMP_V3_MEMBERSHIP_REPORT: return "V3 member report  ";
    case IGMP_V2_LEAVE_GROUP:       return "Leave message     ";

    default:
        snprintf(unknown, sizeof(unknown), "unk: 0x%02x/0x%02x    ", type, code);
        return unknown;
    }
}

/**
 * Process a newly received IGMP packet that is sitting in the input
 * packet buffer.
 */
void acceptIgmp(int recvlen) {
    uint32_t src, dst, group;
    struct ip *ip;
    struct igmp *igmp;
    struct igmpv3_report *igmpv3;
    const struct igmpv3_grec *grec;
    int ipdatalen, iphdrlen, ngrec, nsrcs;

    if (recvlen < (int)sizeof(struct ip)) {
        my_log(LOG_WARNING, 0,
            "received packet too short (%d bytes) for IP header", recvlen);
        return;
    }

    ip  = (struct ip *)recv_buf;
    src = ip->ip_src.s_addr;
    dst = ip->ip_dst.s_addr;

    /*
     * Kernel multicast routing upcall (ip_p == 0): first packet of an
     * uncached (S,G) flow (IGMPMSG_NOCACHE) or arrival on another VIF
     * (IGMPMSG_WRONGVIF).
     */
    if (ip->ip_p == 0) {
        struct igmpmsg *msg;
        struct IfDesc *inVIF;
        bool wrongVif;

        if (recvlen < (int)sizeof(struct igmpmsg))
            return;
        msg = (struct igmpmsg *)recv_buf;
        src = msg->im_src.s_addr;
        dst = msg->im_dst.s_addr;

        if (src == 0 || dst == 0 || !IN_MULTICAST(ntohl(dst))) {
            my_log(LOG_DEBUG, 0, "Ignoring invalid kernel upcall (%s -> %s)",
                   inetFmt(src, s1), inetFmt(dst, s2));
            return;
        }
        if (linkLocalGroup(dst)) {
            my_log(LOG_DEBUG, 0, "Ignoring kernel upcall for link-local group %s",
                   inetFmt(dst, s1));
            return;
        }
        if (msg->im_msgtype != IGMPMSG_NOCACHE && msg->im_msgtype != IGMPMSG_WRONGVIF) {
            my_log(LOG_DEBUG, 0, "Ignoring kernel message type %d for %s from %s",
                   msg->im_msgtype, inetFmt(dst, s1), inetFmt(src, s2));
            return;
        }
        wrongVif = (msg->im_msgtype == IGMPMSG_WRONGVIF);
        inVIF = getIfByVifIndex(msg->im_vif);
        if (inVIF == NULL || inVIF->state != IF_STATE_UPSTREAM) {
            my_log(LOG_DEBUG, 0, "Multicast from %s to %s arrived on %s, not an upstream interface. Ignoring.",
                   inetFmt(src, s1), inetFmt(dst, s2), inVIF ? inVIF->Name : "an unknown VIF");
            return;
        }
        if (src == inVIF->InAdr.s_addr) {
            my_log(LOG_DEBUG, 0, "Route activation request from %s for %s is from myself. Ignoring.",
                   inetFmt(src, s1), inetFmt(dst, s2));
            return;
        }
        if (!isAdressValidForIf(inVIF, src)) {
            if (!wrongVif) {
                my_log(LINKLOCAL_SRC(src) ? LOG_INFO : LOG_WARNING, 0,
                       "The source address %s for group %s is not in any allowed network (altnet) of upstream %s.",
                       inetFmt(src, s1), inetFmt(dst, s2), inVIF->Name);
            }
            return;
        }
        my_log(LOG_DEBUG, 0, "Route %s request from %s to %s on %s (VIF %d)",
               wrongVif ? "wrong-vif" : "activate",
               inetFmt(src, s1), inetFmt(dst, s2), inVIF->Name, (int)inVIF->index);
        activateRoute(dst, src, (int)inVIF->index, wrongVif);
        return;
    }

    iphdrlen = ip->ip_hl << 2;
    if (iphdrlen < MIN_IP_HEADER_LEN || iphdrlen > recvlen) {
        my_log(LOG_WARNING, 0,
            "received packet from %s with invalid IP header length (%d, recvlen %d)",
            inetFmt(src, s1), iphdrlen, recvlen);
        return;
    }
    ipdatalen = ip_data_len(ip);
    if (ipdatalen < 0 || iphdrlen + ipdatalen != recvlen) {
        my_log(LOG_WARNING, 0,
            "received packet from %s length mismatch (recv %d vs hdr %d + data %d)",
            inetFmt(src, s1), recvlen, iphdrlen, ipdatalen);
        return;
    }

    igmp = (struct igmp *)(recv_buf + iphdrlen);
    if (ipdatalen < IGMP_MINLEN ||
        (igmp->igmp_type == IGMP_V3_MEMBERSHIP_REPORT && ipdatalen < IGMPV3_REPORT_MINLEN)) {
        my_log(LOG_WARNING, 0,
            "received IP data field too short (%d bytes) for IGMP, from %s",
            ipdatalen, inetFmt(src, s1));
        return;
    }

    if (inetChksum((uint16_t *)igmp, ipdatalen) != 0) {
        my_log(LOG_WARNING, 0,
            "received IGMP packet with bad checksum from %s", inetFmt(src, s1));
        return;
    }

    my_log(LOG_NOTICE, 0, "RECV %s from %-15s to %s",
        igmpPacketKind(igmp->igmp_type, igmp->igmp_code),
        inetFmt(src, s1), inetFmt(dst, s2));

    switch (igmp->igmp_type) {
    case IGMP_V1_MEMBERSHIP_REPORT:
    case IGMP_V2_MEMBERSHIP_REPORT:
        group = igmp->igmp_group.s_addr;
        acceptGroupReport(src, group,
            igmp->igmp_type == IGMP_V1_MEMBERSHIP_REPORT ? 1 : 2);
        return;

    case IGMP_V3_MEMBERSHIP_REPORT: {
        const uint8_t *p;
        size_t rem;

        igmpv3 = (struct igmpv3_report *)(recv_buf + iphdrlen);
        ngrec = ntohs(igmpv3->igmp_ngrec);
        p = (const uint8_t *)igmpv3 + sizeof(*igmpv3);
        rem = (size_t)ipdatalen - sizeof(*igmpv3);

        while (ngrec--) {
            size_t reclen;
            if (rem < sizeof(struct igmpv3_grec)) {
                my_log(LOG_WARNING, 0, "truncated IGMPv3 group record header from %s",
                       inetFmt(src, s1));
                break;
            }
            grec = (const struct igmpv3_grec *)p;
            group = grec->grec_mca.s_addr;
            nsrcs = ntohs(grec->grec_nsrcs);
            reclen = sizeof(*grec) + ((size_t)nsrcs + (size_t)grec->grec_auxwords) * 4;
            if (rem < reclen) {
                my_log(LOG_WARNING, 0, "truncated IGMPv3 group record body from %s",
                       inetFmt(src, s1));
                break;
            }

            switch (grec->grec_type) {
            case IGMPV3_MODE_IS_INCLUDE:
                // RFC 3376 6.4.1: IS_IN({}) is an empty current-state report, not a leave
                if (nsrcs > 0)
                    acceptGroupReport(src, group, 3);
                break;
            case IGMPV3_CHANGE_TO_INCLUDE:
                if (nsrcs == 0)
                    acceptLeaveMessage(src, group);
                else
                    acceptGroupReport(src, group, 3);
                break;
            case IGMPV3_MODE_IS_EXCLUDE:
            case IGMPV3_CHANGE_TO_EXCLUDE:
            case IGMPV3_ALLOW_NEW_SOURCES:
                acceptGroupReport(src, group, 3);
                break;
            case IGMPV3_BLOCK_OLD_SOURCES:
                // RFC 3376 5.1: INCLUDE({S}) -> INCLUDE({}) sends BLOCK({S}); query to check
                if (nsrcs > 0)
                    acceptBlockSources(src, group);
                break;
            default:
                my_log(LOG_INFO, 0,
                    "ignoring unknown IGMPv3 group record type %x from %s to %s for %s",
                    grec->grec_type, inetFmt(src, s1), inetFmt(dst, s2),
                    inetFmt(group, s3));
                break;
            }
            p += reclen;
            rem -= reclen;
        }
        return;
    }

    case IGMP_V2_LEAVE_GROUP:
        group = igmp->igmp_group.s_addr;
        acceptLeaveMessage(src, group);
        return;

    case IGMP_MEMBERSHIP_QUERY:
        acceptQuery(src, igmp->igmp_group.s_addr, (const unsigned char *)igmp, ipdatalen);
        return;

    default:
        my_log(LOG_INFO, 0,
            "ignoring unknown IGMP message type %x from %s to %s",
            igmp->igmp_type, inetFmt(src, s1),
            inetFmt(dst, s2));
        return;
    }
}

/*
 * Construct an IGMP message in the output packet buffer.  The caller may
 * have already placed data in that buffer, of length 'datalen'.
 */
static void buildIgmp(uint32_t src, uint32_t dst, int type, int code, uint32_t group, int datalen) {
    struct ip *ip;
    struct igmp *igmp;
    extern int curttl;

    ip                      = (struct ip *)send_buf;
    ip->ip_src.s_addr       = src;
    ip->ip_dst.s_addr       = dst;
    ip_set_len(ip, IP_HEADER_RAOPT_LEN + IGMP_MINLEN + datalen);

    if (IN_MULTICAST(ntohl(dst))) {
        ip->ip_ttl = curttl;
    } else {
        ip->ip_ttl = MAXTTL;
    }

    /* Add Router Alert option */
    ((unsigned char*)send_buf+MIN_IP_HEADER_LEN)[0] = IPOPT_RA;
    ((unsigned char*)send_buf+MIN_IP_HEADER_LEN)[1] = 0x04;
    ((unsigned char*)send_buf+MIN_IP_HEADER_LEN)[2] = 0x00;
    ((unsigned char*)send_buf+MIN_IP_HEADER_LEN)[3] = 0x00;

    igmp                    = (struct igmp *)(send_buf + IP_HEADER_RAOPT_LEN);
    igmp->igmp_type         = type;
    igmp->igmp_code         = code;
    igmp->igmp_group.s_addr = group;
    igmp->igmp_cksum        = 0;
    igmp->igmp_cksum        = inetChksum((unsigned short *)igmp,
                                         IGMP_MINLEN + datalen);
}

/*
 * Build and send an IGMP message from interface 'ifidx' / IP 'src' to 'dst'.
 */
void sendIgmp(uint32_t src, uint32_t dst, int type, int code, uint32_t group, int datalen, int ifidx) {
    struct sockaddr_in sdst;
    int setloop = 0, setigmpsource = 0;

    buildIgmp(src, dst, type, code, group, datalen);

    if (IN_MULTICAST(ntohl(dst))) {
        k_set_if(src, ifidx);
        setigmpsource = 1;
        if (type != IGMP_DVMRP || dst == allhosts_group) {
            setloop = 1;
            k_set_loop(true);
        }
    }

    memset(&sdst, 0, sizeof(sdst));
    sdst.sin_family = AF_INET;
#ifdef HAVE_STRUCT_SOCKADDR_IN_SIN_LEN
    sdst.sin_len = sizeof(sdst);
#endif
    sdst.sin_addr.s_addr = dst;
    if (sendto(MRouterFD, send_buf,
               IP_HEADER_RAOPT_LEN + IGMP_MINLEN + datalen, 0,
               (struct sockaddr *)&sdst, sizeof(sdst)) < 0) {
        if (errno == ENETDOWN)
            my_log(LOG_ERR, errno, "Sender VIF was down.");
        else
            my_log(LOG_INFO, errno,
                "sendto to %s on %s",
                inetFmt(dst, s1), inetFmt(src, s2));
    }

    if (setigmpsource) {
        if (setloop) {
            k_set_loop(false);
        }
        k_set_if(INADDR_ANY, 0);
    }

    my_log(LOG_DEBUG, 0, "SENT %s from %-15s to %s",
        igmpPacketKind(type, code),
        src == INADDR_ANY ? "INADDR_ANY" : inetFmt(src, s1), inetFmt(dst, s2));
}
