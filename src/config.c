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
*   config.c - Contains functions to load and parse config
*              file, and functions to configure the daemon.
*
*   igmpproxy-plus: configurable querier timers, per interface fast leave,
*   last member query tuning, and zero-downtime live reload (SIGHUP).
*   All times are kept in milliseconds.
*/

#include "igmpproxy.h"

// Structure to keep configuration for VIFs...
struct vifconfig {
    char*               name;
    short               state;
    int                 ratelimit;
    int                 threshold;

    // Per interface tuning (0 / FASTLEAVE_INHERIT = use global)
    int                 fastLeave;
    unsigned int        robustness;
    unsigned int        lastMemberQueryInterval;
    unsigned int        lastMemberQueryCount;
    unsigned int        groupTimeout;
    unsigned int        queryVersion;
    int                 querierElection;   // -1 = use global

    // Keep allowed nets for VIF.
    struct SubnetList*  allowednets;

    // Allowed Groups
    struct SubnetList*  allowedgroups;

    // Next config in list...
    struct vifconfig*   next;
};

// Structure to keep vif configuration
static struct vifconfig *vifconf;

// Keeps common settings...
static struct Config commonConfig;

// Non-fatal error trap used during live SIGHUP reloads
static jmp_buf cfgJmp;
static bool cfgCatchErrors;

static void cfgErr(const char *fmt, ...)
#ifdef __GNUC__
    __attribute__((format(printf, 1, 2)))
#endif
    ;

static void cfgErr(const char *fmt, ...) {
    char msg[384];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    if (cfgCatchErrors) {
        my_log(LOG_WARNING, 0, "Reload rejected: %s", msg);
        longjmp(cfgJmp, 1);
    }
    my_log(LOG_ERR, 0, "%s", msg);
}

static void freeVifConfList(struct vifconfig *list) {
    struct vifconfig *n;
    while (list) {
        n = list->next;
        free(list->name);
        freeSubnetList(list->allowednets);
        freeSubnetList(list->allowedgroups);
        free(list);
        list = n;
    }
}

// Prototypes...
static struct vifconfig *parsePhyintToken(unsigned short defaultIfState);
static struct SubnetList *parseSubnetAddress(const char *addrstr);

/* Limits in ms. The IGMPv2 max response code is 8 bits of 1/10 s => 25.5 s. */
#define LMQI_MIN      100
#define LMQI_MAX    25500
#define QRI_MIN      1000
#define QRI_MAX     25500
#define QI_MIN       2000
#define QI_MAX    3600000
#define GT_MIN       1000
#define GT_MAX    7200000
#define ULD_MAX    300000

/**
*   Initializes a Config struct with defaults.
*/
static void initConfigDefaults(struct Config *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->robustnessValue = DEFAULT_ROBUSTNESS;
    cfg->queryInterval = INTERVAL_QUERY;
    cfg->queryResponseInterval = INTERVAL_QUERY_RESPONSE;

    // Derived from other settings after parsing unless set explicitly.
    cfg->startupQueryInterval = 0;
    cfg->startupQueryCount = 0;

    // RFC 2236 default of 1 s (stock igmpproxy used 10 s here, which is
    // why leaving a stream took 20+ seconds).
    cfg->lastMemberQueryInterval = INTERVAL_LAST_MEMBER_QUERY;
    cfg->lastMemberQueryCount    = DEFAULT_ROBUSTNESS;

    cfg->fastLeave = FASTLEAVE_OFF;
    cfg->upstreamLeaveDelay = 0;
    cfg->hostLimit = DEFAULT_HOST_LIMIT;
    cfg->maxGroups = DEFAULT_MAX_GROUPS;
    cfg->maxGroupsPerHost = DEFAULT_MAX_GROUPS_PER_HOST;
    cfg->queryVersion = 3;
    snprintf(cfg->controlSocket, sizeof(cfg->controlSocket),
             "%s", "/var/run/igmpproxy.sock");
    cfg->eventLog[0] = '\0';
    cfg->eventLogSize = 1024 * 1024;
    cfg->eventLogReports = true;
    cfg->maxMemberships = 1024;
    cfg->querierElection = false;
    cfg->stallTimeout = 10000;

    cfg->defaultInterfaceState = IF_STATE_DISABLED;
    cfg->rescanVif = 0;
}

/**
*   Returns a pointer to the common config...
*/
struct Config *getCommonConfig(void) {
    return &commonConfig;
}

/**
*   Checks the black/whitelist for a group on an interface (downstream or upstream).
*/
bool groupAllowedOn(const struct IfDesc *Dp, uint32_t group) {
    bool                 allow_list = false;
    const struct SubnetList *match = NULL;
    const struct SubnetList *sn;

    if (Dp == NULL || Dp->allowedgroups == NULL)
        return true;

    for (sn = Dp->allowedgroups; sn != NULL; sn = sn->next) {
        if (sn->allow)
            allow_list = true;
        if ((group & sn->subnet_mask) == (sn->subnet_addr & sn->subnet_mask))
            match = sn;
    }
    return (!allow_list && match == NULL) ||
           (allow_list && match != NULL && match->allow);
}

/*
 * Per interface accessors - fall back to the global value.
 */
void ifTuningDefaults(struct IfDesc *Dp) {
    Dp->robustness = 0;
    Dp->fastLeave = FASTLEAVE_INHERIT;
    Dp->lastMemberQueryInterval = 0;
    Dp->lastMemberQueryCount = 0;
    Dp->groupTimeout = 0;
    Dp->queryVersion = 0;
    Dp->querierElection = -1;
    Dp->otherQuerier = 0;
    Dp->otherQuerierUntil = 0;
    Dp->otherLastGeneral = 0;
    Dp->otherQueryInterval = 0;
    Dp->otherMaxResp = 0;
    Dp->otherRobustness = 0;
}

bool ifQuerierElection(const struct IfDesc *Dp) {
    if (Dp && Dp->querierElection >= 0)
        return Dp->querierElection > 0;
    return commonConfig.querierElection;
}

/*
 * While another querier is active, its timers count: a querier that asks
 * less often than we would must not make our groups time out between its
 * queries.
 */
static unsigned int ifRobustness(const struct IfDesc *Dp) {
    unsigned int rv = (Dp && Dp->robustness) ? Dp->robustness : commonConfig.robustnessValue;
    if (Dp && Dp->otherQuerierUntil > now_ms() && Dp->otherRobustness > rv)
        rv = Dp->otherRobustness;
    return rv;
}

static unsigned int ifQueryIntervalEff(const struct IfDesc *Dp) {
    unsigned int qi = commonConfig.queryInterval;
    if (Dp && Dp->otherQuerierUntil > now_ms() && Dp->otherQueryInterval > qi)
        qi = Dp->otherQueryInterval;
    return qi;
}

static unsigned int ifQueryResponseEff(const struct IfDesc *Dp) {
    unsigned int qri = commonConfig.queryResponseInterval;
    if (Dp && Dp->otherQuerierUntil > now_ms() && Dp->otherMaxResp > qri)
        qri = Dp->otherMaxResp;
    return qri;
}

/**
 * Other Querier Present Interval (RFC 2236 8.5, RFC 3376 8.5):
 * robustness * query interval + query response interval / 2.
 */
unsigned int ifOtherQuerierPresentInterval(const struct IfDesc *Dp) {
    return ifRobustness(Dp) * ifQueryIntervalEff(Dp) + ifQueryResponseEff(Dp) / 2;
}

unsigned int ifQueryVersion(const struct IfDesc *Dp) {
    if (Dp && Dp->queryVersion)
        return Dp->queryVersion;
    return commonConfig.queryVersion;
}

int ifFastLeave(const struct IfDesc *Dp) {
    if (Dp && Dp->fastLeave != FASTLEAVE_INHERIT)
        return Dp->fastLeave;
    return commonConfig.fastLeave;
}

unsigned int ifLastMemberQueryInterval(const struct IfDesc *Dp) {
    if (Dp && Dp->lastMemberQueryInterval)
        return Dp->lastMemberQueryInterval;
    return commonConfig.lastMemberQueryInterval;
}

unsigned int ifLastMemberQueryCount(const struct IfDesc *Dp) {
    if (Dp && Dp->lastMemberQueryCount)
        return Dp->lastMemberQueryCount;
    return commonConfig.lastMemberQueryCount;
}

/**
 * Group Membership Interval: how long a group stays forwarded on an
 * interface without hearing a report. RFC 2236: robustness * QI + QRI.
 */
unsigned int ifGroupMembershipInterval(const struct IfDesc *Dp) {
    unsigned int rv;
    if (Dp && Dp->groupTimeout)
        return Dp->groupTimeout;
    rv = ifRobustness(Dp);
    return rv * ifQueryIntervalEff(Dp) + ifQueryResponseEff(Dp);
}

const char *fastLeaveName(int mode) {
    switch (mode) {
    case FASTLEAVE_ON:   return "on";
    case FASTLEAVE_AUTO: return "auto";
    case FASTLEAVE_OFF:  return "off";
    default:             return "inherit";
    }
}

/*
 * Token helpers. A missing value or a bad number aborts via cfgErr().
 */
static char *needValue(const char *key) {
    char *token = nextConfigToken();
    if (token == NULL)
        cfgErr("Config: '%s' needs a value", key);
    return token;
}

static unsigned int parseUInt(const char *key, const char *token,
                              unsigned int min, unsigned int max) {
    char *end;
    long v;
    errno = 0;
    v = strtol(token, &end, 10);
    if (*token == '\0' || *end != '\0' || errno == ERANGE || v < (long)min || v > (long)max)
        cfgErr("Config: '%s' must be %u..%u (got '%s')",
               key, min, max, token);
    return (unsigned int)v;
}

static bool parseOnOff(const char *key, const char *token) {
    if (!strcmp(token, "on") || !strcmp(token, "1") || !strcmp(token, "yes"))
        return true;
    if (!strcmp(token, "off") || !strcmp(token, "0") || !strcmp(token, "no"))
        return false;
    cfgErr("Config: '%s' must be on or off (got '%s')", key, token);
    return false;
}

/**
 * Parses a time value into milliseconds. Accepted forms:
 *   "2" or "2s" (seconds), "0.5" or "1.5s", "500ms", "2m".
 */
static unsigned int parseTime(const char *key, const char *token,
                              unsigned int minMs, unsigned int maxMs) {
    char *end;
    double v = strtod(token, &end);
    double ms;

    if (end == token || v < 0)
        goto bad;
    if (strcmp(end, "ms") == 0)
        ms = v;
    else if (*end == '\0' || strcmp(end, "s") == 0)
        ms = v * 1000.0;
    else if (strcmp(end, "m") == 0 || strcmp(end, "min") == 0)
        ms = v * 60000.0;
    else
        goto bad;

    ms += 0.5;
    if (ms < minMs || ms > (double)maxMs + 0.5)
        goto bad;
    return (unsigned int)ms;

bad:
    cfgErr("Config: '%s' must be %ums..%ums, e.g. 500ms or 2s (got '%s')",
           key, minMs, maxMs, token);
    return 0;
}

static int parseFastLeave(const char *token) {
    if (!strcmp(token, "off") || !strcmp(token, "0") || !strcmp(token, "disabled"))
        return FASTLEAVE_OFF;
    if (!strcmp(token, "on") || !strcmp(token, "1") || !strcmp(token, "immediate"))
        return FASTLEAVE_ON;
    if (!strcmp(token, "auto") || !strcmp(token, "tracked"))
        return FASTLEAVE_AUTO;
    if (!strcmp(token, "inherit") || !strcmp(token, "default"))
        return FASTLEAVE_INHERIT;
    cfgErr("Config: fastleave must be off, on, auto or inherit (got '%s')", token);
    return FASTLEAVE_OFF;
}

/**
*   Parses a config file into outConf and outVifs.
*/
static int parseConfigBody(const char *configFile, struct Config *outConf,
                           struct vifconfig **vheadOut) {
    struct vifconfig *vhead = NULL;
    struct vifconfig *tmpPtr;
    struct vifconfig **currPtr = &vhead;
    char *token;
    bool seenPhyint = false;
    bool startupIntervalSet = false, startupCountSet = false, lmqCountSet = false;

    *vheadOut = NULL;
    initConfigDefaults(outConf);

    if (!openConfigFile(configFile)) {
        cfgErr("Unable to open configfile from %s", configFile);
    }

    token = nextConfigToken();
    if (token == NULL) {
        closeConfigFile();
        cfgErr("Config file was empty.");
    }

    while (token != NULL) {
        char key[MAX_TOKEN_LENGTH];
        snprintf(key, sizeof(key), "%s", token);

        if (strcmp("phyint", token) == 0) {
            struct vifconfig *dup;
            my_log(LOG_DEBUG, 0, "Config: Got a phyint token.");
            seenPhyint = true;
            tmpPtr = parsePhyintToken(outConf->defaultInterfaceState);
            if (tmpPtr == NULL) {
                closeConfigFile();
                freeVifConfList(vhead);
                my_log(LOG_WARNING, 0, "Invalid phyint section in configfile");
                return 0;
            }
            for (dup = vhead; dup != NULL; dup = dup->next) {
                if (strcmp(dup->name, tmpPtr->name) == 0) {
                    my_log(LOG_WARNING, 0, "Config: duplicate phyint '%s' ignored", tmpPtr->name);
                    break;
                }
            }
            if (dup != NULL) {
                freeVifConfList(tmpPtr);
            } else {
                my_log(LOG_DEBUG, 0, "IF %s: state %d, fastleave %s",
                       tmpPtr->name, tmpPtr->state, fastLeaveName(tmpPtr->fastLeave));
                *currPtr = tmpPtr;
                currPtr = &tmpPtr->next;
            }
            *vheadOut = vhead;

            token = getCurrentConfigToken();
            continue;
        }

        if (seenPhyint && (
            !strcmp("robustness", token) || !strcmp("lastmemberinterval", token) ||
            !strcmp("lastmembercount", token) || !strcmp("fastleave", token) ||
            !strcmp("queryversion", token) || !strcmp("querierelection", token))) {
            cfgErr("Config: global '%s' must appear before the first phyint", token);
        }

        if (strcmp("quickleave", token) == 0) {
            my_log(LOG_DEBUG, 0, "Config: quickleave -> fastleave auto.");
            outConf->fastLeave = FASTLEAVE_AUTO;
        }
        else if (strcmp("hashtablesize", token) == 0) {
            needValue(key);
            my_log(LOG_NOTICE, 0, "Config: hashtablesize is obsolete and ignored.");
        }
        else if (strcmp("fastleave", token) == 0) {
            int m = parseFastLeave(needValue(key));
            if (m == FASTLEAVE_INHERIT)
                cfgErr("Config: global fastleave must be off, on or auto");
            outConf->fastLeave = m;
        }
        else if (strcmp("robustness", token) == 0) {
            outConf->robustnessValue = parseUInt(key, needValue(key), 1, 7);
        }
        else if (strcmp("queryinterval", token) == 0) {
            outConf->queryInterval = parseTime(key, needValue(key), QI_MIN, QI_MAX);
        }
        else if (strcmp("queryresponseinterval", token) == 0) {
            outConf->queryResponseInterval = parseTime(key, needValue(key), QRI_MIN, QRI_MAX);
        }
        else if (strcmp("startupqueryinterval", token) == 0) {
            outConf->startupQueryInterval = parseTime(key, needValue(key), QRI_MIN, QI_MAX);
            startupIntervalSet = true;
        }
        else if (strcmp("startupquerycount", token) == 0) {
            outConf->startupQueryCount = parseUInt(key, needValue(key), 0, 10);
            startupCountSet = true;
        }
        else if (strcmp("lastmemberinterval", token) == 0) {
            outConf->lastMemberQueryInterval = parseTime(key, needValue(key), LMQI_MIN, LMQI_MAX);
        }
        else if (strcmp("lastmembercount", token) == 0) {
            outConf->lastMemberQueryCount = parseUInt(key, needValue(key), 1, 10);
            lmqCountSet = true;
        }
        else if (strcmp("upstreamleavedelay", token) == 0) {
            outConf->upstreamLeaveDelay = parseTime(key, needValue(key), 0, ULD_MAX);
        }
        else if (strcmp("queryversion", token) == 0) {
            outConf->queryVersion = parseUInt(key, needValue(key), 2, 3);
        }
        else if (strcmp("hostlimit", token) == 0) {
            outConf->hostLimit = parseUInt(key, needValue(key), 1, 65535);
        }
        else if (strcmp("eventlog", token) == 0) {
            token = needValue("eventlog");
            if (!strcmp(token, "none") || !strcmp(token, "off"))
                outConf->eventLog[0] = '\0';
            else if (snprintf(outConf->eventLog, sizeof(outConf->eventLog),
                              "%s", token) >= (int)sizeof(outConf->eventLog))
                cfgErr("Config: eventlog path too long");
        }
        else if (strcmp("eventlogsize", token) == 0) {
            outConf->eventLogSize = parseUInt(key, needValue(key), 0, 1024 * 1024) * 1024;
        }
        else if (strcmp("maxmemberships", token) == 0) {
            outConf->maxMemberships = parseUInt(key, needValue(key), 0, 65535);
        }
        else if (strcmp("maxgroups", token) == 0) {
            outConf->maxGroups = parseUInt(key, needValue(key), 1, 65535);
        }
        else if (strcmp("maxgroupsperhost", token) == 0) {
            outConf->maxGroupsPerHost = parseUInt(key, needValue(key), 0, 65535);
        }
        else if (strcmp("querierelection", token) == 0) {
            outConf->querierElection = parseOnOff(key, needValue(key));
        }
        else if (strcmp("stalltimeout", token) == 0) {
            outConf->stallTimeout = parseTime(key, needValue(key), 0, 3600000);
        }
        else if (strcmp("eventlogreports", token) == 0) {
            outConf->eventLogReports = parseOnOff(key, needValue(key));
        }
        else if (strcmp("controlsocket", token) == 0) {
            token = needValue("controlsocket");
            if (!strcmp(token, "none") || !strcmp(token, "off"))
                outConf->controlSocket[0] = '\0';
            else if (snprintf(outConf->controlSocket, sizeof(outConf->controlSocket),
                              "%s", token) >= (int)sizeof(outConf->controlSocket))
                cfgErr("Config: controlsocket path too long");
        }
        else if (strcmp("defaultdown", token) == 0) {
            my_log(LOG_DEBUG, 0, "Config: interface Default as down stream.");
            outConf->defaultInterfaceState = IF_STATE_DOWNSTREAM;
        }
        else if (strcmp("rescanvif", token) == 0) {
            my_log(LOG_DEBUG, 0, "Config: Need detect new interface.");
            outConf->rescanVif = 1;
        }
        else if (strcmp("chroot", token) == 0) {
            token = needValue("chroot");
            if (snprintf(outConf->chroot, sizeof(outConf->chroot), "%s",
              token) >= (int)sizeof(outConf->chroot))
                cfgErr("Config: chroot is truncated");
        }
        else if (strcmp("user", token) == 0) {
            token = needValue("user");
            if (snprintf(outConf->user, sizeof(outConf->user), "%s",
              token) >= (int)sizeof(outConf->user))
                cfgErr("Config: user is truncated");
        } else {
            closeConfigFile();
            freeVifConfList(vhead);
            *vheadOut = NULL;
            my_log(LOG_WARNING, 0, "Unknown token '%s' in configfile", token);
            return 0;
        }
        token = nextConfigToken();
    }

    closeConfigFile();

    // Derived defaults (RFC 2236 section 8)
    if (!startupIntervalSet)
        outConf->startupQueryInterval = outConf->queryInterval / 4;
    if (!startupCountSet)
        outConf->startupQueryCount = outConf->robustnessValue;
    if (!lmqCountSet)
        outConf->lastMemberQueryCount = outConf->robustnessValue;

    if (outConf->queryResponseInterval >= outConf->queryInterval) {
        cfgErr("Config: queryresponseinterval (%ums) must be smaller than queryinterval (%ums)",
               outConf->queryResponseInterval, outConf->queryInterval);
    }

    *vheadOut = vhead;
    return 1;
}

static int parseConfigInto(const char *configFile, struct Config *outConf,
                           struct vifconfig **outVifs, bool nonFatal) {
    struct vifconfig * volatile vhead = NULL;
    int rc;

    *outVifs = NULL;
    cfgCatchErrors = nonFatal;
    if (nonFatal && setjmp(cfgJmp) != 0) {
        closeConfigFile();
        freeVifConfList(vhead);
        cfgCatchErrors = false;
        return 0;
    }
    rc = parseConfigBody(configFile, outConf, (struct vifconfig **)&vhead);
    cfgCatchErrors = false;
    if (!rc)
        return 0;
    *outVifs = vhead;
    return 1;
}

int loadConfig(const char *configFile) {
    struct vifconfig *newVifs = NULL;

    freeVifConfList(vifconf);
    vifconf = NULL;

    if (!parseConfigInto(configFile, &commonConfig, &newVifs, false))
        return 0;

    vifconf = newVifs;
    my_log(LOG_INFO, 0, "Config: robustness %u, query %ums/%ums, last member %ux%ums, "
           "fastleave %s, upstream leave delay %ums, IGMPv%u queries",
           commonConfig.robustnessValue, commonConfig.queryInterval,
           commonConfig.queryResponseInterval, commonConfig.lastMemberQueryCount,
           commonConfig.lastMemberQueryInterval, fastLeaveName(commonConfig.fastLeave),
           commonConfig.upstreamLeaveDelay, commonConfig.queryVersion);
    return 1;
}

/**
*   Reloads configuration in-place without restarting or dropping active routes.
*   Validates both syntax/ranges and resulting interface roles before committing.
*/
int reloadConfig(const char *configFile) {
    struct Config candConf;
    struct vifconfig *candVifs = NULL;
    struct IfDesc *Dp;
    unsigned Ix;
    int ups = 0, down = 0, querier = 0;

    if (!parseConfigInto(configFile, &candConf, &candVifs, true))
        return 0;

    // Refresh OS IPv4 addresses/subnets (does not alter VIFs or states yet)
    refreshIfVc();

    // Verify the candidate config leaves a valid combination of interfaces
    for (Ix = 0; (Dp = getIfByIx(Ix)); Ix++) {
        short st = candConf.defaultInterfaceState;
        const struct vifconfig *cp;
        if (!Dp->InAdr.s_addr || (Dp->Flags & IFF_LOOPBACK))
            continue;
        for (cp = candVifs; cp; cp = cp->next) {
            if (strcmp(Dp->Name, cp->name) == 0) {
                st = cp->state;
                break;
            }
        }
        if (st == IF_STATE_UPSTREAM)
            ups++;
        else if (st == IF_STATE_DOWNSTREAM)
            down++;
        else if (st == IF_STATE_QUERIER)
            querier++;
    }

    if (ups == 0 && (down > 0 || querier == 0)) {
        my_log(LOG_WARNING, 0, "Reload rejected: there must be at least 1 upstream interface (or querier-only)");
        freeVifConfList(candVifs);
        return 0;
    }
    if (ups > MAX_UPS_VIFS) {
        my_log(LOG_WARNING, 0, "Reload rejected: %d upstream interfaces exceeds MAX_UPS_VIFS (%d)",
               ups, MAX_UPS_VIFS);
        freeVifConfList(candVifs);
        return 0;
    }

    // Keep startup-only socket / privilege settings
    snprintf(candConf.controlSocket, sizeof(candConf.controlSocket), "%s", commonConfig.controlSocket);
    snprintf(candConf.chroot, sizeof(candConf.chroot), "%s", commonConfig.chroot);
    snprintf(candConf.user, sizeof(candConf.user), "%s", commonConfig.user);

    commonConfig = candConf;
    freeVifConfList(vifconf);
    vifconf = candVifs;

    my_log(LOG_NOTICE, 0, "Reloaded config: robustness %u, query %ums/%ums, last member %ux%ums, "
           "fastleave %s, upstream leave delay %ums, IGMPv%u queries",
           commonConfig.robustnessValue, commonConfig.queryInterval,
           commonConfig.queryResponseInterval, commonConfig.lastMemberQueryCount,
           commonConfig.lastMemberQueryInterval, fastLeaveName(commonConfig.fastLeave),
           commonConfig.upstreamLeaveDelay, commonConfig.queryVersion);
    return 1;
}

static void clearConfigSubnets(struct IfDesc *Dp) {
    struct SubnetList **pp = &Dp->allowednets, *sn;
    while ((sn = *pp) != NULL) {
        if (!sn->own) {
            *pp = sn->next;
            free(sn);
        } else {
            pp = &sn->next;
        }
    }
    freeSubnetList(Dp->allowedgroups);
    Dp->allowedgroups = NULL;
}

/**
*   Applies VIF configuration from vifconf onto IfDescVc (safe on both startup and reload).
*/
void configureVifs(void) {
    unsigned Ix;
    struct IfDesc *Dp;
    struct vifconfig *confPtr;

    for (Ix = 0; (Dp = getIfByIx(Ix)); Ix++) {
        uint32_t savedOther = Dp->otherQuerier;
        msec_t savedUntil = Dp->otherQuerierUntil;
        msec_t savedLastGen = Dp->otherLastGeneral;
        unsigned int savedQI = Dp->otherQueryInterval;
        unsigned int savedMaxResp = Dp->otherMaxResp;
        unsigned int savedRob = Dp->otherRobustness;

        clearConfigSubnets(Dp);
        Dp->state = commonConfig.defaultInterfaceState;
        Dp->threshold = DEFAULT_THRESHOLD;
        Dp->ratelimit = DEFAULT_RATELIMIT;
        ifTuningDefaults(Dp);

        if (!Dp->InAdr.s_addr || (Dp->Flags & IFF_LOOPBACK)) {
            Dp->state = IF_STATE_DISABLED;
            continue;
        }

        for (confPtr = vifconf; confPtr; confPtr = confPtr->next) {
            if (strcmp(Dp->Name, confPtr->name) == 0) {
                struct SubnetList **tail;

                my_log(LOG_DEBUG, 0, "Found config for %s", Dp->Name);

                Dp->state = confPtr->state;
                Dp->threshold = confPtr->threshold;
                Dp->ratelimit = confPtr->ratelimit;

                Dp->fastLeave = confPtr->fastLeave;
                Dp->robustness = confPtr->robustness;
                Dp->lastMemberQueryInterval = confPtr->lastMemberQueryInterval;
                Dp->lastMemberQueryCount = confPtr->lastMemberQueryCount;
                Dp->groupTimeout = confPtr->groupTimeout;
                Dp->queryVersion = confPtr->queryVersion;
                Dp->querierElection = confPtr->querierElection;

                if (confPtr->allowednets) {
                    struct SubnetList *extra = cloneSubnetList(confPtr->allowednets);
                    for (tail = &Dp->allowednets; *tail; tail = &(*tail)->next)
                        ;
                    *tail = extra;
                }
                if (confPtr->allowedgroups) {
                    Dp->allowedgroups = cloneSubnetList(confPtr->allowedgroups);
                }
                break;
            }
        }

        // Keep active querier-election state across live reload when election stays enabled
        if ((Dp->state == IF_STATE_DOWNSTREAM || Dp->state == IF_STATE_QUERIER) &&
            ifQuerierElection(Dp) && savedUntil) {
            Dp->otherQuerier = savedOther;
            Dp->otherQuerierUntil = savedUntil;
            Dp->otherLastGeneral = savedLastGen;
            Dp->otherQueryInterval = savedQI;
            Dp->otherMaxResp = savedMaxResp;
            Dp->otherRobustness = savedRob;
        }
    }
}

/**
*   Internal function to parse phyint config
*/
static struct vifconfig *parsePhyintToken(unsigned short defaultIfState) {
    struct vifconfig  *tmpPtr;
    struct SubnetList **anetPtr, **agrpPtr;
    char *token;

    token = nextConfigToken();
    if (token == NULL || strlen(token) >= IF_NAMESIZE)
        return NULL;
    my_log(LOG_DEBUG, 0, "Config: IF: Config for interface %s.", token);

    tmpPtr = (struct vifconfig*)calloc(1, sizeof(struct vifconfig));
    if (tmpPtr == NULL)
        cfgErr("Out of memory.");

    tmpPtr->threshold = 1;
    tmpPtr->state = defaultIfState;
    tmpPtr->fastLeave = FASTLEAVE_INHERIT;
    tmpPtr->querierElection = -1;

    tmpPtr->name = strdup(token);
    if (tmpPtr->name == NULL) {
        free(tmpPtr);
        cfgErr("Out of memory.");
    }

    anetPtr = &tmpPtr->allowednets;
    agrpPtr = &tmpPtr->allowedgroups;

    token = nextConfigToken();
    while (token != NULL) {
        char key[MAX_TOKEN_LENGTH];
        snprintf(key, sizeof(key), "%s", token);

        if (strcmp("altnet", token) == 0) {
            token = needValue("altnet");
            *anetPtr = parseSubnetAddress(token);
            if (*anetPtr == NULL) {
                freeVifConfList(tmpPtr);
                cfgErr("Unable to parse altnet subnet address '%s'", token);
            }
            anetPtr = &(*anetPtr)->next;
        }
        else if (strcmp("whitelist", token) == 0 || strcmp("blacklist", token) == 0) {
            bool allow = strcmp("whitelist", token) == 0;
            token = needValue(allow ? "whitelist" : "blacklist");
            *agrpPtr = parseSubnetAddress(token);
            if (*agrpPtr == NULL) {
                freeVifConfList(tmpPtr);
                cfgErr("Unable to parse %s subnet address '%s'",
                       allow ? "whitelist" : "blacklist", token);
            }
            (*agrpPtr)->allow = allow;
            agrpPtr = &(*agrpPtr)->next;
        }
        else if (strcmp("upstream", token) == 0) {
            tmpPtr->state = IF_STATE_UPSTREAM;
        }
        else if (strcmp("downstream", token) == 0) {
            tmpPtr->state = IF_STATE_DOWNSTREAM;
        }
        else if (strcmp("disabled", token) == 0) {
            tmpPtr->state = IF_STATE_DISABLED;
        }
        else if (strcmp("querier", token) == 0) {
            tmpPtr->state = IF_STATE_QUERIER;
        }
        else if (strcmp("querierelection", token) == 0) {
            tmpPtr->querierElection = parseOnOff(key, needValue(key)) ? 1 : 0;
        }
        else if (strcmp("ratelimit", token) == 0) {
            tmpPtr->ratelimit = (int)parseUInt(key, needValue(key), 0, 1000000);
        }
        else if (strcmp("threshold", token) == 0) {
            tmpPtr->threshold = (int)parseUInt(key, needValue(key), 1, 255);
        }
        else if (strcmp("fastleave", token) == 0) {
            tmpPtr->fastLeave = parseFastLeave(needValue(key));
        }
        else if (strcmp("robustness", token) == 0) {
            tmpPtr->robustness = parseUInt(key, needValue(key), 1, 7);
        }
        else if (strcmp("lastmemberinterval", token) == 0) {
            tmpPtr->lastMemberQueryInterval = parseTime(key, needValue(key), LMQI_MIN, LMQI_MAX);
        }
        else if (strcmp("lastmembercount", token) == 0) {
            tmpPtr->lastMemberQueryCount = parseUInt(key, needValue(key), 1, 10);
        }
        else if (strcmp("queryversion", token) == 0) {
            tmpPtr->queryVersion = parseUInt(key, needValue(key), 2, 3);
        }
        else if (strcmp("grouptimeout", token) == 0) {
            tmpPtr->groupTimeout = parseTime(key, needValue(key), GT_MIN, GT_MAX);
        }
        else {
            break;
        }
        token = nextConfigToken();
    }

    return tmpPtr;
}

/**
*   Parses a subnet address string in a.b.c.d[/n] format into a SubnetList entry.
*   Host bits are masked off so non-canonical CIDRs (e.g. 239.1.1.1/24) match properly.
*/
static struct SubnetList *parseSubnetAddress(const char *addrstr) {
    struct SubnetList   *tmpSubnet;
    char                 ipbuf[64];
    const char          *slash;
    struct in_addr       in;
    uint32_t             mask_h = 0xFFFFFFFFU, net_mask;

    if (addrstr == NULL || *addrstr == '\0')
        return NULL;

    slash = strchr(addrstr, '/');
    if (slash != NULL) {
        size_t iplen = (size_t)(slash - addrstr);
        char *end;
        long bitcnt;
        if (iplen == 0 || iplen >= sizeof(ipbuf) || slash[1] == '\0')
            return NULL;
        memcpy(ipbuf, addrstr, iplen);
        ipbuf[iplen] = '\0';

        errno = 0;
        bitcnt = strtol(slash + 1, &end, 10);
        if (*end != '\0' || errno == ERANGE || bitcnt < 0 || bitcnt > 32) {
            my_log(LOG_WARNING, 0, "The bits part of the address is invalid: %s.", slash + 1);
            return NULL;
        }
        mask_h = bitcnt == 0 ? 0U : (0xFFFFFFFFU << (32 - (int)bitcnt));
    } else {
        if (strlen(addrstr) >= sizeof(ipbuf))
            return NULL;
        snprintf(ipbuf, sizeof(ipbuf), "%s", addrstr);
    }

    if (inet_pton(AF_INET, ipbuf, &in) != 1) {
        my_log(LOG_WARNING, 0, "Unable to parse address token '%s'.", addrstr);
        return NULL;
    }

    net_mask = htonl(mask_h);
    tmpSubnet = (struct SubnetList*)calloc(1, sizeof(struct SubnetList));
    if (tmpSubnet == NULL)
        return NULL;

    tmpSubnet->subnet_mask = net_mask;
    tmpSubnet->subnet_addr = in.s_addr & net_mask;
    tmpSubnet->allow = false;
    tmpSubnet->own = false;
    tmpSubnet->next = NULL;

    my_log(LOG_DEBUG, 0, "Config: IF: Parsed subnet to %s.",
           inetFmts(tmpSubnet->subnet_addr, tmpSubnet->subnet_mask, s1));

    return tmpSubnet;
}
