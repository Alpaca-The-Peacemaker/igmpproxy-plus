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
*   igmpproxy.c - The main file for the IGMP proxy application.
*/

#include "igmpproxy.h"

static void printUsage(const char *prog) {
    const char *p = (prog && *prog) ? prog : "igmpproxy";
    const char *slash = strrchr(p, '/');
    if (slash && slash[1])
        p = slash + 1;
    fprintf(stderr,
        "Usage: %s [-h] [-n] [-d] [-v [-v]] <configfile>\n"
        "       %s -t <configfile>\n"
        "       %s -S|-E|-Q|-R [statussocket]\n"
        "\n"
        "   -h   Display this help screen\n"
        "   -n   Do not run as a daemon\n"
        "   -d   Run in debug mode. Output all messages on stderr. Implies -n.\n"
        "   -v   Be verbose. Give twice to see even debug messages.\n"
        "   -t   Check the configuration file and exit.\n"
        "   -S   Print the live group table as JSON (default: /var/run/igmpproxy.sock, then /var/run/igmpproxy-plus.sock).\n"
        "   -E   Print the event log: joins, leaves, timeouts, queries (JSON Lines).\n"
        "   -Q   Send a general query now, so every member reports again.\n"
        "   -R   Reload the configuration file in-place without dropping active streams.\n"
        "\n"
        PACKAGE_STRING "\n",
        p, p, p);
}

// Local function Prototypes
static void signalHandler(int);
int     igmpProxyInit(void);
void    igmpProxyCleanUp(void);
void    igmpProxyRun(void);

// Global vars...
static volatile sig_atomic_t sighandled = 0;
#define GOT_SIGINT  0x01
#define GOT_SIGHUP  0x02

static const char *daemonConfigPath = NULL;
static sigset_t origSigMask;

// Holds the indices of the upstream IF...
int     upStreamIfIdx[MAX_UPS_VIFS];

// Daemon start time (monotonic ms)
msec_t  startTime;

int main( int ArgCn, char *ArgVc[] ) {

    int c, devnull = -1;
    bool NotAsDaemon = false;
    bool TestConfig = false;
    const char *ClientCmd = NULL;

    struct Config *config = NULL;
    struct passwd *pw = NULL;

    srand((unsigned int)(time(NULL) ^ getpid()));

    while ((c = getopt(ArgCn, ArgVc, "vdnhtSEQR")) != -1) {
        switch (c) {
        case 't':
            TestConfig = true;
            Log2Stderr = true;
            break;
        case 'S':
            ClientCmd = "status";
            break;
        case 'E':
            ClientCmd = "events";
            break;
        case 'Q':
            ClientCmd = "query";
            break;
        case 'R':
            ClientCmd = "reload";
            break;
        case 'n':
            NotAsDaemon = true;
            break;
        case 'd':
            Log2Stderr = true;
            NotAsDaemon = true;
            break;
        case 'v':
            if (LogLevel == LOG_INFO)
                LogLevel = LOG_DEBUG;
            else
                LogLevel = LOG_INFO;
            break;
        case 'h':
            printUsage(ArgVc[0]);
            exit(0);
        default:
            printUsage(ArgVc[0]);
            exit(1);
        }
    }

    if (ClientCmd) {
        const char *sock = NULL;
        if (optind < ArgCn) {
            sock = ArgVc[optind];
        } else {
            static const char *defaults[] = { "/var/run/igmpproxy.sock",
                                              "/var/run/igmpproxy-plus.sock", NULL };
            int i;
            for (i = 0; defaults[i]; i++) {
                if (access(defaults[i], F_OK) == 0) {
                    sock = defaults[i];
                    break;
                }
            }
            if (!sock)
                sock = defaults[0];
        }
        exit(controlClient(sock, ClientCmd));
    }

    if (optind != ArgCn - 1) {
        fputs("You must specify the configuration file.\n", stderr);
        exit(1);
    }
    daemonConfigPath = ArgVc[optind];

    if (TestConfig) {
        if (!loadConfig(daemonConfigPath)) {
            fputs("igmpproxy: configuration is invalid\n", stderr);
            exit(1);
        }
        printf("igmpproxy: configuration OK\n");
        exit(0);
    }

    if (geteuid() != 0) {
        fprintf(stderr, "igmpproxy: must be root\n");
        exit(1);
    }

    openlog("igmpproxy", LOG_PID, LOG_USER);
    my_log(LOG_DEBUG, 0, "Searching for config file at '%s'", daemonConfigPath);

    do {
        if (!loadConfig(daemonConfigPath)) {
            my_log(LOG_ERR, 0, "Unable to load config file...");
            break;
        }

        if (!igmpProxyInit()) {
            my_log(LOG_ERR, 0, "Unable to initialize IGMPproxy.");
            break;
        }

        if (!NotAsDaemon) {
            devnull = open("/dev/null", O_RDWR);
            if (devnull == -1)
                my_log(LOG_ERR, errno, "unable to open /dev/null");
        }

        config = getCommonConfig();

        if (config->user[0]) {
            pw = getpwnam(config->user);
            if (pw == NULL)
                my_log(LOG_ERR, 0, "unknown user %s", config->user);
        }

        if (config->chroot[0]) {
            if (chroot(config->chroot) != 0 || chdir("/") != 0)
                my_log(LOG_ERR, errno, "unable to chroot to %s", config->chroot);
        }

        if (pw != NULL) {
            if (setgroups(1, &pw->pw_gid) != 0 ||
#if defined(__NetBSD__)
                setgid(pw->pw_gid) != 0 || setegid(pw->pw_gid) != 0 ||
                setuid(pw->pw_uid) != 0 || seteuid(pw->pw_uid) != 0
#else
                setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) != 0 ||
                setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid) != 0
#endif
            )
                my_log(LOG_ERR, errno, "unable to drop privileges to %s", config->user);
        }

        if (!NotAsDaemon) {
            pid_t pid = fork();
            if (pid < 0)
                my_log(LOG_ERR, errno, "fork failed");
            if (pid > 0)
                exit(0);

            if (setsid() < 0 ||
                dup2(devnull, STDIN_FILENO) < 0 ||
                dup2(devnull, STDOUT_FILENO) < 0 ||
                dup2(devnull, STDERR_FILENO) < 0) {
                my_log(LOG_ERR, errno, "failed to detach daemon");
            }
            if (devnull > STDERR_FILENO)
                close(devnull);
        }

        igmpProxyRun();
        igmpProxyCleanUp();

    } while (false);

    my_log(LOG_INFO, 0, "Shutdown complete....");
    exit(0);
}

int igmpProxyInit(void) {
    struct sigaction sa;
    sigset_t blockSet;
    int Err;

    signal(SIGPIPE, SIG_IGN);

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = signalHandler;
    sa.sa_flags = 0;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    // Block caught signals outside pselect() so no signal can race the loop check
    sigemptyset(&blockSet);
    sigaddset(&blockSet, SIGTERM);
    sigaddset(&blockSet, SIGINT);
    sigaddset(&blockSet, SIGHUP);
    sigprocmask(SIG_BLOCK, &blockSet, &origSigMask);

    buildIfVc();
    configureVifs();

    switch (Err = enableMRouter()) {
    case 0: break;
    case EADDRINUSE: my_log(LOG_ERR, EADDRINUSE, "MC-Router API already in use"); break;
    default: my_log(LOG_ERR, Err, "MRT_INIT failed");
    }

    {
        unsigned Ix;
        struct IfDesc *Dp;
        int vifcount = 0, upsvifcount = 0, downcount = 0, queriercount = 0;

        for (Ix = 0; Ix < MAX_UPS_VIFS; Ix++)
            upStreamIfIdx[Ix] = -1;

        for (Ix = 0; (Dp = getIfByIx(Ix)); Ix++) {
            if (Dp->InAdr.s_addr && !(Dp->Flags & IFF_LOOPBACK)) {
                if (Dp->state == IF_STATE_UPSTREAM) {
                    if (upsvifcount < MAX_UPS_VIFS) {
                        my_log(LOG_DEBUG, 0, "Found upstream IF #%d, assigning as upstream VIF %u",
                            upsvifcount, Ix);
                        upStreamIfIdx[upsvifcount++] = (int)Ix;
                    } else {
                        my_log(LOG_ERR, 0, "Cannot set VIF #%u as upstream as well. Max upstream VIF count is %d",
                            Ix, MAX_UPS_VIFS);
                    }
                }

                if (Dp->state != IF_STATE_DISABLED) {
                    addVIF(Dp);
                    vifcount++;
                }
                if (Dp->state == IF_STATE_DOWNSTREAM)
                    downcount++;
                if (Dp->state == IF_STATE_QUERIER)
                    queriercount++;
            }
        }

        if (upsvifcount == 0 && (downcount > 0 || queriercount == 0)) {
            my_log(LOG_ERR, 0, "There must be at least 1 Vif as upstream.");
        }
    }

    k_raise_memberships(getCommonConfig()->maxMemberships);
    eventLogInit();
    {
        struct Config *c = getCommonConfig();
        eventLog("start", 0, NULL, 0,
                 "\"version\":\"%s\",\"fastleave\":\"%s\",\"query_version\":%u,"
                 "\"robustness\":%u,\"query_interval_ms\":%u,\"query_response_interval_ms\":%u,"
                 "\"last_member_query_interval_ms\":%u,\"last_member_query_count\":%u,"
                 "\"upstream_leave_delay_ms\":%u",
                 PACKAGE_VERSION, fastLeaveName(c->fastLeave), c->queryVersion,
                 c->robustnessValue, c->queryInterval, c->queryResponseInterval,
                 c->lastMemberQueryInterval, c->lastMemberQueryCount, c->upstreamLeaveDelay);
    }
    initIgmp();
    initRouteTable();
    callout_init();
    controlInit();
    startTime = now_ms();

    return 1;
}

/**
*   Reloads the configuration file in-place on SIGHUP or "igmpproxy -R".
*   Active streams and upstream IGMP memberships stay uninterrupted.
*/
bool reloadDaemonConfig(void) {
    struct Config *c = getCommonConfig();
    char oldEventLog[sizeof(c->eventLog)];
    int oldUpStreamIfIdx[MAX_UPS_VIFS];
    short oldState[MAX_IF];
    unsigned char oldThresh[MAX_IF];
    unsigned int oldRate[MAX_IF];
    unsigned int oldVif[MAX_IF];
    struct IfDesc *Dp;
    unsigned Ix;
    int upsvifcount = 0;

    if (!daemonConfigPath)
        return false;
    if (c->chroot[0]) {
        my_log(LOG_WARNING, 0, "Live reload is not supported inside chroot");
        return false;
    }

    snprintf(oldEventLog, sizeof(oldEventLog), "%s", c->eventLog);
    memcpy(oldUpStreamIfIdx, upStreamIfIdx, sizeof(oldUpStreamIfIdx));
    for (Ix = 0; Ix < MAX_IF; Ix++) {
        Dp = getIfByIx(Ix);
        oldState[Ix] = Dp ? Dp->state : IF_STATE_DISABLED;
        oldThresh[Ix] = Dp ? Dp->threshold : DEFAULT_THRESHOLD;
        oldRate[Ix] = Dp ? Dp->ratelimit : DEFAULT_RATELIMIT;
        oldVif[Ix] = Dp ? Dp->index : (unsigned int)-1;
    }

    if (!reloadConfig(daemonConfigPath)) {
        eventLog("reload_failed", 0, NULL, 0, NULL);
        return false;
    }

    configureVifs();

    for (Ix = 0; Ix < MAX_UPS_VIFS; Ix++)
        upStreamIfIdx[Ix] = -1;

    for (Ix = 0; (Dp = getIfByIx(Ix)); Ix++) {
        bool wasActive = (oldState[Ix] != IF_STATE_DISABLED && oldVif[Ix] != (unsigned int)-1);
        bool wasDownOrQ = (oldState[Ix] == IF_STATE_DOWNSTREAM || oldState[Ix] == IF_STATE_QUERIER);
        bool nowActive = (Dp->InAdr.s_addr && !(Dp->Flags & IFF_LOOPBACK) && Dp->state != IF_STATE_DISABLED);
        bool nowDownOrQ = (nowActive && (Dp->state == IF_STATE_DOWNSTREAM || Dp->state == IF_STATE_QUERIER));

        if (oldState[Ix] == IF_STATE_DOWNSTREAM && (!nowActive || Dp->state != IF_STATE_DOWNSTREAM) &&
            oldVif[Ix] < MAXVIFS) {
            routeDropDownstreamVif(oldVif[Ix]);
        }
        if (wasDownOrQ && !nowDownOrQ) {
            k_leave(Dp, allrouters_group);
            k_leave(Dp, alligmp3_group);
        }
        if (nowActive && Dp->state == IF_STATE_UPSTREAM && upsvifcount < MAX_UPS_VIFS) {
            upStreamIfIdx[upsvifcount++] = (int)Ix;
        }
        if (nowActive) {
            if (!wasActive || Dp->index == (unsigned int)-1 ||
                Dp->threshold != oldThresh[Ix] || Dp->ratelimit != oldRate[Ix]) {
                addVIF(Dp);
            }
            if (!wasDownOrQ && nowDownOrQ) {
                k_join(Dp, allrouters_group);
                k_join(Dp, alligmp3_group);
                sendGeneralQueryOnIf(Dp, "startup");
            }
        }
    }

    // Reconcile routes (leaves any removed upstream before we delVIF it)
    routeTableOnReload(oldUpStreamIfIdx);

    for (Ix = 0; (Dp = getIfByIx(Ix)); Ix++) {
        bool nowActive = (Dp->InAdr.s_addr && !(Dp->Flags & IFF_LOOPBACK) && Dp->state != IF_STATE_DISABLED);
        if (!nowActive && Dp->index != (unsigned int)-1)
            delVIF(Dp);
    }

    c = getCommonConfig();
    k_raise_memberships(c->maxMemberships);
    eventLogReload(oldEventLog);
    rescheduleGeneralQuery();
    eventLog("reload", 0, NULL, 0,
             "\"fastleave\":\"%s\",\"query_version\":%u,\"robustness\":%u,"
             "\"query_interval_ms\":%u,\"query_response_interval_ms\":%u,"
             "\"last_member_query_interval_ms\":%u,\"last_member_query_count\":%u,"
             "\"upstream_leave_delay_ms\":%u",
             fastLeaveName(c->fastLeave), c->queryVersion, c->robustnessValue,
             c->queryInterval, c->queryResponseInterval,
             c->lastMemberQueryInterval, c->lastMemberQueryCount, c->upstreamLeaveDelay);
    return true;
}

void igmpProxyCleanUp(void) {
    my_log(LOG_DEBUG, 0, "clean handler called");

    free_all_callouts();
    controlCleanUp();
    clearAllRoutes();
    clearQuerierGroups();
    disableMRouter();
    eventLog("exit", 0, NULL, 0, NULL);
    eventLogClose();
}

void igmpProxyRun(void) {
    struct Config *config = getCommonConfig();
    int     recvlen;
    int     MaxFD, Rt, ctl;
    long    waitMs;
    fd_set  ReadFDS;
    socklen_t dummy = 0;
    struct  timespec tv;
    msec_t  now, nextRoute = 0;

    sendGeneralMembershipQuery();

    for (;;) {
        if (sighandled & GOT_SIGINT) {
            sighandled &= ~GOT_SIGINT;
            my_log(LOG_NOTICE, 0, "Got an interrupt signal. Exiting.");
            break;
        }
        if (sighandled & GOT_SIGHUP) {
            sighandled &= ~GOT_SIGHUP;
            my_log(LOG_NOTICE, 0, "Got SIGHUP: reloading configuration in-place.");
            reloadDaemonConfig();
        }

        if (config->rescanVif)
            rebuildIfVc();

        now = now_ms();
        waitMs = timer_nextTimer(now);
        if (nextRoute) {
            long r = nextRoute > now ? (long)(nextRoute - now) : 0;
            if (waitMs < 0 || r < waitMs)
                waitMs = r;
        }
        if (waitMs < 0 || waitMs > (config->rescanVif ? 1000 : 3000))
            waitMs = config->rescanVif ? 1000 : 3000;
        tv.tv_sec = waitMs / 1000;
        tv.tv_nsec = (waitMs % 1000) * 1000000L;

        FD_ZERO(&ReadFDS);
        FD_SET(MRouterFD, &ReadFDS);
        MaxFD = MRouterFD;
        ctl = controlFd();
        if (ctl >= 0) {
            FD_SET(ctl, &ReadFDS);
            if (ctl > MaxFD)
                MaxFD = ctl;
        }

        Rt = pselect(MaxFD + 1, &ReadFDS, NULL, NULL, &tv, &origSigMask);

        if (Rt < 0) {
            if (errno != EINTR)
                my_log(LOG_WARNING, errno, "pselect() failure");
            continue;
        }
        if (Rt > 0) {
            if (FD_ISSET(MRouterFD, &ReadFDS)) {
                dummy = 0;
                recvlen = recvfrom(MRouterFD, recv_buf, RECV_BUF_SIZE,
                                   0, NULL, &dummy);
                if (recvlen < 0) {
                    if (errno != EINTR)
                        my_log(LOG_ERR, errno, "recvfrom");
                } else {
                    acceptIgmp(recvlen);
                }
            }
            if (ctl >= 0 && FD_ISSET(ctl, &ReadFDS))
                controlAccept();
        }

        now = now_ms();
        {
            msec_t q = querierTick(now);
            callout_run(now);
            nextRoute = routeTableTick(now);
            if (q && (!nextRoute || q < nextRoute))
                nextRoute = q;
        }
    }
}

static void signalHandler(int sig) {
    switch (sig) {
    case SIGINT:
    case SIGTERM:
        sighandled |= GOT_SIGINT;
        break;
    case SIGHUP:
        sighandled |= GOT_SIGHUP;
        break;
    }
}
