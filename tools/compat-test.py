#!/usr/bin/env python3
"""
IGMPv1/v2/v3 compatibility matrix for igmpproxy-plus (Linux, root).

Uses the namespaces from nstest.py: sender -> proxy -> two receivers on one
LAN segment. Each receiver is forced to an IGMP version with
net.ipv4.conf.<if>.force_igmp_version, like an old set-top box would be.

For every query version (3, 2) and fast leave mode (off, on, auto) it checks:
  - every host version receives the stream
  - after a leave the stream stops (IGMPv1 has no leave message: it ages out)
  - in mixed v2+v3 setups, the host that stays keeps its stream

usage: compat-test.py <igmpproxy binary>   (prints a table, exit 1 on failure)
"""
import json
import os
import signal
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nstest import GROUP, PORT, RECV, SENDER, Proc, ns, pkt_times, setup, teardown  # noqa: E402

SOCK = "/var/run/igmpproxy.sock"


def scenario(binary, qv, mode, hosts, leaver, silent=(), lost=(), extra="", hold=3, post=5, unheard=()):
    """hosts: {1: ver, ...}; leaver: receiver that leaves (or None);
    silent: receivers that never see IGMP queries, so never answer them;
    lost: receivers that go mute right after joining, like a box that loses
    power without sending a leave; extra: global config lines;
    hold: seconds to wait between the joins and the leave;
    post: seconds to watch after the leave;
    unheard: receivers whose join report is lost (or suppressed, or sent
    before a proxy restart), so the proxy has never heard of them but they
    still answer queries."""
    tmp = tempfile.mkdtemp(prefix="compat-")
    conf = os.path.join(tmp, "igmpproxy.conf")
    with open(conf, "w") as f:
        f.write(f"queryversion {qv}\nfastleave {mode}\n{extra}"
                "phyint u0 upstream\n  altnet 10.0.1.0/24\n"
                "phyint br0 downstream\nphyint lo disabled\n")
    setup()
    procs = []
    res = {}
    try:
        dumps = {}
        for i in hosts:
            ns(f"rx{i}", f"sysctl -qw net.ipv4.conf.r{i}.force_igmp_version={hosts[i]}")
            if i in silent:
                ns(f"rx{i}", "iptables -A INPUT -p igmp -j DROP")
            dumps[i] = os.path.join(tmp, f"rx{i}.txt")
            procs.append(Proc(f"nsenter --net=/run/netns/rx{i} tcpdump -tt -n -l -i r{i} udp port {PORT}", dumps[i]))
        procs.append(Proc(f"nsenter --net=/run/netns/rtr {binary} -d -v -v {conf}", os.path.join(tmp, "proxy.log")))
        time.sleep(1)
        procs.append(Proc(f"nsenter --net=/run/netns/src python3 -c '{SENDER}' compat-sender", os.devnull))
        time.sleep(0.5)
        rx = {}
        # The leaver joins last: in IGMPv2 only the host that reported last
        # sends a leave, so this is the case where a leave really arrives.
        for i in sorted(hosts, key=lambda h: h == leaver):
            if i in unheard:
                ns(f"rx{i}", "iptables -A OUTPUT -p igmp -j DROP")
            rx[i] = Proc(f"nsenter --net=/run/netns/rx{i} python3 -u -c '{RECV}' compat-recv", os.path.join(tmp, f"r{i}.log"))
            procs.append(rx[i])
            time.sleep(1.5)       # staggered, so v2 report suppression cannot hide anyone
            if i in unheard:
                ns(f"rx{i}", "iptables -D OUTPUT -p igmp -j DROP")
            if i in lost:
                ns(f"rx{i}", "iptables -A OUTPUT -p igmp -j DROP")
        time.sleep(hold)

        st = json.loads(ns("rtr", f"{binary} -S {SOCK}"))
        g = next((g for g in st["groups"] if g["group"] == GROUP), None)
        res["compat"] = g["members"][0]["compat"] if g and g["members"] else None

        t_leave = time.time()
        for i in hosts:
            got = [t for t in pkt_times(dumps[i]) if t_leave - 2 < t <= t_leave]
            res[f"rx{i}_receives"] = len(got) > 20
        if leaver:
            os.killpg(rx[leaver].p.pid, signal.SIGUSR1)
        time.sleep(post)
        t_end = time.time() - 0.3      # allow for tcpdump line buffering
        if leaver:
            after = [t for t in pkt_times(dumps[leaver]) if t > t_leave]
            res["stop_s"] = round(after[-1] - t_leave, 2) if after else 0.0
            worst = None
            for i in hosts:
                if i != leaver:
                    ts = [t for t in pkt_times(dumps[i]) if t > t_leave - 1]
                    if ts:
                        res["stayer_last_s"] = round(ts[-1] - t_leave, 2)
                    # judge continuity over the first 5 s after the leave
                    ts = [t for t in ts if t <= t_leave + 5]
                    # include the silence after the last packet: a stream that
                    # stops completely must count as a gap
                    gaps = [b - a for a, b in zip(ts, ts[1:])] + ([min(t_end, t_leave + 5) - ts[-1]] if ts else [])
                    g = round(max(gaps), 2) if gaps else 99.0
                    worst = g if worst is None else max(worst, g)
            if worst is not None:
                res["stayer_gap_s"] = worst
    finally:
        for p in procs:
            p.kill()
        time.sleep(0.3)
        teardown()
    return res


CASES = [
    # name,                   hosts,                leaver, silent
    ("v1 host",               {1: 1},               None,   ()),
    ("v2 host",               {1: 2},               1,      ()),
    ("v3 host",               {1: 3},               1,      ()),
    ("v2+v3, v3 leaves",      {1: 2, 2: 3},         2,      ()),
    ("v2+v3, v2 leaves",      {1: 2, 2: 3},         1,      ()),
    ("v2+v2, one leaves",     {1: 2, 2: 2},         2,      ()),
    ("3x v2, one leaves",     {1: 2, 2: 2, 3: 2},   1,      ()),
    ("v2 + silent v2 stays",  {1: 2, 2: 2},         1,      (2,)),
]

# Short query timers, so whole query cycles pass during the test.
SHORT = "queryinterval 4s\nqueryresponseinterval 1s\n"
# Two IGMPv2 boxes for longer than a query cycle: report suppression lets one
# box stay quiet for whole cycles. The quiet one must keep its stream.
LONG_CASE = ("2x v2 long, one leaves", {1: 2, 2: 2}, 2, (), (), SHORT, 12, 5)
# A box that goes mute after joining (suppressed by the other box's reports,
# or powered off: the router cannot tell). When the other box leaves, the
# mute one keeps its stream until the membership timeout
# (robustness 3 x 4 s + 1 s = 13 s after the last report it was credited
# with), never cut at the leave.
MUTED_CASE = ("v2 muted stays, other leaves", {1: 2, 2: 2}, 1, (), (2,),
              SHORT + "robustness 3\n", 12, 17)
GMI_S = 13
# A box the proxy never heard (join lost, suppressed, or made before a proxy
# restart) watches the same channel as the box that leaves. Fast leave "on"
# used to cut it off: black screen until the stream was joined again.
UNHEARD_CASE = ("v2 unheard stays", {1: 2, 2: 2}, 1, (), (), "", 3, 5, (2,))


def expect(qv, mode, name, hosts, leaver, r):
    problems = []
    for i in hosts:
        if not r.get(f"rx{i}_receives"):
            problems.append(f"rx{i} (IGMPv{hosts[i]}) got no stream")
    if r.get("_muted"):
        last = r.get("stayer_last_s")
        if r.get("stayer_gap_s") is None or r["stayer_gap_s"] > 0.2:
            problems.append(f"mute box lost the stream at the leave (gap {r.get('stayer_gap_s')} s)")
        elif last is None or last < 5.0 or last > GMI_S + 2:
            problems.append(f"mute box stream duration unexpected ({last} s, expected ~5..{GMI_S + 2} s)")
        return problems
    if leaver:
        if len(hosts) == 1:
            fast_v3 = (qv == 3 and hosts.get(leaver) == 3 and mode in ("on", "auto"))
            max_stop = 0.5 if fast_v3 else 3.0
            if r.get("stop_s") is None or r["stop_s"] > max_stop:
                problems.append(f"stream did not stop in <= {max_stop}s after leave ({r.get('stop_s')} s)")
        if len(hosts) > 1:
            # a channel must keep flowing while any other known box watches it
            limit = 0.2
            if r.get("stayer_gap_s") is None or r["stayer_gap_s"] > limit:
                problems.append(f"staying host lost the stream (gap {r.get('stayer_gap_s')} s)")
    return problems


def main():
    binary = sys.argv[1]
    failed = 0
    print(f"{'query':6} {'mode':5} {'case':20} {'compat':7} {'stop':>6} {'stayer gap':>10}  result")
    for qv in (3, 2):
        for mode in ("off", "on", "auto"):
            for case in CASES + [LONG_CASE, MUTED_CASE, UNHEARD_CASE]:
                name, hosts, leaver, silent = case[:4]
                lost, extra, hold, post = case[4:8] if len(case) > 4 else ((), "", 3, 5)
                unheard = case[8] if len(case) > 8 else ()
                only = os.environ.get("COMPAT_ONLY")
                if only and only not in name:
                    continue
                r = scenario(binary, qv, mode, hosts, leaver, silent, lost, extra, hold, post, unheard)
                if lost:
                    r["_muted"] = True
                probs = expect(qv, mode, name, hosts, leaver, r)
                failed += bool(probs)
                print(f"v{qv:<5} {mode:5} {name:20} {str(r.get('compat')):7} "
                      f"{str(r.get('stop_s', '-')):>6} {str(r.get('stayer_gap_s', '-')):>10}  "
                      f"{'ok' if not probs else 'FAIL: ' + '; '.join(probs)}", flush=True)
    print("\nall compatibility cases passed" if not failed else f"\n{failed} cases failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
