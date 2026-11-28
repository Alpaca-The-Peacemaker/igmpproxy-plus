#!/usr/bin/env python3
"""
Flood test for igmpproxy-plus (Linux, root): a device on the LAN floods
IGMPv3 reports, from its own address and from 230 spoofed ones, asking for
thousands of groups. The proxy must stay up, keep its table within
maxgroups, give no device more than maxgroupsperhost groups, rate-limit its
log, and work normally again once the flood stops.

Uses the namespaces of nstest.py (router br0 10.0.2.1, rx1 10.0.2.11).

usage: limits-test.py <igmpproxy binary>   (exit 1 on failure)
"""
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nstest import GROUP, RECV, SENDER, Proc, ns, setup, teardown  # noqa: E402

SOCK = "/var/run/igmpproxy.sock"
MAXG, PERHOST = 200, 20

# IGMPv3 reports with 100 group records each, with a given IP source
FLOOD = r"""
import socket, struct, sys
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
own = sys.argv[1]
srcs = [own] + ["10.0.2.%d" % i for i in range(20, 250)]
n = 0
for src in srcs:
    for pkt in range(3):            # 300 groups per source
        recs = b""
        for k in range(100):
            grp = "239.%d.%d.%d" % (100 + n // 65536, n // 256 % 256, n % 256)
            n += 1
            recs += struct.pack("!BBH4s", 4, 0, 0, socket.inet_aton(grp))
        igmp = struct.pack("!BBHHH", 0x22, 0, 0, 0, 100) + recs
        igmp = igmp[:2] + struct.pack("!H", csum(igmp)) + igmp[4:]
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0xc0, 20 + len(igmp), 0, 0, 1, 2, 0,
                         socket.inet_aton(src), socket.inet_aton("224.0.0.22"))
        s.sendto(ip + igmp, ("224.0.0.22", 0))
print("sent", n, "group records from", len(srcs), "sources")
"""


def status(binary):
    return json.loads(ns("rtr", f"{binary} -S {SOCK}"))


def main():
    binary = sys.argv[1]
    tmp = tempfile.mkdtemp(prefix="limits-")
    conf = os.path.join(tmp, "igmpproxy.conf")
    with open(conf, "w") as f:
        f.write(f"eventlog {tmp}/ev.jsonl\nqueryinterval 3s\nqueryresponseinterval 1s\n"
                f"maxgroups {MAXG}\nmaxgroupsperhost {PERHOST}\n"
                "phyint u0 upstream\n  altnet 10.0.1.0/24\n"
                "phyint br0 downstream\nphyint lo disabled\n")
    problems, procs = [], []
    setup()
    try:
        log = os.path.join(tmp, "proxy.log")
        proxy = Proc(f"nsenter --net=/run/netns/rtr {binary} -d -v {conf}", log)
        procs.append(proxy)
        time.sleep(1.5)
        out = ns("rx1", f"python3 -c '{FLOOD}' 10.0.2.11")
        print(out.strip())
        time.sleep(2)
        if proxy.p.poll() is not None:
            problems.append("the proxy died during the flood")
            raise RuntimeError
        st = status(binary)
        hosts = {}
        for g in st["groups"]:
            for m in g["members"]:
                for h in m["hosts"]:
                    hosts[h["address"]] = hosts.get(h["address"], 0) + 1
        most = max(hosts.values()) if hosts else 0
        print(f"during the flood: {len(st['groups'])} groups in the table (group_count {st.get('group_count')}), "
              f"most groups for one device {most}, refused: group limit {st.get('group_limit_refused')}, "
              f"device limit {st.get('device_limit_refused')}")
        if len(st["groups"]) > MAXG:
            problems.append(f"{len(st['groups'])} groups in the table, limit {MAXG}")
        if most > PERHOST:
            problems.append(f"a device got {most} groups, limit {PERHOST}")
        if not st.get("group_limit_refused") or not st.get("device_limit_refused"):
            problems.append("the refused counters did not count")
        warnings = sum(1 for l in open(log) if "refused" in l)
        print(f"log lines about the limits: {warnings}")
        if warnings > 6:
            problems.append(f"{warnings} log lines for one flood, the log is not rate limited")
        ev = [json.loads(l) for l in ns("rtr", f"{binary} -E {SOCK}").splitlines() if l.startswith("{")]
        kinds = {e["ev"] for e in ev}
        if not {"group_limit", "device_limit"} <= kinds:
            problems.append(f"limit events missing: {sorted(kinds)}")

        # after the flood: the fake groups time out (7 s here) and a real
        # receiver gets its stream as usual
        time.sleep(10)
        st = status(binary)
        print(f"10 s after the flood: {len(st['groups'])} groups left")
        procs.append(Proc(f"nsenter --net=/run/netns/src python3 -c '{SENDER}' lim-sender", os.devnull))
        procs.append(Proc(f"nsenter --net=/run/netns/rx2 python3 -u -c '{RECV}' lim-recv", os.devnull))
        time.sleep(3)
        st = status(binary)
        g = next((g for g in st["groups"] if g["group"] == GROUP), None)
        ok = g is not None and any(m["forwarding"] for m in g["members"]) and g.get("upstream") == "joined"
        print(f"real receiver after the flood: {'streaming' if ok else 'NOT streaming'}")
        if not ok:
            problems.append("a real receiver did not get its stream after the flood")
    except RuntimeError:
        pass
    finally:
        for p in procs:
            p.kill()
        time.sleep(0.3)
        teardown()

    for p in problems:
        print("FAIL:", p)
    print("limits test passed" if not problems else f"{len(problems)} problems")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
