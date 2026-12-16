#!/usr/bin/env python3
"""
Regression and live-reload test suite for igmpproxy-plus (Linux, root).

Verifies:
  1. Zero-downtime SIGHUP / -R live reload (zero packet gap, new settings take
     effect, invalid reload config is rejected cleanly without dropping streams)
  2. Non-canonical CIDR masking (e.g. whitelist 239.1.1.99/24) and EOF token
     without trailing newline
  3. Upstream IGMPMSG_NOCACHE flood cannot exhaust maxgroups, inject link-local
     224.0.0.x entries, or block downstream LAN viewers
  4. IGMPv3 auxwords stride parsing, bad IGMP checksum rejection, IS_IN({})
     no-op, BLOCK_OLD_SOURCES leave query, and single forward_stop on repeated
     IGMPv3 TO_IN({}) leave packets
  5. Three-router querier election (intermediate IP cannot hijack lowest querier)

usage: regression-test.py <igmpproxy binary>
"""
import json
import os
import shutil
import signal
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nstest import GROUP, PORT, RECV, SENDER, Proc, ns, pkt_times, setup, sh, teardown  # noqa: E402


def status(binary, sock):
    return json.loads(ns("rtr", f"{binary} -S {sock}"))


def events(binary, sock):
    return [json.loads(l) for l in ns("rtr", f"{binary} -E {sock}").splitlines() if l.startswith("{")]


RAW_HELPER = r'''
import socket, struct, sys

def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return ~s & 0xffff

def send_igmp(src, dst, payload, bad_csum=False):
    c = (csum(payload) ^ 0x1234) if bad_csum else csum(payload)
    igmp = payload[:2] + struct.pack("!H", c) + payload[4:]
    opt = b"\x94\x04\x00\x00"
    ip = struct.pack("!BBHHHBBH4s4s", 0x46, 0xc0, 24 + len(igmp), 0, 0, 1, 2, 0,
                     socket.inet_aton(src), socket.inet_aton(dst)) + opt
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    s.sendto(ip + igmp, (dst, 0))
    s.close()

mode = sys.argv[1]
src = sys.argv[2]

if mode == "bad_csum":
    # IGMPv2 report for 239.1.1.77 with deliberately corrupted checksum
    p = struct.pack("!BBH4s", 0x16, 0, 0, socket.inet_aton("239.1.1.77"))
    send_igmp(src, "239.1.1.77", p, bad_csum=True)

elif mode == "auxwords":
    # Record 1: TO_EX(239.1.1.88) with auxwords=2 (8 bytes aux data)
    # Record 2: TO_EX(239.1.1.89) with auxwords=0
    r1 = struct.pack("!BBH4s", 4, 2, 0, socket.inet_aton("239.1.1.88")) + (b"\xaa" * 8)
    r2 = struct.pack("!BBH4s", 4, 0, 0, socket.inet_aton("239.1.1.89"))
    p = struct.pack("!BBHHH", 0x22, 0, 0, 0, 2) + r1 + r2
    send_igmp(src, "224.0.0.22", p)

elif mode == "is_in_empty":
    # IS_IN({}) (type 1, nsrcs=0) for 239.1.1.89 - must NOT be treated as a leave
    r = struct.pack("!BBH4s", 1, 0, 0, socket.inet_aton("239.1.1.89"))
    p = struct.pack("!BBHHH", 0x22, 0, 0, 0, 1) + r
    send_igmp(src, "224.0.0.22", p)

elif mode == "double_to_in":
    # Two TO_IN({}) packets 100 ms apart (standard IGMPv3 robustness=2 leave)
    import time
    r = struct.pack("!BBH4s", 3, 0, 0, socket.inet_aton("239.1.1.89"))
    p = struct.pack("!BBHHH", 0x22, 0, 0, 0, 1) + r
    send_igmp(src, "224.0.0.22", p)
    time.sleep(0.1)
    send_igmp(src, "224.0.0.22", p)

elif mode == "block_old":
    # Join 239.1.1.90 via IS_IN({10.0.1.2}), then leave via BLOCK_OLD_SOURCES({10.0.1.2})
    import time
    r_join = struct.pack("!BBH4s4s", 1, 0, 1, socket.inet_aton("239.1.1.90"), socket.inet_aton("10.0.1.2"))
    send_igmp(src, "224.0.0.22", struct.pack("!BBHHH", 0x22, 0, 0, 0, 1) + r_join)
    time.sleep(0.4)
    r_blk = struct.pack("!BBH4s4s", 6, 0, 1, socket.inet_aton("239.1.1.90"), socket.inet_aton("10.0.1.2"))
    send_igmp(src, "224.0.0.22", struct.pack("!BBHHH", 0x22, 0, 0, 0, 1) + r_blk)

elif mode == "query":
    grp = "0.0.0.0"
    p = struct.pack("!BBH4s", 0x11, 10, 0, socket.inet_aton(grp))
    send_igmp(src, "224.0.0.1", p)
'''

UPSTREAM_SCAN = r'''
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 8)
s.sendto(b"ll", ("224.0.0.251", 5000))
for i in range(1, 180):
    s.sendto(b"x", ("239.99.0.%d" % i, 5000))
s.close()
'''


def main():
    binary = sys.argv[1]
    tmp = tempfile.mkdtemp(prefix="regr-")
    sock = os.path.join(tmp, "proxy.sock")
    evlog = os.path.join(tmp, "events.jsonl")
    conf = os.path.join(tmp, "igmpproxy.conf")
    helper = os.path.join(tmp, "raw.py")
    scan = os.path.join(tmp, "scan.py")
    with open(helper, "w") as f:
        f.write(RAW_HELPER)
    with open(scan, "w") as f:
        f.write(UPSTREAM_SCAN)

    problems, procs = [], []
    setup()
    try:
        ns("rtr", "ip addr del 10.0.2.1/24 dev br0")
        ns("rtr", "ip addr add 10.0.2.10/24 dev br0")
        for n in ("rx1", "rx2", "rx3"):
            ns(n, "ip route replace default via 10.0.2.10")

        # 1 & 2: Non-canonical CIDR (239.1.1.99/24) + no trailing newline at EOF + live reload
        with open(conf, "wb") as f:
            f.write((
                f"controlsocket {sock}\n"
                f"eventlog {evlog}\n"
                "fastleave off\n"
                "maxgroups 50\n"
                "lastmemberinterval 400ms\n"
                "lastmembercount 2\n"
                "phyint u0 upstream\n"
                "  altnet 10.0.1.99/24\n"
                "phyint br0 downstream\n"
                "  whitelist 239.1.1.99/24\n"
                "phyint lo disabled"  # intentionally no trailing newline!
            ).encode())

        cap1 = os.path.join(tmp, "rx1.txt")
        procs.append(Proc(f"nsenter --net=/run/netns/rx1 tcpdump -tt -n -l -i r1 udp port {PORT}", cap1))
        proxy = Proc(f"nsenter --net=/run/netns/rtr {binary} -d -v {conf}", os.path.join(tmp, "proxy.log"))
        procs.append(proxy)
        time.sleep(1.0)

        procs.append(Proc(f"nsenter --net=/run/netns/src python3 -c '{SENDER}' regr-sender", os.devnull))
        r1 = Proc(f"nsenter --net=/run/netns/rx1 python3 -u -c '{RECV}' regr-recv", os.path.join(tmp, "r1.log"))
        procs.append(r1)
        time.sleep(3.0)

        st = status(binary, sock)
        if not any(g["group"] == GROUP and g["upstream"] == "joined" for g in st["groups"]):
            problems.append("non-canonical CIDR whitelist / EOF token failed to forward stream")

        # 3: Unsolicited upstream NOCACHE flood (180 groups vs maxgroups=50) + link-local 224.0.0.251
        ns("src", f"python3 {scan}")
        time.sleep(1.0)
        st = status(binary, sock)
        if any(g["group"].startswith("224.0.0.") for g in st["groups"]):
            problems.append("link-local 224.0.0.x entered routing table from upstream upcall")
        if st["group_count"] > 50:
            problems.append(f"upstream NOCACHE flood exceeded maxgroups 50 ({st['group_count']})")

        # Join a second legitimate channel (239.1.1.2) after the upstream scan -> must NOT be refused!
        recv2_code = RECV.replace(GROUP, "239.1.1.2")
        r2 = Proc(f"nsenter --net=/run/netns/rx2 python3 -u -c '{recv2_code}' regr-recv2", os.devnull)
        procs.append(r2)
        time.sleep(1.5)
        st = status(binary, sock)
        if st.get("group_limit_refused", 0) != 0 or not any(g["group"] == "239.1.1.2" for g in st["groups"]):
            problems.append(f"upstream NOCACHE flood blocked downstream LAN join: refused={st.get('group_limit_refused')}")
        r2.kill()

        # 1b: Live reload (-R) while rx1 is actively watching GROUP -> zero packet gap!
        t_before_reload = time.time()
        with open(conf, "w") as f:
            f.write(
                f"controlsocket {sock}\n"
                f"eventlog {evlog}\n"
                "fastleave auto\n"
                "maxgroups 100\n"
                "lastmemberinterval 300ms\n"
                "lastmembercount 2\n"
                "querierelection on\n"
                "phyint u0 upstream\n"
                "  altnet 10.0.1.0/24\n"
                "phyint br0 downstream\n"
                "  whitelist 239.1.1.0/24\n"
                "phyint lo disabled\n"
            )
        ans = ns("rtr", f"{binary} -R {sock}")
        if '"reloaded":true' not in ans:
            problems.append(f"live reload -R failed: {ans!r}")
        time.sleep(1.5)
        st = status(binary, sock)
        if st["config"]["fastleave"] != "auto" or st["config"]["max_groups"] != 100:
            problems.append(f"live reload did not update active config: {st['config']}")

        # 1c: Broken config reload must be rejected cleanly without killing daemon or dropping stream
        with open(conf, "w") as f:
            f.write(
                f"controlsocket {sock}\n"
                "queryinterval 5s\n"
                "queryresponseinterval 10s\n"  # invalid: QRI >= QI
                "phyint u0 upstream\n"
                "phyint br0 downstream\n"
            )
        bad = sh(f"nsenter --net=/run/netns/rtr {binary} -R {sock}", check=False)
        if '"error"' not in bad or proxy.p.poll() is not None:
            problems.append(f"invalid reload was not cleanly rejected: {bad!r}")

        # Restore valid config via SIGHUP
        with open(conf, "w") as f:
            f.write(
                f"controlsocket {sock}\n"
                f"eventlog {evlog}\n"
                "fastleave auto\n"
                "maxgroups 100\n"
                "lastmemberinterval 300ms\n"
                "lastmembercount 2\n"
                "querierelection on\n"
                "phyint u0 upstream\n"
                "  altnet 10.0.1.0/24\n"
                "phyint br0 downstream\n"
                "  whitelist 239.1.1.0/24\n"
                "phyint lo disabled\n"
            )
        os.killpg(proxy.p.pid, signal.SIGHUP)
        time.sleep(1.5)
        ts = [t for t in pkt_times(cap1) if t >= t_before_reload - 0.5]
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        max_gap = round(max(gaps), 3) if gaps else 99.0
        print(f"live reload max packet gap: {max_gap} s")
        if max_gap > 0.15:
            problems.append(f"live reload interrupted stream (max gap {max_gap} s)")

        # 4: IGMPv3 auxwords, bad checksum, IS_IN({}), BLOCK_OLD_SOURCES, double TO_IN({})
        ns("rx2", f"python3 {helper} bad_csum 10.0.2.12")
        ns("rx2", f"python3 {helper} auxwords 10.0.2.12")
        time.sleep(0.5)
        st = status(binary, sock)
        gset = {g["group"] for g in st["groups"] if any(m["forwarding"] for m in g["members"])}
        if "239.1.1.77" in gset:
            problems.append("bad-checksum IGMP report was accepted")
        if "239.1.1.88" not in gset or "239.1.1.89" not in gset:
            problems.append(f"IGMPv3 auxwords record misaligned next record: forwarded={sorted(gset)}")

        ns("rx2", f"python3 {helper} is_in_empty 10.0.2.12")
        time.sleep(0.4)
        st = status(binary, sock)
        if not any(g["group"] == "239.1.1.89" and any(m["forwarding"] for m in g["members"]) for g in st["groups"]):
            problems.append("IS_IN({}) empty current-state record falsely dropped active group")

        ns("rx2", f"python3 {helper} double_to_in 10.0.2.12")
        time.sleep(0.5)
        evs = events(binary, sock)
        stops_89 = [e for e in evs if e.get("ev") == "forward_stop" and e.get("group") == "239.1.1.89"]
        if len(stops_89) != 1:
            problems.append(f"expected exactly 1 forward_stop on double TO_IN({{}}), got {len(stops_89)}")

        ns("rx2", f"python3 {helper} block_old 10.0.2.12")
        time.sleep(1.2)  # 2 x 300 ms LMQ check = 600 ms
        st = status(binary, sock)
        if any(g["group"] == "239.1.1.90" and any(m["forwarding"] for m in g["members"]) for g in st["groups"]):
            problems.append("BLOCK_OLD_SOURCES did not expire unconfirmed group after LMQ check")

        # 5: 3-router querier election (router br0 = 10.0.2.10, lowest = 10.0.2.2, intermediate = 10.0.2.5)
        ns("rx1", f"python3 {helper} query 10.0.2.2")
        time.sleep(0.3)
        ns("rx2", f"python3 {helper} query 10.0.2.5")
        time.sleep(0.3)
        st = status(binary, sock)
        br = next((i for i in st["interfaces"] if i["name"] == "br0"), {})
        if br.get("querier") != "10.0.2.2":
            problems.append(f"intermediate querier 10.0.2.5 hijacked lowest querier 10.0.2.2: {br}")

        evs = events(binary, sock)
        ev_kinds = {e.get("ev") for e in evs}
        if not {"reload", "reload_failed"} <= ev_kinds:
            problems.append(f"missing reload/reload_failed events in {sorted(ev_kinds)}")

    finally:
        for p in procs:
            p.kill()
        time.sleep(0.3)
        teardown()
        shutil.rmtree(tmp, ignore_errors=True)

    for p in problems:
        print("FAIL:", p)
    print("regression test passed" if not problems else f"{len(problems)} problems")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
