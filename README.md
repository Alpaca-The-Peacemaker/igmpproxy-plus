# igmpproxy-plus

**An IGMP proxy that stops multicast the moment you stop watching.**

[![Latest release](https://img.shields.io/github/v/release/Alpaca-The-Peacemaker/igmpproxy-plus)](https://github.com/Alpaca-The-Peacemaker/igmpproxy-plus/releases/latest)
[![Build and release](https://github.com/Alpaca-The-Peacemaker/igmpproxy-plus/actions/workflows/release.yml/badge.svg)](https://github.com/Alpaca-The-Peacemaker/igmpproxy-plus/actions/workflows/release.yml)
[![License: GPL-2.0-or-later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue)](COPYING)

![How igmpproxy-plus fits in a home network](docs/how-it-works.svg)

## What it does

Devices use **IGMP** to ask for **multicast** streams: IPTV boxes for TV channels, but also
speakers, computers and other devices for multicast audio, video or data. When such a stream
comes from your internet provider, your router runs an **IGMP proxy**: it asks the provider for
the stream when a device wants it, and should stop it when no device needs it anymore. In most
homes that means IPTV.

igmpproxy-plus is a drop-in replacement for the standard `igmpproxy` on **OpenWrt** and
**OPNsense** that does this job much faster and gives you control over it:

- **Channels stop within 0 to 2 seconds** after a channel change, instead of about 20 seconds.
- **Fewer streams at once** on your Wi-Fi, switch and internet line while you zap.
- **Works with every device**: IGMPv1, v2 and v3, alone or mixed, and several devices on the
  same stream at once.
- **Zero-downtime live reload:** changing settings in OpenWrt or OPNsense reloads in place (~20 ms) without dropping active TV streams.
- **Settings and a live status page** in the router's web interface: who is watching which
  channel, and when each stream will stop.
- **Your existing settings keep working.** It reads the same configuration file.

![How long the old channel keeps streaming after a channel change](docs/leave-time.svg)

## Why it was created

igmpproxy has quietly done its job on countless home routers for about twenty years. It is
small, dependable, and it is what OpenWrt and OPNsense ship as their IGMP proxy.

The trouble shows up with IPTV. When you change channel, the TV leaves the old channel and
joins the new one. With igmpproxy the old channel keeps streaming into your home for around 20
seconds: its leave timer is fixed at 10 seconds in the source code, and there is no setting to
change it. Zap through a few channels and several full TV streams run at once, which is
exactly what makes Wi-Fi and slower lines stutter.

Fixing that needed more than a small patch: a new timer engine, per-device tracking and new
defaults. That changes how the proxy behaves, and existing igmpproxy users rely on how it
behaves today. So rather than asking the igmpproxy project to rewrite its core, igmpproxy-plus
is a separate package you can install *instead of* igmpproxy, and remove again at any time.
igmpproxy itself stays exactly as it is.

### What's new in 1.7.0

- **Zero-downtime live reload (`SIGHUP` / `-R`)**: clicking **Apply** in OpenWrt or OPNsense reloads settings in place without restarting the daemon or interrupting active TVs. Invalid configs are rejected safely while streams keep running.
- **OPNsense / FreeBSD fixes & UI**: replaced `SIOCGIFCONF` with `getifaddrs()` (fixing `querier`-mode groups, IP aliases and CARP VIPs), added Event Log settings, `grouptimeout` on `querier` interfaces, querier-group tables, refusal alerts, interface filtering and JSONL download.
- **Upstream flood & DoS protection**: unsolicited upstream multicast (`IGMPMSG_NOCACHE`) is capped to 64 passive entries (30 s TTL) and auto-evicted on LAN joins, so upstream scans can never block TV channel changes.
- **Protocol & security hardening**: incoming IGMP checksum verification, non-canonical CIDR masking (`239.1.1.1/24`), IGMPv3 `auxwords` / `IS_IN({})` / `BLOCK_OLD_SOURCES` fixes, 3-router querier election, LuCI XSS & UCI injection hardening, and 64-bit traffic counters.

All credit for the foundation goes to the igmpproxy authors, see [Credits](#credits).

## Install

Pick your router, open a shell on it, and paste **one line**. The installer backs up your
current setup first, keeps your settings, and **rolls back on its own** if anything goes wrong.

| | **OpenWrt** | **OPNsense** |
|---|---|---|
| Versions | 24.10 and 25.12 | 25.7, 26.1 and 26.7 |
| Hardware | x86_64, aarch64, arm, mips, mipsel (most current routers) | amd64 |
| Replaces | the stock `igmpproxy` package | the stock **IGMP Proxy** plugin |
| Web pages afterwards | Services → **IGMP Proxy** | Services → **IGMP Proxy Plus** |
| Install | [one line ↓](#openwrt) | [one line ↓](#opnsense) |

Your TVs may pause for a second or two during the initial install while the proxy switches over; afterwards, saving settings reloads live with no interruption.

### OpenWrt

**1. Install.** Log in to the router over SSH and paste:

```sh
command -v curl >/dev/null || { if command -v apk >/dev/null; then apk update && apk add curl; else opkg update && opkg install curl; fi; }; curl -fsSL -o /tmp/install.sh https://github.com/Alpaca-The-Peacemaker/igmpproxy-plus/releases/latest/download/install.sh && sh /tmp/install.sh
```

**2. Open the pages.** LuCI → Services → **IGMP Proxy** (press Ctrl+F5 once so the browser loads
the new pages).

**Later:**

| To | Run |
|---|---|
| Upgrade to the newest version | `igmpproxy-plus-install` |
| Undo the last install or upgrade | `igmpproxy-plus-install rollback` |
| Go back to stock igmpproxy for good | `igmpproxy-plus-install uninstall` |
| See what is installed and the saved backup | `igmpproxy-plus-install status` |

<details>
<summary><b>What the installer does</b></summary>

1. Detects your OpenWrt version and CPU type and downloads the matching packages.
2. **Saves a backup** to `/etc/igmpproxy-plus-backup/`: your `/etc/config/igmpproxy`, the
   version you had (stock igmpproxy or an older igmpproxy-plus), and whether it was running.
3. Replaces the stock `igmpproxy` package and adds the web interface pages.
4. Keeps your settings, restarts the proxy and checks that it runs.
5. **If anything fails, it rolls back on its own.**

You can read the script before running it: [openwrt/install.sh](openwrt/install.sh). For a full
router backup as well, run `sysupgrade -b /tmp/router-backup.tar.gz` first and copy that file to
your computer; restore it with `sysupgrade -r /tmp/router-backup.tar.gz` and a reboot.
</details>

<details>
<summary><b>Why the command installs curl</b></summary>

OpenWrt's built-in `wget` (uclient-fetch) stalls on github.com since November 2026: the
connection and the encryption work, but `wget` never reads the answer and reports "Connection
timed out". curl does not have this problem, so the command installs it when it is missing, and
the installer uses it for every download. Installers from before 1.5.1 only know `wget`: run the
command above once and `igmpproxy-plus-install` uses curl from then on.
</details>

<details>
<summary><b>Install without the script</b></summary>

Download the two packages for your version and CPU from the
[latest release](https://github.com/Alpaca-The-Peacemaker/igmpproxy-plus/releases/latest), copy
them to `/tmp` on the router (from Windows: `scp -O <file> root@192.168.1.1:/tmp/`), then:

```sh
# OpenWrt 25.12 (example for x86_64)
apk add --allow-untrusted /tmp/igmpproxy-plus-25.12-x86_64.apk /tmp/luci-app-igmpproxy-plus-25.12.apk
# OpenWrt 24.10 (example for aarch64_cortex-a53)
opkg install /tmp/igmpproxy-plus-24.10-aarch64_cortex-a53.ipk /tmp/luci-app-igmpproxy-plus-24.10.ipk
```

Remove the stock `igmpproxy` package first if it is installed. No backup is made this way.
</details>

<details>
<summary><b>What you get in the web interface</b></summary>

- **Settings:** LuCI → Services → IGMP Proxy → Settings.
- **Live status:** who is watching which channel, each stream's bit rate and each device's
  bandwidth, problems found in the event log. **Refresh groups** asks every device to report
  what it receives right now. Over SSH: `igmpproxy -S` (and `igmpproxy -Q` to refresh).
- **Channel names:** Settings → Channel names. Load or paste your provider's channel list (M3U
  with rtp://, udp:// or udpxy links, or lines like `239.1.1.1 RTP 1`) and the pages show
  "RTP 1" instead of 239.1.1.1. Providers rarely publish these lists; users keep them up to date
  in forums. Stored in `/etc/igmpproxy-channels.m3u`, kept across upgrades.
- **Problem detection:** streams that stopped while a device still wanted them (a black
  screen), devices whose reports get lost, channels that start slowly, streams the provider
  stopped sending.
- **Event history:** Services → IGMP Proxy → Events: every join, leave, stream start and stop
  (with the reason), timeout and query, with device names. **Download log** gives the complete
  history as JSON Lines, ready for a script or an AI assistant ("here is my IGMP log, why did
  the stream on 192.168.1.50 stop at 21:04?"). Over SSH: `igmpproxy -E`. Kept in RAM (`/tmp`),
  about one to two days per MiB; size and location under Settings → Advanced.
</details>

### OPNsense

**1. Install.** Open a shell on OPNsense (SSH, or option 8 in the console menu) and paste:

```sh
fetch -o /tmp/install-opnsense.sh https://github.com/Alpaca-The-Peacemaker/igmpproxy-plus/releases/latest/download/install-opnsense.sh && sh /tmp/install-opnsense.sh
```

**2. Open the pages.** Services → **IGMP Proxy Plus** → Settings, Status and Events. Your stock
IGMP Proxy interfaces are imported automatically.

**3. Check the firewall.** As with the stock plugin, your rules must allow IGMP and the multicast
traffic, with "allow options" enabled on the rule.

**Later:**

| To | Run |
|---|---|
| Upgrade to the newest version | `igmpproxy-plus-install` |
| Undo the last install or upgrade | `igmpproxy-plus-install rollback` |
| Go back to the stock IGMP Proxy plugin for good | `igmpproxy-plus-install uninstall` |
| See what is installed and the saved backup | `igmpproxy-plus-install status` |
| Live status over SSH | `igmpproxy-plus -S` |

<details>
<summary><b>What the installer does</b></summary>

1. Downloads the packages for your OPNsense version (FreeBSD 14 or 15).
2. **Saves a backup** to `/conf/igmpproxy-plus-backup/`: a copy of `/conf/config.xml` and which
   IGMP proxy packages were installed.
3. Replaces the stock **IGMP Proxy** plugin (`os-igmp-proxy`) with **IGMP Proxy Plus**.
4. **Imports your stock IGMP Proxy settings** (interfaces, networks) so IPTV keeps working. The
   stock settings stay in your configuration, untouched.
5. Starts the proxy and checks that it runs. **If anything fails, it rolls back on its own.**

OPNsense also keeps every configuration change itself, under **System → Configuration →
History**. You can read the script before running it:
[opnsense/install.sh](opnsense/install.sh).
</details>

<details>
<summary><b>Install without the script</b></summary>

Download `igmpproxy-plus-FreeBSD-15-amd64.pkg` (OPNsense 26.7) or
`igmpproxy-plus-FreeBSD-14-amd64.pkg` (25.7 / 26.1) and `os-igmp-proxy-plus.pkg` from the
[latest release](https://github.com/Alpaca-The-Peacemaker/igmpproxy-plus/releases/latest) to
`/tmp`, remove the stock plugin (System → Firmware → Plugins → os-igmp-proxy), then:

```sh
pkg add /tmp/igmpproxy-plus-FreeBSD-15-amd64.pkg && pkg add /tmp/os-igmp-proxy-plus.pkg
```

No backup is made and your stock settings are not imported this way.
</details>

## Recommended settings

**A stream is never stopped while another device that asked for it is still receiving it**, in
every mode. With several devices on the same stream (for example three IPTV boxes on one
channel), one changing channel or switching off does not interrupt the others. The modes only
decide how fast a stream stops once the **last** device has left it (Settings → Leave behaviour):

| Fast leave | When the last device leaves a stream | Good for |
|---|---|---|
| **off** (default) | Stops after the check (2 × 1 s by default) | Everyone; the most conservative |
| **on** / **auto** | Instantly with IGMPv3 devices, after the check when an IGMPv2 device is on the network | Networks with IGMPv3 devices only |

Fast leave never makes channel changes faster: the new channel starts as soon as a box asks for
it, in every mode. It only stops the old stream sooner, which saves bandwidth. Before 1.6.1,
**on** stopped instantly even with IGMPv2 boxes; those often stay silent while another box
watches the same channel, so one box zapping away cut the picture on another (black screens,
heavy stutter). Since 1.6.1 **on** falls back to the check there and logs
`fastleave_downgraded`.

Keep the **last member query interval at 1000 ms** unless you know your boxes answer quickly:
slow IPTV boxes need that time to answer the router's "anyone still watching?" check. The
Status page shows **"IGMPv2 host present"** next to channels watched by older (IGMPv2) boxes;
for those, the router sends its checks in IGMPv2 format automatically.

## Questions

**A stream is slow to start or shows no picture. Is it my network or the provider?**
Since 1.5.0 the Status page answers that. *Started in* shows how long the provider took to
deliver the first data after the router asked for the stream (event `first_packet`,
`start_delay_ms` in `igmpproxy -S`); starts slower than 3 s are listed as possible problems.
If devices are receiving a stream that carried data before and nothing arrives for 10 s, a red
note says so: the proxy has requested it, so the cause is upstream (provider, modem, cable).

**My smart home devices show up as streams.**
Discovery traffic stays local: UPnP/SSDP (239.255.255.250) and, since 1.5.0, CoAP
(224.0.1.187, used by IKEA, Shelly and others) are never requested from the provider. To go
further, *Settings > Channel names > Allow only these channels upstream* sets a group whitelist
from your channel list. Set-top boxes may need groups that are not in a channel list
(programme guide, updates), so test your TV afterwards.

**Can it be the IGMP querier for a network without forwarding anything to it?**
Yes, since 1.6.0: set the interface to *Querier only (no forwarding)* (OpenWrt: Settings >
Interfaces > Direction; OPNsense: interface Direction; config: `phyint vlan30 querier`). The
router then sends the queries the IGMP snooping switches on that network need, so cameras,
speakers or AV gear there get multicast only on the ports that asked for it. Nothing is
forwarded to or from that network and nothing is requested from the provider for it, and it
works without any upstream interface. If another router or a switch on the same network is
already the querier, switch on *Querier election* (off by default): the router with the lowest
address then queries and this one only listens.

**Networks with VLANs (IPTV, IoT, guests)**
- Each network gets its own role and its own choice of what it may request (Settings >
  Interfaces > Edit > *What this network may request*): everything, only your channel list,
  or nothing (querier only).
- TV on its own VLAN: *Settings > TV on its own network > Add a TV network* adds it as a
  second upstream interface, optionally limited to your channel list. Since 1.6.0 each
  stream gets its route from the upstream interface it really arrives on; before, a second
  upstream whose sources overlapped the first (for example both with `altnet 0.0.0.0/0`)
  never got its streams forwarded.
- The Status page shows one block per network, with its devices, streams, bandwidth and
  active querier, and warns when IGMP snooping is off on a bridge the streams go to (with
  snooping on, OpenWrt also delivers streams to Wi-Fi clients one by one). The Events page
  can be filtered by network.

**A stream shows "no data from the provider". What does that mean?**
Devices are receiving the stream, the router has requested it, and the provider stopped
sending it (at least 10 s without data after it carried 500 kbit/s or more). Since 1.6.0 the
proxy itself detects this, also when no browser is open, and writes `stream_stalled` and
`stream_resumed` to the event log. The cause is upstream: the provider, the modem or the
cable to it. Option `stalltimeout` (0 = off).

**Is it safe? What can a device on my network do?**
The proxy listens only to IGMP on your own networks; nothing is reachable from the internet.
Since 1.6.2 a misbehaving or compromised device on the LAN cannot exhaust the router's memory
by flooding IGMP reports (at most 2048 groups in the table, option `maxgroups`), and cannot
request more than 20 groups from your provider (option `maxgroupsperhost`, Settings → Advanced
→ Groups per device), so it cannot fill your internet line with TV channels. Refused requests
show up on the Status and Events pages. For a network you trust less (guests, IoT), also choose
*Only the channels of my channel list* or *Nothing from the provider* for it.

The installers check every package against the release's `SHA256SUMS` before installing and
change nothing if a download was corrupted or altered. The packages are not signed: if this
GitHub repository itself were taken over, the checksums would come from the same place. The
web pages read no configuration that holds secrets (Wi-Fi keys, passwords). The daemon runs as
root by default; the `user` and `chroot` options drop privileges after start. The event log
records which device watched which group and when: in RAM on OpenWrt, under `/var/log` on
OPNsense.

**How many streams and devices can it handle?**
Plenty for a home with several TVs or a small office or event: every release build checks 100
streams and 30 receivers that all report at once (`tools/scale-test.py`). As a stress test it
also handled 500 streams and 100 receivers (about 1000 memberships arriving within 10 ms): all
500 streams flowing 0.3 s later, every leave stopped its stream in 2.0 s (with 2 × 1000 ms
checks) while the others kept flowing, 0.4 % CPU and 3 MB of memory. On Linux it raises
`net.ipv4.igmp_max_memberships` (default 20) to 1024 at start; before 1.4.1 only 20 channels
could be requested from the provider at the same time (option `maxmemberships`). It is a proxy: streams
come from the upstream side to the downstream networks. Sending streams between your own VLANs
(AV-over-IP encoders and decoders) needs PIM routing or IGMP snooping switches instead.
With hundreds of streams, turn off "Log periodic reports and queries" so the event log covers
more than a few hours.

**What does a line in the event log look like?**
```json
{"ts":"2026-11-09T21:04:05.123Z","ev":"leave","group":"239.1.1.1","if":"br-lan","host":"192.168.1.50","action":"keeps","others":1,"untracked":false,"mode":"off","compat_v2":true,"check_ms":0}
```
`ev` is one of `start`, `join`, `report`, `leave`, `leave_answered`, `forward_start`,
`forward_stop` (with `reason`: `fast_leave`, `no_answer` or `timeout`), `host_timeout`,
`compat_v2`, `upstream_join`, `upstream_leave`, `first_packet`, `stream_stalled`,
`stream_resumed`, `querier_lost`, `querier_resumed`, `group_limit`, `device_limit`,
`fastleave_downgraded`, `reload`, `reload_failed`, `query` and `exit`. On querier interfaces
`join`, `report` and `leave` carry `"role":"querier"`. Times are UTC.

**A device I did not expect (a robot vacuum, a TV, a speaker) shows up in the list. Why?**
Many devices join multicast groups for discovery: UPnP/SSDP (239.255.255.250), mDNS (224.0.0.251)
or a vendor group. They are listed so you can see everything that asked; local discovery groups
are never requested from your provider, and they cost no internet bandwidth.

**I have several TV boxes on the same channel. Is that a problem?**
No. igmpproxy-plus tracks every box that asked for a channel and keeps the channel flowing as
long as any of them is still watching, even if a box is slow to answer (or ignores) the router's
checks. This is tested with up to three boxes on one channel, including a box that never answers.

**Which devices use IGMP? Does this affect Sonos, Chromecast, YouTube or Netflix?**
Many devices use multicast. IPTV boxes do, and speakers (Sonos, AirPlay), Chromecast, printers
and computers use it mostly for discovery *inside* your home. igmpproxy-plus only handles
multicast that comes **from your internet provider into your network**, which in practice means
IPTV. Multicast between devices inside your home never goes through it, and local discovery
groups are never forwarded to your provider. YouTube, Netflix and most streaming apps don't use
multicast at all.

**Does it work with my TV box?**
Yes. igmpproxy-plus supports IGMPv1, v2 and v3 devices, alone and mixed on the same network.
Every release is tested against 66 combinations of device versions, settings and multi-device cases
(`tools/compat-test.py`), plus live-reload, flood-limit and installer regression suites, and it runs on real OpenWrt and OPNsense routers.

**Will my current settings be lost?**
No. It reads the same `/etc/config/igmpproxy` as igmpproxy, and the installer backs it up
before changing anything.

**What if something goes wrong?**
The installer rolls back automatically if the new version fails to install or start. You can
also roll back yourself at any time with `igmpproxy-plus-install rollback`.

**Does it send my home's traffic anywhere?**
No. It only forwards the multicast channels your devices ask for. Local-only discovery traffic
(UPnP/SSDP, mDNS, LLMNR) is never forwarded to your provider.

**Is it an official OpenWrt package?**
Not yet. It has been prepared for submission to the official OpenWrt package lists; until it is
accepted, install it with the command above.

## Credits

igmpproxy-plus is built on the work of the people below. Their code, copyright notices and
full commit history are kept in this repository, as the GPL asks and as they deserve.

- **Johnny Egeland** wrote igmpproxy in 2005.
- **Pali Rohár** and the igmpproxy contributors maintained and improved it for many years at
  [pali/igmpproxy](https://github.com/pali/igmpproxy). Every one of them is in this
  repository's history.
- **Carsten Schill** wrote smcroute 0.92, and **the Board of Trustees of Leland Stanford Junior
  University** published mrouted 3.9-beta3. igmpproxy is derived from both.
- The **OpenWrt** and **OPNsense** projects, whose igmpproxy packages and plugin showed how it
  should fit into each system.

igmpproxy-plus is an independent project. It is not affiliated with or endorsed by the
igmpproxy project or its authors. Please report problems with igmpproxy-plus
[here](https://github.com/Alpaca-The-Peacemaker/igmpproxy-plus/issues), not upstream.

Licences: the daemon is GPL-2.0-or-later (`COPYING`, `Stanford.txt`), the LuCI app is
Apache-2.0, and the OPNsense plugin is BSD-2-Clause.

---

## For advanced users

<details>
<summary><b>How fast is it: measurements</b></summary>

Measured with `tools/nstest.py`: Linux network namespaces, a sender at 50 packets/s, and two
receivers on one LAN segment. The time is how long multicast keeps arriving after a leave.

| Configuration | Traffic after the only receiver leaves | Second receiver on the same segment when the first leaves |
|---|---|---|
| stock igmpproxy 0.4 | still flowing when the 12 s window ended (about 20 s expected) | no gap |
| stock + `quickleave` | still flowing when the 12 s window ended | no gap |
| plus, `fastleave off` (2 × 1 s) | **2.0 s** | no gap |
| plus, `fastleave off` (2 × 300 ms) | **0.6 s** | no gap |
| plus, `fastleave on` | **0 s** | no gap (the other box is still tracked) |
| plus, `fastleave auto` (IGMPv3 hosts) | **0 s** | no gap (both hosts tracked) |

Since 1.1.0 the proxy sends **IGMPv3 queries** (igmpproxy sends IGMPv2). Hosts then stay in
IGMPv3, where every host reports and every host sends its leave, so host tracking and `auto`
are exact even without IGMP snooping. With `queryversion 2`, or while an IGMPv1/v2 host is
present, a host that hears another host's report stays quiet and may send no leave, so the
host list can be incomplete: `auto` then behaves like `off` and checks with group specific
queries before stopping. In every mode a stream keeps flowing while any other tracked host is
on it, even one that has been quiet for a long time (a quiet IGMPv2 host is indistinguishable
from a powered-off one, so it is kept until the membership timeout).

</details>

<details>
<summary><b>What changed compared to igmpproxy 0.4</b></summary>

| Stock igmpproxy 0.4 | igmpproxy-plus |
|---|---|
| Last member query interval is hard-coded to **10 s**. With 2 queries, traffic keeps flowing for about 20 s after a leave. | Configurable from 100 ms to 25.5 s. Default **1 s** (the RFC 2236 value). |
| Timers tick in whole seconds. | Millisecond timers. |
| `quickleave` only sends the *upstream* leave early. Downstream forwarding continues until the group ages out. | `fastleave` stops *downstream* forwarding on that interface at once: `off`, `on` or `auto`, set globally or per interface. |
| A leave queries **every** downstream interface and ages the whole group. | Leaves are handled per interface. Other interfaces are not affected. |
| Host tracking uses a lossy hash (`hashtablesize`), so it can't tell when the last host is gone. | Exact per-host list per group and interface, each host with its own timer. |
| Robustness, query interval and response interval are fixed. | All configurable, with per-interface overrides. |
| IGMPv2 queries only, so hosts suppress each other's reports. | IGMPv3 queries by default (`queryversion`), with IGMPv1/v2 host compatibility per group (RFC 3376). |
| Link-local groups (224.0.0.x, e.g. mDNS) are joined upstream. | Link-local groups are never proxied; SSDP is kept local unless enabled. |
| No status output. | Live JSON group table: `igmpproxy -S`, and the status pages in LuCI and OPNsense. |
| — | `upstreamleavedelay`: stays joined upstream for a while, so switching back to a channel is instant. |
| — | Zero-downtime `SIGHUP` / `-R` live reload without dropping active streams. |
| — | Upstream IGMP version can be forced (v2/v3) from the UI. |

**Fast leave modes**

- **off**: RFC 2236 behaviour. After the last tracked host leaves, the proxy sends
  `lastmembercount` group-specific queries, `lastmemberinterval` apart. If nobody answers, it
  stops forwarding on that interface. Worst-case stop time = count × interval (default 2 × 1 s).
- In **every** mode, a leave from one host never stops the group while other hosts that reported
  it on that interface have not left (explicit host tracking). IGMPv2 hosts that stay quiet
  because another host answered (report suppression) stay tracked.
- **on**: stops forwarding on that interface as soon as the last tracked host leaves. While other
  hosts that reported the group have not left, it keeps flowing.
- **auto**: stops at once when the leaving host was the last host the proxy saw on that
  interface, otherwise behaves like `off`. With IGMPv3 queries every host is seen. If an
  IGMPv1/v2-only device reports, that group falls back to `off` on that interface until the
  device goes quiet. Above `hostlimit` hosts it also falls back to `off`.

</details>

<details>
<summary><b>Configuration reference</b></summary>

Times in `igmpproxy.conf` accept `500ms`, `2s`, a plain number of seconds (`0.5`) or `2m`.
**Global options must come before the first `phyint`.** Options inside a `phyint` block
override the global value for that interface.

| igmpproxy.conf | OpenWrt UCI (`/etc/config/igmpproxy`) | OPNsense field | Default |
|---|---|---|---|
| `fastleave off\|on\|auto` (global + phyint) | `fastleave` | Fast leave | off |
| `lastmemberinterval` (global + phyint) | `last_member_interval` (ms) | Last member query interval (ms) | 1s |
| `lastmembercount` (global + phyint) | `last_member_count` | Last member query count | robustness |
| `robustness` (global + phyint) | `robustness` | Robustness | 2 |
| `queryversion 2\|3` (global + phyint) | `query_version` | Query version | 3 |
| `queryinterval` | `query_interval` (s) | Query interval (s) | 125s |
| `queryresponseinterval` | `query_response_interval` (s) | Query response interval (s) | 10s |
| `startupqueryinterval` / `startupquerycount` | `startup_query_interval` / `startup_query_count` | Startup query interval / count | QI/4, robustness |
| `grouptimeout` (phyint) | `group_timeout` (s) | Group membership timeout (s) | robustness×QI+QRI |
| `upstreamleavedelay` | `upstream_leave_delay` (ms) | Upstream leave delay (ms) | 0 |
| `hostlimit` | `host_limit` | Tracked hosts limit | 256 |
| `controlsocket` | (fixed `/var/run/igmpproxy.sock`) | (fixed `/var/run/igmpproxy-plus.sock`) | /var/run/igmpproxy.sock |
| — | `upstream_igmp_version` (sets `force_igmp_version` on the upstream device) | System IGMP version (`net.inet.igmp.default_version`) | auto |
| `blacklist 239.255.255.250/32` added to each downstream | `proxy_ssdp` (0 = keep SSDP local) | Proxy SSDP | SSDP not proxied |
| — | `verbose` (1 warnings, 2 info, 3 debug) | Log level | 1 |
| `quickleave` (legacy) | `quickleave` (legacy) | — | = `fastleave auto` |
| `hashtablesize` (legacy) | — | — | ignored |

Your existing OpenWrt `/etc/config/igmpproxy` works unchanged. `quickleave '0'` means fast
leave is off, but leaves are now detected in about 2 s instead of about 20 s, because the 1 s
last member interval replaces the old 10 s.

</details>

<details>
<summary><b>Building from source and testing</b></summary>

**Daemon on Linux**

```sh
./autogen.sh && ./configure && make
sudo ./src/igmpproxy -t igmpproxy.conf        # config check
sudo ./src/igmpproxy -d -v -v igmpproxy.conf   # foreground with debug logging
sudo ./src/igmpproxy -S                        # live group table (JSON)
sudo ./src/igmpproxy -R                        # zero-downtime config reload (SIGHUP)
```

**Tests** (Linux, root; they use network namespaces)

```sh
sudo python3 tools/nstest.py ./src/igmpproxy plus-auto "fastleave auto"   # leave times
sudo python3 tools/regression-test.py ./src/igmpproxy                     # live reload, RFC & DoS regressions
sudo python3 tools/compat-test.py ./src/igmpproxy                         # 66-case IGMPv1/v2/v3 matrix
sudo python3 tools/linklocal-test.py ./src/igmpproxy                      # 224.0.0.x never proxied
sudo python3 tools/robustness-test.py ./src/igmpproxy                     # status clients that hang up
sudo sh tools/test-installer.sh                                           # installer, throwaway box only
```

**OpenWrt packages** with the official SDK for your release and target:

```sh
sh tools/openwrt-build.sh 25.12.6 mediatek/filogic out    # release, target/subtarget, output dir
```

Or add `openwrt/` as a feed in your own SDK:

```sh
git clone https://github.com/Alpaca-The-Peacemaker/igmpproxy-plus.git
echo "src-link igmpplus $PWD/igmpproxy-plus/openwrt" >> feeds.conf.default
./scripts/feeds update -a && ./scripts/feeds install igmpproxy-plus luci-app-igmpproxy-plus
make package/igmpproxy-plus/compile package/luci-app-igmpproxy-plus/compile V=s
```

**OPNsense** (FreeBSD build host with the same major version as OPNsense; built and verified on FreeBSD 14.3 and 15.1 in CI and tested on OPNsense 26.7):

```sh
cp -r opnsense/port/net/igmpproxy-plus /usr/ports/net/
cd /usr/ports/net/igmpproxy-plus && make makesum && make package
# plugin: inside a checkout of github.com/opnsense/plugins
cp -r opnsense/net/igmp-proxy-plus net/ && cd net/igmp-proxy-plus && make package
```

**Repository layout**

```
configure.ac, src/, doc/              the daemon (igmpproxy fork, upstream history kept)
openwrt/net/igmpproxy-plus/           OpenWrt package
openwrt/luci/luci-app-igmpproxy-plus/ LuCI settings + live status pages
openwrt/install.sh                    one-line installer with backup and rollback
opnsense/                             OPNsense plugin and FreeBSD port
tools/                                build script and tests
docs/                                 illustrations and plans
```

</details>

## Roadmap

- Official OpenWrt and OPNsense package submission
- Source-specific multicast (RFC 4605 source filtering), only if someone needs it
