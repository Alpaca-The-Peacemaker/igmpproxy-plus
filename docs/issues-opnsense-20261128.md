# OPNsense field report - 28 Nov 2026

First run of igmpproxy-plus 1.6.0 on a real OPNsense 26.7 box (a VM, with
provider IPTV behind the provider's router and three IGMPv2 set-top boxes on the
LAN behind mesh Wi-Fi units). Evidence is from `igmpproxy-plus -S` and the event
log `/var/log/igmpproxy-plus-events.jsonl`.

Overall: works. Two streams forwarded, 0 upstream join failures, first packet
20-40 ms after the upstream join.

## 1. Fast leave "on" cuts off other boxes on the same channel - FIXED in 1.6.1

**Symptom:** with `fastleave on`, heavy stutter and black screens on the TVs.

**Cause:** "on" stopped forwarding at a leave whenever no *other tracked* host
was left. With IGMPv2 receivers the host list cannot be complete:

- a box whose report was suppressed (it heard another box report the same
  group) is never heard;
- after a proxy restart the host list starts empty, and only one box per group
  answers the next query;
- a join report can simply be lost (some mesh Wi-Fi units drop IGMP).

When the one box the proxy knows about zaps away, the stream is stopped for the
other box too. It stays black until it answers the group specific query and the
group is joined upstream again.

Evidence: `-S` shows two boxes both watching the same two groups, and in one of
them box B was last heard 114.6 s ago while box A was heard 2.3 s ago: the quiet
box is alive but silent, which is normal IGMPv2 suppression.

**Fix (1.6.1):** "on" is instant only where "auto" is instant (IGMPv3 queries
and no IGMPv1/v2 host present). Otherwise it falls back to last member queries
and logs a `fastleave_downgraded` event with `reason: igmpv2_hosts`.

Note for users: fast leave never makes zapping faster. The new channel starts
as soon as its join arrives, whatever the mode. Fast leave only stops the old
stream sooner, which saves bandwidth. On a gigabit line with 5 Mbit/s channels
"off" costs nothing.

**Test:** `tools/compat-test.py` gains the case "v2 unheard stays": two IGMPv2
boxes on one channel, the second box's join is dropped, the first box leaves;
the second must keep the stream (gap under 0.2 s) in every mode.

## 2. Per-host `expires_in_ms` equals the group timer - BY DESIGN, docs only

`-S` shows the same `expires_in_ms` for every host in a group, even hosts heard
minutes apart. This is deliberate (`insertRoute`): under IGMPv2 a silent host
may still be watching, so every known host is kept alive by any report. The
field name suggests a per-host timer; worth a note in the README, or renaming
the per-host field to make clear it is inherited.

## 3. `start_delay_ms` stays -1 after a restart - FIXED in 1.6.1

After a restart the provider is still sending when the proxy starts, so the
kernel upcall (which records the first packet) can arrive before the upstream
join. No further upcall follows, so the zap-time measurement is never filled in.

**Fix (1.6.1):** if the stream is already known when the upstream join is made,
record `first_packet` with `delay_ms: 0` and `already_flowing: true`.

## 4. `-S`, `-E`, `-Q` look for the wrong socket on OPNsense - FIXED in 1.6.1

The OPNsense plugin uses `/var/run/igmpproxy-plus.sock`, the client defaulted to
`/var/run/igmpproxy.sock`, so `igmpproxy-plus -S` failed unless the path was
given. The stock `igmpproxy` binary is still installed under that name, and the
usage text says "igmpproxy", so `igmpproxy -S` looked right and failed too.

**Fix (1.6.1):** with no socket given, the client tries
`/var/run/igmpproxy.sock` then `/var/run/igmpproxy-plus.sock`.

Open: the usage text still says "igmpproxy".

## 5. Every settings save restarts the daemon and drops all streams - OPEN

During the install the daemon restarted three times (09:32:22, 09:32:59,
09:33:27). Each exit sends `upstream_leave` for every group, so every save in
the GUI gives a few seconds of black screen on any TV that is on.

The kernel drops the upstream memberships when the process exits, so this
cannot be avoided by skipping the leaves at exit. Proper fix: reload the
configuration in place on SIGHUP (the handler is stubbed out in
`signalHandler`), and have the plugin's `reconfigure` action send SIGHUP
instead of `restart`. Bigger change; planned separately.

## 6. First start runs on defaults for a moment - OPEN

The first `start` event shows `fastleave auto`, `query_version 3` (defaults),
37 s before the configured values were applied by a restart. The installer
should render the template before the first start.

## Also seen

- `opnsense/port/net/igmpproxy-plus/Makefile` still says `DISTVERSION= 1.2.4`.
