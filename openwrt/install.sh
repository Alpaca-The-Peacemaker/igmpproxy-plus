#!/bin/sh
# igmpproxy-plus installer for OpenWrt 24.10 (opkg) and 25.12 (apk).
#
#   sh install.sh             back up, then install or upgrade igmpproxy-plus
#   sh install.sh rollback    undo the last install/upgrade (previous version + config)
#   sh install.sh uninstall   go back to the stock igmpproxy package
#   sh install.sh backup      only save a backup
#   sh install.sh status      show what is installed and the saved backup
#
# Every install saves a backup to /etc/igmpproxy-plus-backup first: your
# /etc/config/igmpproxy and which igmpproxy version was installed. If the new
# version fails to install or does not start, the installer rolls back on
# its own. Packages: https://github.com/Alpaca-The-Peacemaker/igmpproxy-plus/releases

set -e

REPO=Alpaca-The-Peacemaker/igmpproxy-plus
RELEASES=https://github.com/$REPO/releases
URL=${IGMPPROXY_PLUS_URL:-$RELEASES/latest/download}
TMP=/tmp/igmpproxy-plus
BACKUP=/etc/igmpproxy-plus-backup
ACTION=${1:-install}

say() { echo "igmpproxy-plus: $*"; }
die() { echo "igmpproxy-plus: error: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run this as root"
[ -f /etc/openwrt_release ] || die "this does not look like OpenWrt"
. /etc/openwrt_release

SERIES=$(echo "$DISTRIB_RELEASE" | cut -d. -f1,2)
ARCH=$DISTRIB_ARCH
if command -v apk >/dev/null 2>&1; then
	PM=apk
	EXT=apk
else
	PM=opkg
	EXT=ipk
fi

# --- package manager helpers ------------------------------------------------

pkg_version() {
	if [ "$PM" = apk ]; then
		apk info -e "$1" >/dev/null 2>&1 || return 0
		apk list -I "$1" 2>/dev/null | sed -n "s/^$1-\([0-9][^ ]*\) .*/\1/p" | head -n1
	else
		opkg status "$1" 2>/dev/null | grep -q '^Status:.* installed' || return 0
		opkg status "$1" | sed -n 's/^Version: //p'
	fi
}

installed() { [ -n "$(pkg_version "$1")" ]; }

pkg_del() {
	if [ "$PM" = apk ]; then apk del "$@"; else opkg remove "$@"; fi
}

pkg_add_files() {
	if [ "$PM" = apk ]; then
		apk add --allow-untrusted "$@"
	else
		opkg install --force-downgrade "$@"
	fi
}

pkg_add_stock() {
	if [ "$PM" = apk ]; then
		apk update >/dev/null && apk add igmpproxy
	else
		opkg update >/dev/null && opkg install igmpproxy
	fi
}

running() { /etc/init.d/igmpproxy running >/dev/null 2>&1; }

# enable at boot and (re)start; fails if either step fails
activate() {
	ok=0
	/etc/init.d/igmpproxy enable || { say "enabling the service failed"; ok=1; }
	/etc/init.d/igmpproxy restart || { say "restarting the service failed"; ok=1; }
	return $ok
}

# wait up to 10 s for the service to run
wait_running() {
	i=0
	until running; do
		i=$((i + 1))
		[ "$i" -ge 10 ] && return 1
		sleep 1
	done
}

was_running() { [ "$(cat "$BACKUP/was_running" 2>/dev/null)" = 1 ]; }

# roll back after a failed install; always exits non-zero
rollback_and_exit() {
	do_rollback || true
	exit 1
}

# download <base-url> <file>
# curl first when it is installed: OpenWrt's own wget (uclient-fetch) stalls
# on some HTTPS servers right after the handshake, github.com among them
# since November 2026 (the data arrives, wget never reads it).
fetch() {
	mkdir -p "$TMP"
	if command -v curl >/dev/null 2>&1 &&
	   curl -fsSL --connect-timeout 15 --max-time 300 -o "$TMP/$2" "$1/$2" 2>/dev/null; then
		return 0
	fi
	wget -q -O "$TMP/$2" "$1/$2" && return 0
	rm -f "$TMP/$2"
	return 1
}

# sha256 of a file (busybox sha256sum on OpenWrt)
sum_of() { sha256sum "$1" | cut -d' ' -f1; }

# verify <base-url> <file>... : compare the downloads with the release's
# SHA256SUMS. Returns 1 on a mismatch, 2 when the release has no SHA256SUMS.
# This catches corrupted or altered downloads; it cannot help if the
# release itself was replaced, since SHA256SUMS comes from the same place.
verify() {
	base=$1
	shift
	rm -f "$TMP/SHA256SUMS"
	fetch "$base" SHA256SUMS || return 2
	for f in "$@"; do
		want=$(awk -v f="$f" '$2 == f || $2 == "*" f { print $1 }' "$TMP/SHA256SUMS")
		got=$(sum_of "$TMP/$f")
		if [ -z "$want" ] || [ "$want" != "$got" ]; then
			say "checksum mismatch for $f (expected ${want:-no entry}, got $got)"
			return 1
		fi
	done
	say "checksums verified"
}

# a package download failed: missing package, or no download at all?
download_failed() {
	if fetch "$URL" SHA256SUMS; then
		die "no prebuilt package $1 for $ARCH on OpenWrt $SERIES. Build it with the SDK, see the README."
	fi
	if command -v curl >/dev/null 2>&1; then
		die "could not download from $URL. Check the router's internet access."
	fi
	die "could not download from $URL. OpenWrt's wget stalls on some HTTPS servers, GitHub among them: install curl ($([ "$PM" = apk ] && echo "apk add curl" || echo "opkg update && opkg install curl")) and run this again."
}

# --- backup -------------------------------------------------------------------

save_backup() {
	mkdir -p "$BACKUP"
	if [ -f /etc/config/igmpproxy ]; then
		cp /etc/config/igmpproxy "$BACKUP/igmpproxy.config"
	else
		rm -f "$BACKUP/igmpproxy.config"
	fi
	plus=$(pkg_version igmpproxy-plus)
	stock=$(pkg_version igmpproxy)
	if [ -n "$plus" ]; then
		echo "plus $plus" > "$BACKUP/previous"
	elif [ -n "$stock" ]; then
		echo "stock $stock" > "$BACKUP/previous"
	else
		echo "none" > "$BACKUP/previous"
	fi
	if running; then echo 1 > "$BACKUP/was_running"; else echo 0 > "$BACKUP/was_running"; fi
	date > "$BACKUP/date"
	# Keep this script around so rollback works after /tmp is cleared.
	if [ -f "$0" ] && [ "$0" != /usr/sbin/igmpproxy-plus-install ]; then
		cp "$0" /usr/sbin/igmpproxy-plus-install && chmod 755 /usr/sbin/igmpproxy-plus-install
	fi
	say "backup saved to $BACKUP (previous: $(cat "$BACKUP/previous"))"
}

restore_config() {
	if [ -f "$BACKUP/igmpproxy.config" ]; then
		cp "$BACKUP/igmpproxy.config" /etc/config/igmpproxy
		say "restored /etc/config/igmpproxy from the backup"
	fi
}

# --- rollback ---------------------------------------------------------------

do_rollback() {
	[ -f "$BACKUP/previous" ] || die "no backup found in $BACKUP"
	set -- $(cat "$BACKUP/previous")
	kind=$1
	ver=${2:-}
	say "rolling back to: $kind $ver (backup from $(cat "$BACKUP/date" 2>/dev/null))"

	case "$kind" in
	stock)
		installed luci-app-igmpproxy-plus && pkg_del luci-app-igmpproxy-plus
		installed igmpproxy-plus && pkg_del igmpproxy-plus
		if ! pkg_add_stock; then
			say "could not reinstall stock igmpproxy (no internet?). Try: $([ "$PM" = apk ] && echo "apk add" || echo "opkg install") igmpproxy"
			INCOMPLETE=1
		fi
		;;
	plus)
		tag=v${ver%-*}         # 1.2.1-r1 (apk) or 1.2.1-1 (opkg) -> v1.2.1
		pkg=igmpproxy-plus-$SERIES-$ARCH.$EXT
		luci=luci-app-igmpproxy-plus-$SERIES.$EXT
		if fetch "$RELEASES/download/$tag" "$pkg" && fetch "$RELEASES/download/$tag" "$luci"; then
			vrc=0
			verify "$RELEASES/download/$tag" "$pkg" "$luci" || vrc=$?
			if [ "$vrc" = 1 ]; then
				say "release $tag failed the checksum check: the installed version stays, only the config is restored"
				INCOMPLETE=1
			else
				[ "$vrc" = 2 ] && say "release $tag has no SHA256SUMS (older release): installing without a checksum check"
				pkg_add_files "$TMP/$pkg" "$TMP/$luci" || INCOMPLETE=1
			fi
		else
			say "could not download release $tag: the installed version stays, only the config is restored"
			INCOMPLETE=1
		fi
		;;
	none)
		installed luci-app-igmpproxy-plus && pkg_del luci-app-igmpproxy-plus
		installed igmpproxy-plus && pkg_del igmpproxy-plus
		/etc/init.d/igmpproxy stop >/dev/null 2>&1 || true
		;;
	*)
		die "unknown backup state '$kind'"
		;;
	esac

	restore_config
	rm -f /etc/config/igmpproxy.apk-new /etc/config/igmpproxy-opkg
	rm -rf "$TMP"

	# Check that what the backup describes is really back.
	case "$kind" in
	plus)
		now=$(pkg_version igmpproxy-plus)
		if [ "${now%-*}" != "${ver%-*}" ]; then   # ignore -r1 / -1 package release
			say "expected igmpproxy-plus $ver, installed: ${now:-nothing}"
			INCOMPLETE=1
		fi
		;;
	stock)
		installed igmpproxy || { say "stock igmpproxy is not installed"; INCOMPLETE=1; }
		installed igmpproxy-plus && { say "igmpproxy-plus is still installed"; INCOMPLETE=1; }
		;;
	none)
		installed igmpproxy-plus && { say "igmpproxy-plus is still installed"; INCOMPLETE=1; }
		;;
	esac
	if [ "$kind" != none ]; then
		activate || INCOMPLETE=1
		if was_running && ! wait_running; then
			say "the proxy was running before the install but is not running now. Log: logread -e igmpproxy"
			INCOMPLETE=1
		fi
	fi

	if [ "${INCOMPLETE:-0}" = 1 ]; then
		say "rollback INCOMPLETE, see the messages above. Your config backup is in $BACKUP"
		return 1
	fi
	say "rollback done: $kind $ver$(running && echo ", running")"
}

# --- install ------------------------------------------------------------------

do_install() {
	case "$SERIES" in
		24.10|25.12) ;;
		*) die "OpenWrt $DISTRIB_RELEASE is not supported, only 24.10 and 25.12" ;;
	esac

	PKG=igmpproxy-plus-$SERIES-$ARCH.$EXT
	LUCI=luci-app-igmpproxy-plus-$SERIES.$EXT

	say "OpenWrt $DISTRIB_RELEASE, $ARCH, using $PM"
	say "downloading $PKG"
	fetch "$URL" "$PKG" || download_failed "$PKG"
	say "downloading $LUCI"
	fetch "$URL" "$LUCI" || download_failed "$LUCI"
	vrc=0
	verify "$URL" "$PKG" "$LUCI" || vrc=$?
	case "$vrc" in
		1) rm -rf "$TMP"; die "the downloaded packages do not match the release checksums (corrupted or altered download). Nothing was changed." ;;
		2) die "could not download SHA256SUMS to check the packages. Nothing was changed." ;;
	esac

	save_backup

	if installed igmpproxy; then
		say "removing the stock igmpproxy package"
		pkg_del igmpproxy
	fi

	say "installing"
	if ! pkg_add_files "$TMP/$PKG" "$TMP/$LUCI" || ! installed igmpproxy-plus; then
		say "installation failed, rolling back"
		rollback_and_exit
	fi

	# Removing the stock package can drop an unmodified config file, and an
	# upgrade leaves the package default next to yours as .apk-new / -opkg.
	if [ -f "$BACKUP/igmpproxy.config" ] && ! cmp -s "$BACKUP/igmpproxy.config" /etc/config/igmpproxy; then
		cp "$BACKUP/igmpproxy.config" /etc/config/igmpproxy
		say "kept your /etc/config/igmpproxy"
	fi
	rm -f /etc/config/igmpproxy.apk-new /etc/config/igmpproxy-opkg

	act=0
	activate || act=1
	rm -f /tmp/luci-indexcache* 2>/dev/null || true

	# Automatic rollback if it was running before and does not come up now.
	if was_running; then
		if [ "$act" = 1 ] || ! wait_running; then
			say "the proxy did not start, rolling back. Log: logread -e igmpproxy"
			rollback_and_exit
		fi
	elif [ "$act" = 1 ]; then
		say "warning: the service could not be enabled or started. Log: logread -e igmpproxy"
	fi
	rm -rf "$TMP"

	say "installed $(pkg_version igmpproxy-plus)"
	if running; then
		say "running. Settings: LuCI > Services > IGMP Proxy. Live table: igmpproxy -S"
	else
		say "installed but not running: it starts once an upstream and a downstream interface are configured and up"
	fi
	say "to undo: igmpproxy-plus-install rollback"
}

do_uninstall() {
	installed igmpproxy-plus || die "igmpproxy-plus is not installed"
	save_backup
	say "removing igmpproxy-plus"
	installed luci-app-igmpproxy-plus && pkg_del luci-app-igmpproxy-plus
	pkg_del igmpproxy-plus
	say "installing the stock igmpproxy package"
	pkg_add_stock || die "could not install stock igmpproxy (no internet?). Undo with: igmpproxy-plus-install rollback"
	restore_config
	if ! activate || { was_running && ! wait_running; }; then
		say "stock igmpproxy is installed but not running. Log: logread -e igmpproxy. Undo with: igmpproxy-plus-install rollback"
		exit 1
	fi
	say "back on stock igmpproxy. Options only igmpproxy-plus knows are ignored."
}

do_status() {
	echo "installed:  igmpproxy-plus $(pkg_version igmpproxy-plus)  luci-app $(pkg_version luci-app-igmpproxy-plus)  stock igmpproxy $(pkg_version igmpproxy)"
	if running; then echo "service:    running"; else echo "service:    not running"; fi
	if [ -f "$BACKUP/previous" ]; then
		echo "backup:     $(cat "$BACKUP/previous") from $(cat "$BACKUP/date") in $BACKUP"
	else
		echo "backup:     none"
	fi
}

case "$ACTION" in
	install|upgrade) do_install ;;
	rollback|restore) do_rollback ;;
	uninstall|remove) do_uninstall ;;
	backup) save_backup ;;
	status) do_status ;;
	*) die "usage: sh install.sh [install|rollback|uninstall|backup|status]" ;;
esac
