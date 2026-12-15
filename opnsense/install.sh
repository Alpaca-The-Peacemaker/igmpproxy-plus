#!/bin/sh
# IGMP Proxy Plus installer for OPNsense (26.7 on FreeBSD 15, 25.7/26.1 on FreeBSD 14).
#
#   sh install-opnsense.sh             back up, then install or upgrade IGMP Proxy Plus
#   sh install-opnsense.sh rollback    undo the last install/upgrade
#   sh install-opnsense.sh uninstall   go back to the stock IGMP Proxy plugin
#   sh install-opnsense.sh backup      only save a backup
#   sh install-opnsense.sh status      show what is installed and the saved backup

set -e

REPO=Alpaca-The-Peacemaker/igmpproxy-plus
RELEASES=https://github.com/$REPO/releases
URL=${IGMPPROXY_PLUS_URL:-$RELEASES/latest/download}
BACKUP=/conf/igmpproxy-plus-backup
SELF=/usr/local/sbin/igmpproxy-plus-install
IMPORT=/usr/local/opnsense/scripts/OPNsense/IGMPProxyPlus/import_stock.php
ACTION=${1:-install}

say() { echo "igmpproxy-plus: $*"; }
die() { echo "igmpproxy-plus: error: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run this as root"
[ -f /usr/local/opnsense/version/core ] || die "this does not look like OPNsense"

TMP=$(mktemp -d /tmp/igmpproxy-plus.XXXXXX)
trap 'rm -rf "$TMP"' EXIT INT TERM

ABI=$(pkg config abi)                         # FreeBSD:15:amd64
DAEMON_PKG=igmpproxy-plus-$(echo "$ABI" | tr ':' '-').pkg
PLUGIN_PKG=os-igmp-proxy-plus.pkg

installed() { pkg info -e "$1" 2>/dev/null; }
version() { pkg query '%v' "$1" 2>/dev/null || true; }
running() { pgrep -qx igmpproxy-plus; }
stock_running() { pgrep -qx igmpproxy; }
stock_configured() {
	grep -q '<igmpproxy>' /conf/config.xml 2>/dev/null &&
	sed -n '/<igmpproxy>/,/<\/igmpproxy>/p' /conf/config.xml | grep -q '<igmpentry>'
}

wait_for() {
	i=0
	until "$1"; do
		i=$((i + 1))
		[ "$i" -ge 10 ] && return 1
		sleep 1
	done
}

was_running() { [ "$(cat "$BACKUP/was_running" 2>/dev/null)" = 1 ]; }

rollback_and_exit() {
	do_rollback || true
	exit 1
}

fetch_pkg() {
	mkdir -p "$TMP"
	fetch -q -o "$TMP/$2" "$1/$2" || { rm -f "$TMP/$2"; return 1; }
}

verify() {
	base=$1
	shift
	rm -f "$TMP/SHA256SUMS"
	fetch_pkg "$base" SHA256SUMS || return 2
	for f in "$@"; do
		want=$(awk -v f="$f" '{ sub(/\r$/, ""); if ($2 == f || $2 == "*" f) { print $1; exit } }' "$TMP/SHA256SUMS")
		got=$(sha256 -q "$TMP/$f")
		if [ -z "$want" ] || [ "$want" != "$got" ]; then
			say "checksum mismatch for $f (expected ${want:-no entry}, got $got)"
			return 1
		fi
	done
	say "checksums verified"
}

stop_stock() {
	if installed os-igmp-proxy; then
		pkill -x igmpproxy 2>/dev/null || true
	fi
}

start_plus() {
	ok=0
	/usr/local/sbin/configctl template reload OPNsense/IGMPProxyPlus >/dev/null 2>&1 || { say "template reload failed"; ok=1; }
	/usr/local/sbin/configctl igmpproxyplus restart >/dev/null 2>&1 || { say "service restart failed"; ok=1; }
	return $ok
}

# --- backup -------------------------------------------------------------------

save_backup() {
	mkdir -p "$BACKUP"
	chmod 700 "$BACKUP"
	cp /conf/config.xml "$BACKUP/config.xml"
	chmod 600 "$BACKUP/config.xml"
	{
		installed os-igmp-proxy && echo "stock $(version os-igmp-proxy)"
		installed os-igmp-proxy-plus && echo "plus $(version igmpproxy-plus) $(version os-igmp-proxy-plus)"
		true
	} > "$BACKUP/previous"
	[ -s "$BACKUP/previous" ] || echo "none" > "$BACKUP/previous"
	if running || stock_running; then echo 1 > "$BACKUP/was_running"; else echo 0 > "$BACKUP/was_running"; fi
	date > "$BACKUP/date"
	if [ -f "$0" ] && [ "$0" != "$SELF" ] && grep -q 'Alpaca-The-Peacemaker/igmpproxy-plus' "$0" 2>/dev/null; then
		cp "$0" "$SELF" && chmod 755 "$SELF"
	fi
	say "backup saved to $BACKUP (previous: $(head -n1 "$BACKUP/previous"))"
}

# --- rollback ---------------------------------------------------------------

do_rollback() {
	[ -f "$BACKUP/previous" ] || die "no backup found in $BACKUP"
	set -- $(head -n1 "$BACKUP/previous")
	kind=$1
	want=${2:-}
	INCOMPLETE=0
	say "rolling back to: $* (backup from $(cat "$BACKUP/date" 2>/dev/null))"

	case "$kind" in
	plus)
		tag=v${want%%_*}
		vrc=0
		got=0
		if fetch_pkg "$RELEASES/download/$tag" "$DAEMON_PKG" && fetch_pkg "$RELEASES/download/$tag" "$PLUGIN_PKG"; then
			got=1
			verify "$RELEASES/download/$tag" "$DAEMON_PKG" "$PLUGIN_PKG" || vrc=$?
		fi
		if [ "$vrc" = 1 ]; then
			say "release $tag failed the checksum check: the installed version stays"
			INCOMPLETE=1
		elif [ "$vrc" = 2 ]; then
			case "$tag" in
			v1.[012].*)
				say "release $tag has no SHA256SUMS (pre-1.3 release): installing without a checksum check"
				{ pkg add -f "$TMP/$DAEMON_PKG" && pkg add -f "$TMP/$PLUGIN_PKG"; } || INCOMPLETE=1
				;;
			*)
				say "could not download SHA256SUMS for release $tag: refusing unverified rollback"
				INCOMPLETE=1
				;;
			esac
		elif [ "$got" = 1 ]; then
			if ! { pkg add -f "$TMP/$DAEMON_PKG" && pkg add -f "$TMP/$PLUGIN_PKG"; }; then
				say "could not reinstall release $tag"
				INCOMPLETE=1
			fi
		else
			say "could not download release $tag: the installed version stays"
			INCOMPLETE=1
		fi
		now=$(version igmpproxy-plus)
		if [ "${now%%_*}" != "${want%%_*}" ]; then
			say "expected igmpproxy-plus $want, installed: ${now:-nothing}"
			INCOMPLETE=1
		fi
		start_plus || INCOMPLETE=1
		if was_running && ! wait_for running; then
			say "IGMP Proxy Plus was running before but is not running now"
			INCOMPLETE=1
		fi
		;;
	stock|none)
		pkill -x igmpproxy-plus 2>/dev/null || true
		installed os-igmp-proxy-plus && { pkg delete -y os-igmp-proxy-plus || INCOMPLETE=1; }
		installed igmpproxy-plus && { pkg delete -y igmpproxy-plus || INCOMPLETE=1; }
		installed igmpproxy-plus && { say "igmpproxy-plus is still installed"; INCOMPLETE=1; }
		if [ "$kind" = stock ]; then
			if pkg install -y os-igmp-proxy; then
				/usr/local/etc/rc.configure_plugins POST_INSTALL >/dev/null 2>&1 || true
				/usr/local/sbin/pluginctl -s igmpproxy restart >/dev/null 2>&1 || say "restarting the stock igmpproxy failed"
				if was_running && stock_configured && ! wait_for stock_running; then
					say "the stock igmpproxy is installed but not running. Check Services > IGMP Proxy"
					INCOMPLETE=1
				fi
			else
				say "could not reinstall os-igmp-proxy (no internet?). Install it from System > Firmware > Plugins."
				INCOMPLETE=1
			fi
		fi
		;;
	*)
		die "unknown backup state '$kind'"
		;;
	esac
	if [ "$INCOMPLETE" = 1 ]; then
		say "rollback INCOMPLETE, see the messages above. The full configuration from before is in $BACKUP/config.xml"
		return 1
	fi
	say "rollback done. The full configuration from before is also in $BACKUP/config.xml"
}

# --- install ------------------------------------------------------------------

do_install() {
	say "OPNsense $(cat /usr/local/opnsense/version/core 2>/dev/null | sed -n 's/.*"product_version": *"\([^"]*\)".*/\1/p'), $ABI"
	say "downloading $DAEMON_PKG"
	fetch_pkg "$URL" "$DAEMON_PKG" || die "no package for $ABI. Supported: OPNsense 26.7 (FreeBSD 15) and 25.7/26.1 (FreeBSD 14)."
	say "downloading $PLUGIN_PKG"
	fetch_pkg "$URL" "$PLUGIN_PKG" || die "could not download $PLUGIN_PKG"
	vrc=0
	verify "$URL" "$DAEMON_PKG" "$PLUGIN_PKG" || vrc=$?
	case "$vrc" in
		1) die "the downloaded packages do not match the release checksums (corrupted or altered download). Nothing was changed." ;;
		2) die "could not download SHA256SUMS to check the packages. Nothing was changed." ;;
	esac

	prev_plus=$(version igmpproxy-plus)
	if [ -f "$BACKUP/previous" ] && [ -n "$prev_plus" ]; then
		cp "$BACKUP/previous" "$BACKUP/keep_if_same"
	fi
	save_backup
	FIRST=0
	installed os-igmp-proxy-plus || FIRST=1

	if installed os-igmp-proxy; then
		say "removing the stock IGMP Proxy plugin (its settings stay in config.xml)"
		stop_stock
		pkg delete -y os-igmp-proxy
	fi

	say "installing"
	if ! { pkg add -f "$TMP/$DAEMON_PKG" && pkg add -f "$TMP/$PLUGIN_PKG"; } || ! installed igmpproxy-plus; then
		say "installation failed, rolling back"
		rm -f "$BACKUP/keep_if_same"
		rollback_and_exit
	fi

	new_plus=$(version igmpproxy-plus)
	if [ -f "$BACKUP/keep_if_same" ] && [ "$new_plus" = "$prev_plus" ]; then
		mv "$BACKUP/keep_if_same" "$BACKUP/previous"
	else
		rm -f "$BACKUP/keep_if_same"
	fi

	if [ "$FIRST" = 1 ]; then
		/usr/local/bin/php "$IMPORT" || say "could not import the stock settings, configure Services > IGMP Proxy Plus by hand"
	fi
	act=0
	start_plus || act=1

	if grep -q '<igmpproxyplus>' /conf/config.xml && \
	   sed -n '/<igmpproxyplus>/,/<\/igmpproxyplus>/p' /conf/config.xml | grep -q '<enabled>1</enabled>'; then
		if [ "$act" = 1 ] || ! wait_for running; then
			say "IGMP Proxy Plus did not start, rolling back. Log: grep igmpproxy /var/log/system/latest.log"
			rollback_and_exit
		fi
		say "running. Settings and status: Services > IGMP Proxy Plus"
	else
		say "installed. Enable it under Services > IGMP Proxy Plus and add your interfaces"
	fi
	say "installed igmpproxy-plus $(version igmpproxy-plus), plugin $(version os-igmp-proxy-plus)"
	say "to undo: igmpproxy-plus-install rollback"
}

do_uninstall() {
	installed os-igmp-proxy-plus || installed igmpproxy-plus || die "IGMP Proxy Plus is not installed"
	# Preserve 'plus <ver>' in $BACKUP/previous so rollback can restore IGMP Proxy Plus if uninstall fails
	save_backup
	say "removing IGMP Proxy Plus"
	pkill -x igmpproxy-plus 2>/dev/null || true
	installed os-igmp-proxy-plus && pkg delete -y os-igmp-proxy-plus
	installed igmpproxy-plus && pkg delete -y igmpproxy-plus
	say "installing the stock os-igmp-proxy plugin"
	if ! pkg install -y os-igmp-proxy; then
		say "could not install os-igmp-proxy (no internet?). Undo with: igmpproxy-plus-install rollback"
		exit 1
	fi
	/usr/local/etc/rc.configure_plugins POST_INSTALL >/dev/null 2>&1 || true
	if stock_configured; then
		/usr/local/sbin/pluginctl -s igmpproxy restart >/dev/null 2>&1 || say "restarting the stock igmpproxy failed"
		if was_running && ! wait_for stock_running; then
			say "stock igmpproxy is installed but not running. Check Services > IGMP Proxy, or undo with: igmpproxy-plus-install rollback"
			exit 1
		fi
	fi
	say "back on the stock IGMP Proxy plugin"
}

do_status() {
	echo "installed:  igmpproxy-plus $(version igmpproxy-plus)  os-igmp-proxy-plus $(version os-igmp-proxy-plus)  stock os-igmp-proxy $(version os-igmp-proxy)"
	if running; then echo "service:    running"; else echo "service:    not running"; fi
	if [ -f "$BACKUP/previous" ]; then
		echo "backup:     $(head -n1 "$BACKUP/previous") from $(cat "$BACKUP/date") in $BACKUP"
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
	*) die "usage: sh install-opnsense.sh [install|rollback|uninstall|backup|status]" ;;
esac
