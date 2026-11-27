#!/bin/sh
# Run on the OpenWrt router.  Installs a procd service that attaches the
# s0cks5 tc/eBPF program to the uplink at boot and on interface re-up.
#
# Required:
#   OBJ=/root/s0cks5.o           # object built for the configured server
# Optional:
#   DEV=wan                      # uplink interface carrying client traffic
#   PREF=49200                   # filter preference
#   DROP_PREF="49152"            # old filter prefs to clear first
#
# Only its own filter preference is used, so unrelated bpf filters on the
# device survive an install, a restart, or a link flap.
set -eu

OBJ=${OBJ:-/root/s0cks5.o}
DEV=${DEV:-wan}
PREF=${PREF:-49200}

[ -f "$OBJ" ] || {
	echo "missing eBPF object: $OBJ" >&2
	exit 1
}
command -v tc >/dev/null 2>&1 || {
	echo "tc is missing: opkg install tc-bpf kmod-sched-core kmod-sched-bpf" >&2
	exit 1
}
[ -e "/sys/class/net/$DEV" ] || {
	echo "no such interface: $DEV" >&2
	exit 1
}

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
INIT_SRC=$SCRIPT_DIR/openwrt-bpf.init
HOTPLUG_SRC=$SCRIPT_DIR/openwrt-bpf.hotplug
INIT_DST=/etc/init.d/s0cks5-bpf
HOTPLUG_DST=/etc/hotplug.d/iface/91-s0cks5-bpf
CONF=/etc/s0cks5-bpf.conf

umask 077
cat >"$CONF" <<EOF
DEV='$DEV'
OBJ='$OBJ'
PREF='$PREF'
EOF

cp "$INIT_SRC" "$INIT_DST"
chmod 0755 "$INIT_DST"
mkdir -p "$(dirname "$HOTPLUG_DST")"
cp "$HOTPLUG_SRC" "$HOTPLUG_DST"
chmod 0755 "$HOTPLUG_DST"

# Optional: remove filters left by earlier experiments before installing.
# DROP_PREF is a space-separated list of tc preferences to delete in both
# directions.  A bridge enslaving DEV is covered too.
[ -n "${DROP_PREF:-}" ] || DROP_PREF=
DEVS=$DEV
[ -d "/sys/class/net/$DEV/brif" ] && DEVS="$DEVS br-lan"
for dev in $DEVS; do
	for pref in $DROP_PREF; do
		for dir in egress ingress; do
			tc filter del dev "$dev" "$dir" pref "$pref" 2>/dev/null || true
		done
	done
done

"$INIT_DST" enable
"$INIT_DST" restart

echo "s0cks5 eBPF attached to $DEV (pref $PREF), enabled at boot"
tc filter show dev "$DEV" egress | grep -A1 s0cks5
echo "note: $OBJ has the server address compiled in; rebuild and re-run this after changing it"
