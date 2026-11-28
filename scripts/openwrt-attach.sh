#!/bin/sh
# Run on the OpenWrt router.  Usage: openwrt-attach.sh [dev] [object]
# One-shot attach; /etc/init.d/s0cks5-bpf (see openwrt-bpf-install.sh) is the
# boot-time variant.
set -eu

DEV=${1:-wan}
OBJ=${2:-/root/s0cks5.o}
PREF=${PREF:-49200}

command -v tc >/dev/null 2>&1 || {
	echo "tc is missing: opkg install tc-bpf kmod-sched-core kmod-sched-bpf" >&2
	exit 1
}
[ -f "$OBJ" ] || {
	echo "missing BPF object: $OBJ" >&2
	exit 1
}

# Keep the qdisc and other filters: only this program's preference is replaced.
tc qdisc add dev "$DEV" clsact 2>/dev/null || true
tc filter del dev "$DEV" egress pref "$PREF" 2>/dev/null || true
tc filter del dev "$DEV" ingress pref "$PREF" 2>/dev/null || true
tc filter add dev "$DEV" egress pref "$PREF" bpf da obj "$OBJ" sec tc/egress
tc filter add dev "$DEV" ingress pref "$PREF" bpf da obj "$OBJ" sec tc/ingress

echo "attached $OBJ to $DEV (egress+ingress, pref $PREF)"
tc filter show dev "$DEV" egress
tc filter show dev "$DEV" ingress
