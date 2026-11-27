#!/bin/sh
# Run on the OpenWrt router.  Usage: openwrt-detach.sh [dev]
set -eu

DEV=${1:-wan}
PREF=${PREF:-49200}

tc filter del dev "$DEV" egress pref "$PREF" 2>/dev/null || true
tc filter del dev "$DEV" ingress pref "$PREF" 2>/dev/null || true

echo "detached from $DEV"
