#!/usr/bin/env bash
# Configure the dedicated capture NIC (e.g. eth1 connected to a passive optical/copper TAP)
# in strictly passive, IP-less, ARP-less promiscuous mode so the sensor CANNOT transmit
# packets onto the monitored industrial control network.
#
# Usage: sudo ./setup-capture-nic.sh eth1

set -euo pipefail

IFACE="${1:-eth1}"

echo "[G4] Configuring strictly passive capture interface: ${IFACE}"

# 1. Flush all IPv4 and IPv6 addresses
ip addr flush dev "${IFACE}"

# 2. Disable IPv6 link-local autoconfiguration and Router Solicitations
sysctl -w "net.ipv6.conf.${IFACE}.disable_ipv6=1" >/dev/null

# 3. Disable ARP and multicast; enable promiscuous mode for TAP/SPAN visibility
ip link set dev "${IFACE}" arp off multicast off promisc on up

# 4. Disable NIC hardware offloads (GRO/LRO/TSO) so packet timestamps and boundaries stay accurate
if command -v ethtool >/dev/null 2>&1; then
  ethtool -K "${IFACE}" gro off lro off tso off gso off rx off tx off 2>/dev/null || true
fi

echo "[G4] Verification (expect NO inet/inet6, NOARP, PROMISC):"
ip -br addr show dev "${IFACE}"
ip link show dev "${IFACE}"
