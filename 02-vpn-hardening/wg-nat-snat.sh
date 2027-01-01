#!/bin/bash
# CSF Toolkit - Copyright (C) 2024-2027 africabloe
# Licensed under GNU AGPLv3 (https://github.com/africabloe/csf-toolkit)
# Post-CSF VPN NAT Script (Ubuntu 24.04 iptables-nft) — Static IP (SNAT)
# Target path on server: /usr/local/bin/wg-nat.sh

# Define your server's public IP addresses
IPv4="YOUR_PUBLIC_IPV4"
IPv6="YOUR_PUBLIC_IPV6"
# Change to ens3 or enp1s0 if needed
WAN_IF="eth0"

# Enable IP forwarding
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv6.conf.all.forwarding=1

# WireGuard NAT (IPv4)
iptables -t nat -C POSTROUTING -s 10.7.0.0/24 -o "$WAN_IF" -j SNAT --to "$IPv4" 2>/dev/null || \
iptables -t nat -A POSTROUTING -s 10.7.0.0/24 -o "$WAN_IF" -j SNAT --to "$IPv4"

# WireGuard NAT (IPv6) - Comment out if server has no public IPv6
ip6tables -t nat -C POSTROUTING -s fddd:2c4:2c4:2c4::/64 -o "$WAN_IF" -j SNAT --to "$IPv6" 2>/dev/null || \
ip6tables -t nat -A POSTROUTING -s fddd:2c4:2c4:2c4::/64 -o "$WAN_IF" -j SNAT --to "$IPv6"

# OpenVPN NAT (IPv4)
iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -j SNAT --to "$IPv4" 2>/dev/null || \
iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -j SNAT --to "$IPv4"

# OpenVPN NAT (IPv6) - Comment out if server has no public IPv6
ip6tables -t nat -C POSTROUTING -s fddd:1194:1194:1194::/64 -o "$WAN_IF" -j SNAT --to "$IPv6" 2>/dev/null || \
ip6tables -t nat -A POSTROUTING -s fddd:1194:1194:1194::/64 -o "$WAN_IF" -j SNAT --to "$IPv6"
