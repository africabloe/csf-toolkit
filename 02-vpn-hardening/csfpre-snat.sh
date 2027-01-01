#!/bin/bash
# CSF Toolkit - Copyright (C) 2024-2027 africabloe
# Licensed under GNU AGPLv3 (https://github.com/africabloe/csf-toolkit)
# CSF Pre-Firewall VPN Rules — Static IP (SNAT)
# Target path on server: /usr/local/csf/bin/csfpre.sh

# Define your server's public IP addresses
IPv4="YOUR_PUBLIC_IPV4"
IPv6="YOUR_PUBLIC_IPV6"
# Change to ens3 or enp1s0 if needed
WAN_IF="eth0"

# IPV4 WireGuard
iptables -A INPUT -i wg0 -j ACCEPT
iptables -A OUTPUT -o wg0 -j ACCEPT
iptables -A FORWARD -i wg0 -o "$WAN_IF" -j ACCEPT
iptables -A FORWARD -i "$WAN_IF" -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.7.0.0/24 -o "$WAN_IF" -j SNAT --to "$IPv4"

# IPV6 WireGuard
ip6tables -A INPUT -i wg0 -j ACCEPT
ip6tables -A OUTPUT -o wg0 -j ACCEPT
ip6tables -A FORWARD -i wg0 -o "$WAN_IF" -j ACCEPT
ip6tables -A FORWARD -i "$WAN_IF" -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
ip6tables -t nat -A POSTROUTING -s fddd:2c4:2c4:2c4::/64 -o "$WAN_IF" -j SNAT --to "$IPv6"

# IPV4 OpenVPN
iptables -A INPUT -i tun+ -j ACCEPT
iptables -A FORWARD -i tun+ -j ACCEPT
iptables -A FORWARD -o tun+ -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -A FORWARD -i tun+ -o "$WAN_IF" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -A FORWARD -i "$WAN_IF" -o tun+ -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -A OUTPUT -o tun+ -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o "$WAN_IF" -j SNAT --to "$IPv4"

# IPV6 OpenVPN
ip6tables -A INPUT -i tun+ -j ACCEPT
ip6tables -A FORWARD -i tun+ -j ACCEPT
ip6tables -A FORWARD -o tun+ -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
ip6tables -A FORWARD -i tun+ -o "$WAN_IF" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
ip6tables -A FORWARD -i "$WAN_IF" -o tun+ -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
ip6tables -A OUTPUT -o tun+ -j ACCEPT
ip6tables -t nat -A POSTROUTING -s fddd:1194:1194:1194::/64 -o "$WAN_IF" -j SNAT --to "$IPv6"

echo "csfpre.sh VPN rules loaded successfully ✅"
