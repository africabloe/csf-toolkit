# VPN Hardening for CSF (WireGuard & OpenVPN)

Firewall rules and `iptables-nft` routing fixes for running **Nyr's WireGuard** and **Nyr's OpenVPN** alongside **ConfigServer Security & Firewall (CSF)** on Ubuntu Server 22.04 and 24.04.

## Files in This Module

* **`csfpre.sh`** — Pre-firewall `INPUT`, `OUTPUT`, `FORWARD`, and NAT rules (`/usr/local/csf/bin/csfpre.sh`). Supports both Static IP (`SNAT`) and Dynamic IP (`MASQUERADE`) for IPv4 & IPv6.
* **`wg-nat.sh`** — Idempotent NAT script (`/usr/local/bin/wg-nat.sh`) required on **Ubuntu 24.04** to restore VPN NAT rules after CSF reloads.
* **`wg-nat.service`** — Systemd service (`/etc/systemd/system/wg-nat.service`) ensuring NAT rules apply in the correct boot order.

---

## 1. Required CSF Ports (`/etc/csf/csf.conf`)

Open the VPN services (using `/etc/services` names, or custom port numbers if modified) in both IPv4 and IPv6 settings:

```ini
# OpenVPN (TCP)
TCP_IN = "...,openvpn"
TCP_OUT = "...,openvpn"
TCP6_IN = "...,openvpn"
TCP6_OUT = "...,openvpn"

# OpenVPN + WireGuard (UDP)
UDP_IN = "...,openvpn,wireguard"
UDP_OUT = "...,openvpn,wireguard"
UDP6_IN = "...,openvpn,wireguard"
UDP6_OUT = "...,openvpn,wireguard"
