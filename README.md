# CSF Toolkit

[![Version](https://img.shields.io/badge/Version-v1.0.0-brightgreen)](https://github.com/africabloe/csf-toolkit/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/africabloe/csf-toolkit/blob/main/LICENSE)
[![Ubuntu](https://img.shields.io/badge/Ubuntu-22.04%20%7C%2024.04-E95420?logo=ubuntu&logoColor=white)](#tested-environment)
[![CSF/LFD](https://img.shields.io/badge/CSF%2FLFD-v15.10-blue)](#tested-environment)

Production-tested **ConfigServer Security & Firewall (CSF)** rules, custom LFD regex detectors, VPN routing fixes, and telemetry tools for **Ubuntu Server**.

Developed and battle-tested over **3+ years** on live production servers.

## Tested Environment

- **OS:** Ubuntu Server 22.04.5 LTS / 24.04.5 LTS
- **Control Panel:** [Webmin](https://github.com/webmin/webmin) & [Virtualmin](https://github.com/virtualmin/virtualmin-gpl)
- **Firewall:** [CSF / LFD (v15.10)](https://github.com/Aetherinox/csf-firewall)
- **VPN:** [Nyr's WireGuard](https://github.com/Nyr/wireguard-install) & [Nyr's OpenVPN](https://github.com/Nyr/openvpn-install)

> **Stability Note:** For production servers, it is recommended to disable automatic CSF updates (`AUTO_UPDATES = "0"` in `/etc/csf/csf.conf`) and stick to a verified, stable release rather than blindly upgrading to major rewrites.

---

## Repository Structure

Each module is self-contained. Use only what you need for your server.

| Folder | Description | Status |
| :--- | :--- | :--- |
| **[`01-custom-regex/`](./01-custom-regex)** | 13 custom LFD Perl regex rules (SSH/Admin & TCP probes, Masscan/ZMap, Apache bots, Postfix SASL/TLS, Dovecot, BIND DNS) + temporary Stealth Mode shield. | Ready |
| **[`02-vpn-hardening/`](./02-vpn-hardening)** | Complete WireGuard & OpenVPN firewall rules (IPv4 & IPv6) and `iptables-nft` NAT execution-order fix for Ubuntu 24.04. | Ready |
| **[`03-telemetry-siem/`](./03-telemetry-siem)** | Automated IPset blocklist counter tracker, AbuseIPDB/IPinfo enrichment pipeline, 90-day attacker archive, and HTML dashboards. | Coming Soon |

---

## Quick Start

1. Browse into the module folder you need above.
2. Read the `README.md` inside that folder for step-by-step installation and testing commands.
3. Always test configuration changes before reloading CSF (`csf -ra`).

---

## Disclaimer & Support

This repository is shared as documentation and working reference code for the community. **GitHub Issues and support requests are not monitored.** Always back up your `/etc/csf/` directory before applying changes to a live server.

## License

MIT License — see [LICENSE](./LICENSE) for details.
