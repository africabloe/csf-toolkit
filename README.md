# CSF Toolkit

[![Version](https://img.shields.io/github/v/release/africabloe/csf-toolkit?label=Version&color=brightgreen)](https://github.com/africabloe/csf-toolkit/releases)
[![License: AGPL v3](https://img.shields.io/github/license/africabloe/csf-toolkit)](https://github.com/africabloe/csf-toolkit/blob/main/LICENSE)
[![Ubuntu](https://img.shields.io/badge/Ubuntu-22.04%20%7C%2024.04-E95420?logo=ubuntu&logoColor=white)](#tested-environment)
[![CSF/LFD](https://img.shields.io/badge/CSF%2FLFD-Production-blue)](#tested-environment)

Production-tested **ConfigServer Security & Firewall (CSF)** rules, custom LFD regex detectors, VPN routing fixes, and telemetry tools for **Ubuntu Server**.

Developed and battle-tested over **3+ years** on live production servers.

## Tested Environment

CSF Toolkit is developed and continuously tested on a live, actively maintained production hosting server running a full multi-service stack.

**Operating System:**
- Ubuntu Server 24.04 LTS Pro (also tested on 22.04 LTS)

**Hosting & Administration:**
- [Webmin](https://github.com/webmin/webmin) / [Virtualmin](https://github.com/virtualmin/virtualmin-gpl)

**Firewall & Security:**
- [ConfigServer Security & Firewall (CSF/LFD)](https://github.com/Aetherinox/csf-firewall)
- ClamAV
- Lynis
- OpenSCAP
- MaxMind GeoLite2 & AbuseIPDB APIv2

**Web & Databases:**
- Apache
- PHP-FPM
- MariaDB
- Redis
- WordPress
- OpenCart

**Mail & DNS:**
- Postfix
- Dovecot
- Cyrus SASL
- SpamAssassin
- Postgrey
- Roundcube
- BIND DNS

**VPN:**
- [Nyr's WireGuard](https://github.com/Nyr/wireguard-install)
- [Nyr's OpenVPN](https://github.com/Nyr/openvpn-install)

Testing in this interconnected production environment validates firewall behavior, LFD regex patterns, authentication logs, network traffic, VPN connectivity, and service interactions under real-world operating conditions.

The production environment is continuously maintained and updated. Specific software versions are intentionally omitted because testing takes place against an evolving production stack rather than a fixed software snapshot.

---

## Repository Structure

Each module is self-contained. Use only what you need for your server.

| Folder | Description | Status |
| :--- | :--- | :--- |
| **[`01-custom-regex/`](./01-custom-regex)** | 14 custom LFD Perl regex rules (SSH/Admin & TCP probes, Masscan/ZMap, Apache bots, Postfix SASL/TLS, Dovecot, BIND DNS) + temporary Stealth Mode shield. | Ready |
| **[`02-vpn-hardening/`](./02-vpn-hardening)** | Complete WireGuard & OpenVPN firewall rules (IPv4 & IPv6) and `iptables-nft` NAT execution-order fix for Ubuntu 24.04. | Ready |
| **[`03-telemetry-siem/`](./03-telemetry-siem)** | IPset blocklist counter tracker, local MaxMind GeoLite2 + 5x DNS RBL + AbuseIPDB enrichment pipeline, 90-day recidivism archive, and HTML/JS dashboards. | Ready |

---

## Telemetry & SIEM Interactive Demos (`03-telemetry-siem`)

Live walkthroughs of both production dashboards included in the [03-telemetry-siem](./03-telemetry-siem/) module *(see the module's [README](./03-telemetry-siem/README.md#9-dashboard-screenshots) for all 12 static screenshots)*:

### 1. IPset Blocklists Telemetry (`csf_blocklists_report.html`)
*Real-time netfilter drop counters, 24h velocity & 30-day history*

https://github.com/user-attachments/assets/afcb562e-8fc8-4dc4-96af-dc9f82c71ac5

### 2. Syslog SIEM & Threat Intelligence (`syslog_telemetry_report.html`)
*Multi-log threat scoring, MaxMind/RBL/AbuseIPDB, 90-day archive & CSF rule generator*

https://github.com/user-attachments/assets/ffca6992-d561-4c43-881f-05492219c7d4

---

## Quick Start

1. Browse into the module folder you need above.
2. Read the `README.md` inside that folder for step-by-step installation and testing commands.
3. Always test configuration changes (`csf -t` / regex tests) before reloading CSF (`csf -ra`).

> **Production Stability Note:** Keep automatic CSF updates disabled (`AUTO_UPDATES = "0"` in `/etc/csf/csf.conf`). When using community forks, major monolithic updates can introduce breaking changes or overwrite custom local patches. Always review changelogs and test new releases before upgrading a live server.

---

## Disclaimer & Support

This repository is shared as documentation and working reference code for the community. **GitHub Issues and support requests are not monitored.** Always back up your `/etc/csf/` directory before applying changes to a live server.

## License

GNU Affero General Public License v3.0 (AGPL-3.0) — see [LICENSE](LICENSE) for details.

**Attribution & Copyleft Notice:** You are free to use, study, modify, and distribute this toolkit, provided that you retain original author attribution (`africabloe`) and release any modified versions, derivative works, or hosted services under the same AGPL-3.0 license.

