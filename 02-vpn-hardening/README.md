# VPN Hardening for CSF (WireGuard & OpenVPN)

Firewall rules and `iptables-nft` routing fixes for running **Nyr's WireGuard** and **Nyr's OpenVPN** alongside **ConfigServer Security & Firewall (CSF)** on Ubuntu Server 22.04 and 24.04.

Use only the rules you need (WireGuard, OpenVPN, or both — IPv4, IPv6, or both).

---

## Files in This Module

| Repository File | Target Path on Server | Purpose |
| :--- | :--- | :--- |
| **`csfpre-snat.sh`** | `/usr/local/csf/bin/csfpre.sh` | Pre-firewall VPN rules for **Static IP (`SNAT`)** |
| **`csfpre-masquerade.sh`** | `/usr/local/csf/bin/csfpre.sh` | Pre-firewall VPN rules for **Dynamic IP (`MASQUERADE`)** |
| **`wg-nat-snat.sh`** | `/usr/local/bin/wg-nat.sh` | Post-CSF NAT script for Ubuntu 24.04 — **Static IP (`SNAT`)** |
| **`wg-nat-masquerade.sh`** | `/usr/local/bin/wg-nat.sh` | Post-CSF NAT script for Ubuntu 24.04 — **Dynamic IP (`MASQUERADE`)** |
| **`wg-nat.service`** | `/etc/systemd/system/wg-nat.service` | Systemd unit ensuring NAT applies after CSF on Ubuntu 24.04 |

---

## 1. Differences: MASQUERADE vs. SNAT

* **`SNAT`** works with **static IP addresses**. You must set your server's public IP (`YOUR_PUBLIC_IPV4` / `YOUR_PUBLIC_IPV6`). It is faster and more efficient.
* **`MASQUERADE`** does **not** require `--to-source` because it is designed for **dynamically assigned IP addresses**.
* **Performance Note:** `MASQUERADE` adds extra CPU overhead and is slower than `SNAT` because the kernel has to look up the outgoing IP address for every single packet. While you *can* use `MASQUERADE` on a static IP server, `SNAT` is recommended when your IP does not change.
* **IPv6 Note:** If your server does not have public IPv6 connectivity, remove or comment out the `ip6tables` NAT rules.

---

## 2. Required CSF Ports (`/etc/csf/csf.conf`)

Allow the VPN services in both IPv4 and IPv6 settings (using `/etc/services` names or port numbers `1194` / `51820`):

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
```

---

## 3. Installation (Ubuntu 22.04 & 24.04)

1. Choose **either** `csfpre-snat.sh` (Static IP) **or** `csfpre-masquerade.sh` (Dynamic IP) and copy its contents (or download it via `curl`/`wget`) into `/usr/local/csf/bin/csfpre.sh`:
   ```bash
   # Example for Static IP (SNAT):
   curl -fsSL https://raw.githubusercontent.com/africabloe/csf-toolkit/refs/heads/main/02-vpn-hardening/csfpre-snat.sh -o /usr/local/csf/bin/csfpre.sh

   # Example for Dynamic IP (MASQUERADE):
   curl -fsSL https://raw.githubusercontent.com/africabloe/csf-toolkit/refs/heads/main/02-vpn-hardening/csfpre-masquerade.sh -o /usr/local/csf/bin/csfpre.sh
   ```
2. Edit `/usr/local/csf/bin/csfpre.sh`:
   * Set `WAN_IF` to your public network interface (default `eth0`; check yours with `ip route | grep default` and change to `ens3` or `enp1s0` if needed).
   * If using `SNAT`, replace `YOUR_PUBLIC_IPV4` and `YOUR_PUBLIC_IPV6` with your actual public IPs.
   * If you use custom VPN subnets instead of Nyr's defaults (`10.7.0.0/24` & `fddd:2c4:2c4:2c4::/64` for WireGuard; `10.8.0.0/24` & `fddd:1194:1194:1194::/64` for OpenVPN), update those CIDR ranges in both `csfpre.sh` and `wg-nat.sh`.

3. Make the script executable:
   ```bash
   chmod +x /usr/local/csf/bin/csfpre.sh
   ```

> **Why `csfpre.sh` is essential:** It adds the required `INPUT`, `OUTPUT`, `FORWARD`, and NAT rules for `wg0` and `tun+` (IPv4 & IPv6) before CSF loads its main ruleset.

---

## 4. Ubuntu 24.04 — `iptables-nft` Execution Order Fix (Critical)

Ubuntu Server 24.04 introduces major changes to the firewall stack:
* `iptables` uses the **nftables backend (`iptables-nft`)** via a translation wrapper.
* Every time you run `csf -r`, `csf -ra`, `csf -e`, or `reboot`, CSF performs a **full flush of NAT and FORWARD rules**.
* If NAT is not re-applied *after* CSF finishes, **VPN clients will connect but have no internet access**.

**The solution is NOT to switch the OS back to `iptables-legacy` — the solution is enforcing the correct execution order:**

1. `csfpre.sh` runs **before** CSF loads its own rules.
2. CSF loads and flushes legacy/wrapper NAT chains.
3. `wg-nat.service` runs **after** `network-online.target` and `lfd.service` (with a 5-second delay) and executes `/usr/local/bin/wg-nat.sh` to restore NAT rules cleanly.

### Ubuntu 24.04 Setup Steps

1. Copy **either** `wg-nat-snat.sh` (Static IP) **or** `wg-nat-masquerade.sh` (Dynamic IP) to `/usr/local/bin/wg-nat.sh`:

```bash
# Example for Static IP (SNAT):
curl -fsSL https://raw.githubusercontent.com/africabloe/csf-toolkit/refs/heads/main/02-vpn-hardening/wg-nat-snat.sh -o /usr/local/bin/wg-nat.sh

# Example for Dynamic IP (MASQUERADE):
curl -fsSL https://raw.githubusercontent.com/africabloe/csf-toolkit/refs/heads/main/02-vpn-hardening/wg-nat-masquerade.sh -o /usr/local/bin/wg-nat.sh
```

2. Edit `/usr/local/bin/wg-nat.sh` to update `WAN_IF` (and your public IPs if using `SNAT`), then make it executable:

```bash
chmod +x /usr/local/bin/wg-nat.sh
```

3. Copy `wg-nat.service` to `/etc/systemd/system/wg-nat.service` and enable it:

```bash
curl -fsSL https://raw.githubusercontent.com/africabloe/csf-toolkit/refs/heads/main/02-vpn-hardening/wg-nat.service -o /etc/systemd/system/wg-nat.service
systemctl daemon-reload
systemctl enable --now wg-nat.service
```

4. Restart CSF and re-apply NAT:

```bash
csf -ra && /usr/local/bin/wg-nat.sh
```

### Important Rules for Ubuntu 24.04

* **Do NOT** switch the system firewall backend to `iptables-legacy`.
* **Do NOT** disable `/usr/local/csf/bin/csfpre.sh`.
* **Do NOT** move or rename `/usr/local/bin/wg-nat.sh`.
* Whenever you manually run `csf -r` or `csf -ra` in the terminal, append `&& /usr/local/bin/wg-nat.sh` (or run `systemctl restart wg-nat.service`).
  * **Automate for Webmin UI / CLI Reloads:** To ensure NAT rules are re-applied automatically after *every* CSF reload (including restarts triggered from the Webmin UI), add `/usr/local/bin/wg-nat.sh` inside `/usr/local/csf/bin/csfpost.sh`. Unlike `csf -d` commands, standard `iptables` / `ip6tables` rules in `csfpost.sh` execute safely without deadlocking `/var/run/csf.lock`.
> **Pro-Tip (Secondary / Dedicated IP):** If your server has a secondary (additional) public IPv4 address and you bind your entire VPN configuration end-to-end (`csfpre.sh`, `wg-nat.sh`, and VPN server config) to that secondary IP instead of the primary server IP, `wg-nat.service` keeps the VPN NAT persistent across CSF reloads — so you don't need to append `&& /usr/local/bin/wg-nat.sh` every time you run `csf -ra`.

---

## 5. Useful Management & Monitoring Commands

### CSF & LFD
```bash
csf -r                  # Restart firewall rules
csf -ra                 # Restart CSF and LFD
csf -e                  # Enable CSF/LFD
csf -p                  # List listening ports and backing executables
service csf status      # Check CSF service status
service lfd status      # Check LFD service status
```

### WireGuard
```bash
wg show                 # Check active interfaces, peers, and latest handshakes
watch wg show           # Live monitor (updates every 2 seconds)
systemctl status wg-quick@wg0.service
systemctl restart wg-quick@wg0.service
```

### OpenVPN
```bash
tail -f /run/openvpn-server/status-server.log   # Live connected clients status
systemctl status openvpn-server@server.service
systemctl restart openvpn-server@server.service
```
