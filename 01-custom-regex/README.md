# Custom LFD Regex Rules & Stealth Mode for CSF

Production-tested **LFD Perl regex detectors** and a **temporary Stealth Mode shield** for **ConfigServer Security & Firewall (CSF)** on Ubuntu Server 22.04 and 24.04 (Webmin & Virtualmin).

**Use only the rules you need.** Every detector in `regex.custom.pm` is independent—pick the ones that match your server's services and adjust thresholds, ports, or ban durations to fit your environment.

> **Why Custom LFD Regex instead of ModSecurity or mod_evasive?**
> Heavyweight WAF modules like ModSecurity and `mod_evasive` are notoriously noisy and difficult to tune alongside dynamic CMS platforms like **WordPress** and **OpenCart**, often blocking legitimate users, AJAX calls, or admin actions. Parsing Apache, Mail, DNS, and Netfilter logs directly via LFD gives you near-zero overhead, surgical precision, and full control over what gets blocked.

---

## Files in This Module

| Repository File | Target Path on Server | Purpose |
| :--- | :--- | :--- |
| **`regex.custom.pm`** | `/usr/local/csf/bin/regex.custom.pm` | **Modular Edition:** 14 self-contained LFD Perl detectors (ideal for cherry-picking individual rules) |
| **`regex.custom.optimized.pm`** | `/usr/local/csf/bin/regex.custom.pm` | **Single-Pass Edition:** Consolidated high-throughput engine with `O(1)` port hashes & single-regex log parsing |
| **`csfpost-stealth.sh`** | `/usr/local/csf/bin/csfpost.sh` | Temporary silent `DROP` shield for active DDoS / heavy scan mitigation |

---

## 1. How Custom Regexes & `LF_TRIGGER` Work

Before enabling any rule, keep these core CSF/LFD behaviors in mind:

* **`LF_TRIGGER = "1"` is required:** All custom regex rules inside `regex.custom.pm` depend on the global `LF_TRIGGER` setting in `/etc/csf/csf.conf` being enabled (`"1"`). If `LF_TRIGGER = "0"`, custom regex rules will not execute.
* **Individual Thresholds Override the Global Limit:** When `LF_TRIGGER = "1"`, LFD uses the numeric threshold defined inside each rule's `return` statement rather than the global `LF_TRIGGER` count.
* **Anatomy of the `return` Statement:** LFD expects up to 7 positional parameters:
  ```perl
  return ( "Log message", $ip, "rule_tag", "threshold", "ports", "ban_duration", "cloudflare" );
  ```
  * **`threshold`**: Number of matches required within `LF_INTERVAL` (default `3600` seconds) before triggering a ban.
  * **`ports`**: Comma-separated ports to block (e.g., `"80,443"` or `"25,465,587"`), or `"0"` to block the IP across **all ports**.
  * **`ban_duration`**: Set to `"1"` for a **Permanent Ban** (written directly to `/etc/csf/csf.deny`), or any value `> 1` for a **Temporary Ban** in seconds (e.g., `"86400"` for 24 hours).
  * **`cloudflare`** *(optional)*: `"0"` (default, disabled) or `"3"` to sync temporary blocks with Cloudflare if configured.

> **Pro-Tip (Auto-Rotating Permanent Bans):** Setting `ban_duration` to `"1"` (Permanent) paired with `DENY_IP_LIMIT = "1500"` in `/etc/csf/csf.conf` acts as an automatic FIFO ring buffer—attackers stay blocked for ~12–15 days and older entries automatically rotate out without bloating temp-ban memory.

---
## 2. Ubuntu / Virtualmin Log Paths (`csf.conf`)

By default, CSF ships with RHEL/CentOS/cPanel log paths (`/var/log/secure`, `/var/log/messages`, `/var/log/maillog`). On **Ubuntu 22.04 / 24.04 with Webmin & Virtualmin**, update `/etc/csf/csf.conf` with your explicit log paths:

```ini
HTACCESS_LOG = "/var/log/apache2/error.log"
MODSEC_LOG   = "/var/log/apache2/error.log"
SSHD_LOG     = "/var/log/auth.log"
SU_LOG       = "/var/log/auth.log"
SUDO_LOG     = "/var/log/auth.log"
FTPD_LOG     = "/var/log/syslog"
SMTPAUTH_LOG = "/var/log/auth.log"
POP3D_LOG    = "/var/log/mail.log"
IMAPD_LOG    = "/var/log/mail.log"
IPTABLES_LOG = "/var/log/kern.log"
SUHOSIN_LOG  = "/var/log/syslog"
BIND_LOG     = "/var/log/named/bind.log"
SYSLOG_LOG   = "/var/log/syslog"
WEBMIN_LOG   = "/var/log/auth.log"

# Explicit Virtualmin virtual host error logs (up to CUSTOM9_LOG)
CUSTOM1_LOG  = "/var/log/virtualmin/site1.com_error_log"
CUSTOM2_LOG  = "/var/log/virtualmin/site2.com_error_log"
CUSTOM3_LOG  = "/var/log/virtualmin/site3.com_error_log"
CUSTOM4_LOG  = "/var/log/virtualmin/site4.com_error_log"
CUSTOM5_LOG  = "/var/log/virtualmin/site5.com_error_log"
```

> **Performance Note:** Pointing `IPTABLES_LOG` to `/var/log/kern.log` instead of `/var/log/syslog` prevents LFD from parsing unrelated system noise, keeping CPU and disk I/O low during heavy port scans. Explicitly mapping `CUSTOM1_LOG`–`CUSTOM9_LOG` ensures reliable file tailing across virtual hosts.

---

## 3. BIND DNS Logging Setup (Prerequisites)

Ubuntu's `bind9` package logs to `systemd-journald` by default and does not create a dedicated log file. To use the `bindcache` and `bindaxfr` detectors:

1. **Create the log directory with proper ownership (AppArmor-compliant):**
```bash
sudo mkdir -p /var/log/named
sudo chown bind:bind /var/log/named
sudo chmod 755 /var/log/named
```

2. **Enable logging in `/etc/bind/named.conf.options`** (place outside the `options { ... }` block):
```text
logging {
    channel bind_log {
        file "/var/log/named/bind.log" versions 10 size 100m;
        severity info;
        print-time yes;
        print-category yes;
        print-severity yes;
    };

    category default  { bind_log; };
    category resolver { bind_log; };
    category dnssec   { bind_log; };
    category security { bind_log; };
};
```
Validate and reload BIND:
```bash
sudo named-checkconf && sudo systemctl reload named
```

3. **Configure `/etc/csf/csf.conf` manually** (`BIND_LOG` is locked/read-only in the Webmin UI):
```ini
BIND_LOG     = "/var/log/named/bind.log"
LF_BIND      = "150"
LF_BIND_PERM = "1"
```
*(Keep `LF_BIND` high, e.g., `100`–`150`, to avoid blocking legitimate recursive resolvers; the custom `bindcache` and `bindaxfr` regexes will catch malicious probes on the 2nd attempt.)*

---

## 4. Summary of Custom Detectors (`regex.custom.pm`)

All 14 detectors in `regex.custom.pm` use **Permanent Bans** (`"1"`) by default—edit the threshold, port list, or ban duration inside each `return` statement to fit your server:

| Rule Tag | Target Log Variable | Trigger | Blocked Ports | Purpose |
| :--- | :--- | :---: | :---: | :--- |
| `hidden_ssh_probe` | `IPTABLES_LOG` | 1 | `0` (All) | Immediate ban on probes hitting your closed default SSH port (22) (IPv4 & IPv6) |
| `admin_probe` | `IPTABLES_LOG` | 1 | `0` (All) | Immediate ban on probes hitting Webmin/Usermin ports (IPv4 & IPv6) |
| `honeypot_probe` | `IPTABLES_LOG` | 1 | `0` (All) | Immediate ban on probes hitting common trap ports (FTP, Telnet, RDP, cPanel, 8080, etc.) |
| `masscan_ipv6_detect` | `IPTABLES_LOG` | `1` | `0` (All) | IPv6 Masscan/ZMap stateless SYN fingerprint (`FLOWLBL=0`, `URGP=0`) |
| `zmap_detect` | `IPTABLES_LOG` | 1 | `0` (All) | IPv4 ZMap fingerprint (`LEN=40`, `WINDOW=65535`, `URGP=0`) |
| `masscan_detect` | `IPTABLES_LOG` | 1 | `0` (All) | IPv4 Masscan fingerprint (`LEN=40`, `WINDOW=1024`, `URGP=0`) |
| `port_probe` | `IPTABLES_LOG` | 5 | `0` (All) | Generic blocked TCP SYN probes (ignores public service ports) |
| `apache_bad_bot` | `HTACCESS_LOG`, `CUSTOM1_LOG`..`5_LOG` | 2 | `80,443` | WordPress/CMS scanners & PHP-FPM probes (`AH01071`, `AH01630`, etc.) |
| `mysaslmatch` | `SMTPAUTH_LOG`, `POP3D_LOG`, `IMAPD_LOG` | 3 | `25,465,587,993,995` | Postfix SMTP AUTH / SASL brute-force failures |
| `postfix_rate_limit` | `POP3D_LOG`, `IMAPD_LOG` | 3 | `25,465,587` | Postfix connection rate-limit abuse (with `%exceptions` whitelist) |
| `dovecot_auth_bruteforce` | `SMTPAUTH_LOG` | 2 | `993,995,110,143` | Dovecot PAM authentication failures & unknown users |
| `postfix_tls_abuse` | `SMTPAUTH_LOG`, `POP3D_LOG`, `IMAPD_LOG` | 1 | `25,465,587` | Non-SMTP commands (`HTTP GET`) & invalid TLS SNI probes |
| `bindcache` | `BIND_LOG` | 2 | `53` | Unauthorized recursive cache queries / open-resolver scans |
| `bindaxfr` | `BIND_LOG` | 2 | `53` | Unauthorized DNS zone transfer (`AXFR`) attempts |

### Important Configuration Notes (Ports, Rule Order & Strictness)

* **Default Ports in Rules:** The scripts use standard default ports (`22`, `2222`, `10000`, `20000`, `1194`). Update the port variables at the top of the relevant rules (`hidden_ssh_probe`, `admin_probe`, and the `%ignore` list inside `port_probe`) to match your server's actual configuration.
* **Closed vs. Open Ports (`IPTABLES_LOG`):** Netfilter rules only inspect packets that CSF has **blocked and logged**.
  * For `hidden_ssh_probe`, monitor the standard closed port (`22`) so any bot probing it gets banned immediately—while keeping your real custom SSH port (default 2222) in the `%ignore` list of `port_probe` so you never lock yourself out.
  * Similarly, `admin_probe` only triggers if your Webmin/Usermin ports are closed to the public (e.g., restricted via `csf.allow` IP whitelisting).
  * **Prune Default CSF Open Ports (`TCP_IN` / `TCP6_IN`):** CSF (v15.10–16.04+) leaves port `22`, cPanel ports (`2077–2096`, `8443`), DNS-over-TLS (`853`), and legacy plaintext ports (`20`, `21`, `110`, `143`) open by default. Remove port `22` (after moving SSH) and any unused service ports so CSF drops and logs probes hitting them.
  * **Why Use Custom Port Rules Instead of CSF's `PS_LIMIT`:** Unlike CSF's generic `PS_LIMIT` (which counts all blocked packets indiscriminately and requires a high threshold to avoid false positives), `hidden_ssh_probe` and `admin_probe` ban scanners targeting closed trap ports on the **1st hit**, while `port_probe` safely ignores standard service ports.
  * **Pro-Tip (Discover Your Top Probed Closed Ports):** Run this one-liner against `/var/log/kern.log` to list the top 25 blocked TCP ports on your server and add high-traffic closed ports (e.g., `23`, `3389`, `8080`, `2083`) to your trap rules:
    ```bash
    sudo perl -ne '$c{$1}++ if index($_,"Blocked*")!=-1 && index($_," SYN ")!=-1 && /Firewall:\s+\*(?:TCP_IN|TCP6IN) Blocked\*.*?DPT=(\d+)\b/; END { for (sort { $c{$b} <=> $c{$a} } keys %c) { printf "%6d  DPT=%s\n", $c{$_}, $_; last if ++$i == 25 } }' /var/log/kern.log
    ```
- **Rule Order Matters (Top-to-Bottom Execution):** LFD evaluates `regex.custom.pm` sequentially and stops at the first match (`return`). Always keep specific, single-hit fingerprint detectors (`masscan_detect`, `zmap_detect`, `masscan_ipv6_detect`) **above** the generic `port_probe` rule—otherwise `port_probe` will catch the packet first and wait for 5 hits instead of banning immediately.
- **Early-Exit Optimization (`return 0`):** To save CPU cycles during heavy traffic or scans, `regex.custom.pm` includes early `return 0;` checkpoints after each log group (Netfilter `IPTABLES_LOG`, Apache `HTACCESS_LOG`/`CUSTOMx_LOG`, and Mail/Auth logs). If you write your own custom rules, place them **above** the corresponding `return 0;` line for that log source—otherwise LFD will exit early and never evaluate them.
- **Choosing Between `regex.custom.pm` and `regex.custom.optimized.pm`:** Both files share identical rule tags, thresholds, and C-level `index()` pre-filtering (rejecting unmatched log lines before invoking Perl's regex engine). Use **`regex.custom.pm`** if you want to copy-paste only a few standalone rules, or deploy **`regex.custom.optimized.pm`** (renamed to `/usr/local/csf/bin/regex.custom.pm`) on busy servers for single-pass parsing, `O(1)` startup-cached port hashes, and minimal CPU overhead.
- **Built-in Live Testing & Stats One-Liners:** Every rule block includes ready-to-run `perl` one-liners in its header comments that invoke `custom_line()` directly against your active `/usr/local/csf/bin/regex.custom.pm`—allowing you to dry-run rules and view hit counts with log date ranges without modifying firewall state.
- **Strict Defaults (Adjust for General Use):** The default thresholds in this toolkit are tuned for **zero-tolerance** environments (e.g., banning stateless IPv6 probes on the 1st hit or Apache PHP-FPM errors after 2 hits). To prevent false positives on public servers, the IPv6 scanner detector requires `FLOWLBL=0` paired with known raw-socket header sizes (`LEN=64` + `WINDOW=8192`, `LEN=80` + `WINDOW=65535`, or `LEN=60` + `WINDOW=1024|65535`). On high-traffic shared servers, consider raising thresholds (e.g., `3`–`5`) to fit your traffic profile.
- **Ban Duration & Cloudflare Sync:** Refer to **Section 1** above for details on switching between permanent (`"1"`) and temporary bans (e.g., `"86400"`), as well as enabling Cloudflare synchronization (`"3"`).

### Syntax Check & Reload
Always validate Perl syntax before restarting LFD (`systemctl restart lfd` reloads `regex.custom.pm` immediately without rebuilding large `ipset` blocklists):
```bash
perl -I/usr/local/csf/lib -c /usr/local/csf/bin/regex.custom.pm && sudo systemctl restart lfd
```

---

## 5. Temporary Stealth Mode (`csfpost.sh`)

For extreme DDoS or aggressive port-scanning events where you want the server to disappear from network scanners or reduce kernel logging CPU overhead, you can temporarily deploy `/usr/local/csf/bin/csfpost.sh` (see `csfpost-stealth.sh` in this repository). All rules are commented out (`#`) by default for safety.

* **Choose Your Mode (`OPTION 1` vs `OPTION 2`):**
  * **Option 1 (`-A` Append — Post-CSF Failsafe):** Appends rules at the end of `LOCALINPUT`. CSF still logs blocked probes (`IPTABLES_LOG`) so LFD regex detectors continue working, while unmatched packets are silently dropped.
  * **Option 2 (`-I` Insert — Pre-CSF Zero-Log Shield):** Inserts rules at the very top of `LOCALINPUT` (before CSF logging/conntrack). Completely silences `kern.log` and minimizes CPU/I/O load during heavy volumetric scans.
* **Configurable Action (`ACTION`):** Supports `"DROP"` (silent dark host), `"REJECT"` (ICMP/RST response), or `"LOG"` (dry-run testing before enforcing).
* **Avoid Lockouts:** Before uncommenting and running `csf -ra`, always update the whitelisted `--dports` (`2222`, `10000`, `20000`, `1194`, `51820`, `10023`, etc.) to match your real custom SSH, Webmin/Usermin, and VPN ports.
* **Restore Normal Operation:** Once the attack subsides, comment out the rules again and run `csf -ra` so normal CSF logging and LFD port-probe detectors resume full operation.

---

## 6. Post-Reload Missed Bans Recovery (Manual One-Liner)

When CSF reloads large `ipset` blocklists (`csf -ra`), it holds `/var/run/csf.lock` for a few seconds. If LFD detects an attacker during that brief window, it logs `csf is currently restarting` instead of applying the ban.

To catch and ban any IPs missed during a firewall reload, run this manually **after** `csf -ra` finishes:

```bash
grep 'csf is currently restarting' /var/log/lfd.log | grep -o '/usr/sbin/csf -d [^ ]*' | sort -u > /tmp/bans.sh
cat /tmp/bans.sh
bash /tmp/bans.sh && rm -f /tmp/bans.sh
```

> **Warning:** Do **not** put `csf -d` commands inside `/usr/local/csf/bin/csfpost.sh`. `csfpost.sh` runs while `/var/run/csf.lock` is still active, which will cause a deadlock.

