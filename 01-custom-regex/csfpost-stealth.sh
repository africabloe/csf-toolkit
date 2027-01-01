#!/bin/bash
# =======================================================================
# CSF Toolkit - Copyright (C) 2024-2027 africabloe
# Licensed under GNU AGPLv3 (https://github.com/africabloe/csf-toolkit)
# =======================================================================
# Temporary Stealth Mode Shield (/usr/local/csf/bin/csfpost.sh)
# All rules are commented out (#) by default for safety.
# Uncomment the option you want during an active attack, then run: csf -ra
# IMPORTANT: Replace 2222, 10000, 20000, 1194, 51820, 10023 with your real ports!
# =======================================================================

# Target action for unmatched packets:
#   "DROP"   = Silent drop with no response (true stealth / dark host)
#   "REJECT" = Block and send ICMP/RST unreachable back to sender
#   "LOG"    = Dry-run / testing mode (logs matching packets without blocking)
ACTION="DROP"

# -----------------------------------------------------------------------
# OPTION 1: Standard Stealth Mode (-A Append — Post-CSF Failsafe)
# Appends rules at the end of LOCALINPUT. CSF still logs blocked probes
# first, and these rules act as a secondary silent catch-all shield.
# -----------------------------------------------------------------------

# IPv4 TCP
# iptables -A LOCALINPUT -p tcp -m multiport --dports 2222,25,53,80,110,143,443,465,587,783,953,993,995 -j RETURN
# iptables -A LOCALINPUT -p tcp -m multiport --dports 10023,1194,20000,10000 -j RETURN
# iptables -A LOCALINPUT -p tcp -j $ACTION

# IPv6 TCP
# ip6tables -A LOCALINPUT -p tcp -m multiport --dports 2222,25,53,80,110,143,443,465,587,783,953,993,995 -j RETURN
# ip6tables -A LOCALINPUT -p tcp -m multiport --dports 10023,1194,20000,10000 -j RETURN
# ip6tables -A LOCALINPUT -p tcp -j $ACTION

# IPv4 & IPv6 UDP
# iptables -A LOCALINPUT -p udp -m multiport ! --dports 53,80,443,1194,51820,10000,546 -j $ACTION
# ip6tables -A LOCALINPUT -p udp -m multiport ! --dports 53,80,443,1194,51820,10000,546 -j $ACTION


# -----------------------------------------------------------------------
# OPTION 2: Aggressive Stealth Mode (-I Insert — Pre-CSF / Zero-Log Shield)
# Inserts rules at the TOP of LOCALINPUT (before CSF logging/conntrack).
# Completely silences kernel logs and reduces CPU load during heavy scans.
# NOTE: Rules are inserted in reverse order so they end up in top-down order.
# -----------------------------------------------------------------------

# IPv4 TCP (Pre-CSF)
# iptables -I LOCALINPUT 1 -p tcp -j $ACTION
# iptables -I LOCALINPUT 1 -p tcp -m multiport --dports 10023,1194,20000,10000 -j RETURN
# iptables -I LOCALINPUT 1 -p tcp -m multiport --dports 2222,25,53,80,110,143,443,465,587,783,953,993,995 -j RETURN
# iptables -I LOCALINPUT 1 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
# iptables -I LOCALINPUT 1 -i lo -j RETURN

# IPv6 TCP (Pre-CSF)
# ip6tables -I LOCALINPUT 1 -p tcp -j $ACTION
# ip6tables -I LOCALINPUT 1 -p tcp -m multiport --dports 10023,1194,20000,10000 -j RETURN
# ip6tables -I LOCALINPUT 1 -p tcp -m multiport --dports 2222,25,53,80,110,143,443,465,587,783,953,993,995 -j RETURN
# ip6tables -I LOCALINPUT 1 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
# ip6tables -I LOCALINPUT 1 -i lo -j RETURN

# IPv4 & IPv6 UDP (Pre-CSF)
# iptables -I LOCALINPUT 1 -p udp -m multiport ! --dports 53,80,443,1194,51820,10000,546 -j $ACTION
# ip6tables -I LOCALINPUT 1 -p udp -m multiport ! --dports 53,80,443,1194,51820,10000,546 -j $ACTION
