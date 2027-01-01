#!/usr/bin/perl
###############################################################################
# Copyright 2006-2023, Way to the Web Limited
# URL: http://www.configserver.com
# Email: sales@waytotheweb.com
###############################################################################
# Custom Rules:
# CSF Toolkit - Copyright (C) 2024-2027 africabloe
# Licensed under GNU AGPLv3 (https://github.com/africabloe/csf-toolkit)
###############################################################################

sub custom_line {
    my $line = shift;
    my $lgfile = shift;

###############################################################################
#
# Custom regex matching can be added to this file without it being overwritten
# by csf upgrades. The format is slightly different to regex.pm to cater for
# additional parameters. You need to specify the log file that needs to be
# scanned for log line matches in csf.conf under CUSTOMx_LOG. You can scan up
# to 9 custom logs (CUSTOM1_LOG .. CUSTOM9_LOG)
#
# The regex matches in this file will supercede the matches in regex.pm
#
###############################################################################

###############################################################################
# 🟩 Hidden SSH probing (monitors closed default port 22)
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if index($_,"Blocked*")!=-1 && index($_," SYN ")!=-1 && /Firewall:\s+\*(?:TCP_IN|TCP6IN) Blocked\*.*?SRC=([0-9a-fA-F:\.]+).*?DPT=22\b/' /var/log/kern.log
###############################################################################

my $closed_ssh_port = 22; # Change if monitoring a different closed/restricted SSH port

if (
    $globlogs{IPTABLES_LOG}{$lgfile}
    and index($line, 'Blocked*') != -1
    and index($line, ' SYN ') != -1
    and $line =~ /Firewall:\s+\*(?:TCP_IN|TCP6IN) Blocked\*.*?SRC=([0-9a-fA-F:\.]+).*?DPT=$closed_ssh_port\b/
) {
    return ( "Hidden SSH probing detected", $1, "hidden_ssh_probe", "1", "0", "1" );
}

###############################################################################
# 🟩 Webmin / Usermin probing (monitors closed/restricted admin panel ports)
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if index($_,"Blocked*")!=-1 && index($_," SYN ")!=-1 && /Firewall:\s+\*(?:TCP_IN|TCP6IN) Blocked\*.*?SRC=([0-9a-fA-F:\.]+).*?DPT=(?:10000|20000)\b/' /var/log/kern.log
###############################################################################

my $webmin_port  = 10000; # Default Webmin port (change to your custom/restricted port)
my $usermin_port = 20000; # Default Usermin port (change to your custom/restricted port)

if (
    $globlogs{IPTABLES_LOG}{$lgfile}
    and index($line, 'Blocked*') != -1
    and index($line, ' SYN ') != -1
    and $line =~ /Firewall:\s+\*(?:TCP_IN|TCP6IN) Blocked\*.*?SRC=([0-9a-fA-F:\.]+).*?DPT=(?:$webmin_port|$usermin_port)\b/
) {
    return ( "Admin panel probing detected", $1, "admin_probe", "1", "0", "1" );
}

###############################################################################
# 🟩 Honeypot port probing (monitors common trap ports)
# ✔ One-liner for debugging:
# sudo perl -ne 'BEGIN{%hp=map{$_=>1}(21,23,1433,2078,2082,2083,2086,2087,2096,3000,3389,5173,5174,8000,8080,8083,8090,8443,8888)} print "$1 (DPT=$2)\t$_" if index($_,"Blocked*")!=-1 && index($_," SYN ")!=-1 && /Firewall:\s+\*(?:TCP_IN|TCP6IN) Blocked\*.*?SRC=([0-9a-fA-F:\.]+).*?DPT=(\d+)\b/ && $hp{$2}' /var/log/kern.log
###############################################################################
{
    my %honeypot_ports = map { $_ => 1 } (
        21, 23, 1433, 2078, 2082, 2083, 2086, 2087, 2096,
        3000, 3389, 5173, 5174, 8000, 8080, 8083, 8090, 8443, 8888
    );

    if (
        $globlogs{IPTABLES_LOG}{$lgfile}
        and index($line, ' Blocked*') != -1
        and index($line, ' SYN ') != -1
        and $line =~ /Firewall:\s+\*(?:TCP_IN|TCP6IN) Blocked\*.*?SRC=([0-9a-fA-F:\.]+).*?DPT=(\d+)\b/
        and $honeypot_ports{$2}
    ) {
        return ( "Honeypot port probing detected", $1, "honeypot_probe", "1", "0", "1" );
    }
}

###############################################################################
# 🟩 MASSCAN/ZMAP IPv6 detector
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if index($_,"TCP6IN Blocked*")!=-1 && index($_,"FLOWLBL=0 ")!=-1 && index($_,"RES=0x00 SYN URGP=0")!=-1 && /Firewall:\s+\*TCP6IN Blocked\*.*?SRC=([0-9a-fA-F:]+).*?(?:LEN=64 .*?WINDOW=8192|LEN=80 .*?WINDOW=65535|LEN=60 .*?WINDOW=(?:1024|65535))\b/' /var/log/kern.log
###############################################################################

if (
    $globlogs{IPTABLES_LOG}{$lgfile}
    and index($line, 'TCP6IN Blocked*') != -1
    and index($line, 'FLOWLBL=0 ') != -1
    and index($line, 'RES=0x00 SYN URGP=0') != -1
    and $line =~ /Firewall:\s+\*TCP6IN Blocked\*.*?SRC=([0-9a-fA-F:]+).*?(?:LEN=64 .*?WINDOW=8192|LEN=80 .*?WINDOW=65535|LEN=60 .*?WINDOW=(?:1024|65535))\b/
#   and $line =~ /Firewall:\s+\*TCP6IN Blocked\*.*?SRC=([0-9a-fA-F:]+)/ # Looser fingerprint (matches all IPv6 blocked SYN packets)
) {
    return ( "IPv6 masscan-style scan detected", $1, "masscan_ipv6_detect", "1", "0", "1" );
}

###############################################################################
# 🟩 ZMAP IPv4 detector
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if index($_,"Blocked*")!=-1 && index($_,"LEN=40 ")!=-1 && index($_,"WINDOW=65535 ")!=-1 && index($_,"RES=0x00 SYN URGP=0")!=-1 && /SRC=([0-9]{1,3}(?:\.[0-9]{1,3}){3})\b/' /var/log/kern.log
###############################################################################

if (
    $globlogs{IPTABLES_LOG}{$lgfile}
    and index($line, 'Blocked*') != -1
    and index($line, 'LEN=40 ') != -1
    and index($line, 'WINDOW=65535 ') != -1
    and index($line, 'RES=0x00 SYN URGP=0') != -1
    and $line =~ /SRC=([0-9]{1,3}(?:\.[0-9]{1,3}){3})\b/
) {
    return ( "ZMAP scan detected", $1, "zmap_detect", "1", "0", "1" );
}

###############################################################################
# 🟩 MASSCAN IPv4 detector
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if index($_,"Blocked*")!=-1 && index($_,"LEN=40 ")!=-1 && index($_,"WINDOW=1024 ")!=-1 && index($_,"RES=0x00 SYN URGP=0")!=-1 && /SRC=([0-9]{1,3}(?:\.[0-9]{1,3}){3})\b/' /var/log/kern.log
###############################################################################

if (
    $globlogs{IPTABLES_LOG}{$lgfile}
    and index($line, 'Blocked*') != -1
    and index($line, 'LEN=40 ') != -1
    and index($line, 'WINDOW=1024 ') != -1
    and index($line, 'RES=0x00 SYN URGP=0') != -1
    and $line =~ /SRC=([0-9]{1,3}(?:\.[0-9]{1,3}){3})\b/
) {
    return ( "MASSCAN scan detected", $1, "masscan_detect", "1", "0", "1" );
}

###############################################################################
# 🟩 Generic blocked TCP probes
# ✔ One-liner for debugging:
# sudo perl -ne 'BEGIN{%ig=map{$_=>1}(53,80,443,25,465,587,853,993,995,1194,2222,22,10000,20000)} print "$1 (DPT=$2)\t$_" if index($_,"Blocked*")!=-1 && index($_," SYN ")!=-1 && /Firewall:\s+\*(?:TCP_IN|TCP6IN) Blocked\*.*?SRC=([0-9a-fA-F:\.]+).*?DPT=(\d+)\b/ && !$ig{$2}' /var/log/kern.log
###############################################################################

{
    my $custom_ssh_port = 2222; # Change to your real custom SSH port so you don't lock yourself out

    my %ignore = map { $_ => 1 } (
        # DNS / Web (add 853 if DoT is open)
        53, 80, 443,

        # Mail (add 110, 143 if plain POP3/IMAP are open; remove 465, 587, 993, 995 if mail clients connect via VPN only)
        25, 465, 587, 993, 995,

        # VPN (change 1194 to your custom OpenVPN port if modified)
        1194,

        # Custom SSH port (so your own connections are never treated as probes)
        $custom_ssh_port
    );

    if (
        $globlogs{IPTABLES_LOG}{$lgfile}
        and index($line, 'Blocked*') != -1
        and index($line, ' SYN ') != -1
        and $line =~ /Firewall:\s+\*(?:TCP_IN|TCP6IN) Blocked\*.*?SRC=([0-9a-fA-F:\.]+).*?DPT=(\d+)\b/
    ) {
        my ($ip, $port) = ($1, $2);

        return 0 if $ignore{$port};

        # Skip ports already handled by dedicated single-hit rules above
        return 0 if (
            $port == $closed_ssh_port
            || $port == $webmin_port
            || $port == $usermin_port
        );

        return ( "Repeated blocked TCP port probes detected", $ip, "port_probe", "5", "0", "1" );
    }
}

return 0 if $globlogs{IPTABLES_LOG}{$lgfile}; # Stop here if the log was kern.log (saves CPU)

###############################################################################
# 🟩 CSF/LFD Custom Regex: Block Apache bad bots (WordPress scanners & FPM probes)
###############################################################################
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if (index($_,"AH01071: Got error \x27Primary script unknown\x27")!=-1 || index($_,"AH01797: client denied")!=-1 || index($_,"AH01630: client denied")!=-1 || index($_,"AH10244: invalid URI path")!=-1 || index($_,"AH01276: Cannot serve directory")!=-1 || (index($_,"AH02032: Hostname ")!=-1 && index($_,"no compatible SSL setup")!=-1)) && /\[[^\]]+\]\s+\[[^\]]+\]\s+\[pid \d+[^\]]*\]\s+\[(?:client|remote) ([^\]]+):\d+\]/' /var/log/apache2/error.log /var/log/virtualmin/*_error_log
#
###############################################################################

if (
    $globlogs{HTACCESS_LOG}{$lgfile}
    or $globlogs{CUSTOM1_LOG}{$lgfile}
    or $globlogs{CUSTOM2_LOG}{$lgfile}
    or $globlogs{CUSTOM3_LOG}{$lgfile}
    or $globlogs{CUSTOM4_LOG}{$lgfile}
    or $globlogs{CUSTOM5_LOG}{$lgfile}
) {
    if (
        (
            index($line, "AH01071: Got error 'Primary script unknown'") != -1      # PHP-FPM unknown script
#           or index($line, 'AH01071: Got error') != -1                            # Commented out to avoid blocking legitimate WordPress/OpenCart users
            or index($line, 'AH01797: client denied') != -1                        # access_compat deny
            or index($line, 'AH01630: client denied') != -1                        # authz_core deny
            or index($line, 'AH10244: invalid URI path') != -1                     # cgi-bin probe
            or index($line, 'AH01276: Cannot serve directory') != -1               # directory listing forbidden
            or (index($line, 'AH02032: Hostname ') != -1 and index($line, 'no compatible SSL setup') != -1) # SSL/SNI mismatch
#           or index($line, 'AH02042: rejecting client initiated renegotiation') != -1 # TLS renegotiation probe (harmless, may block legitimate scanners like ssllabs.com / qualys.com)
        )
        and $line =~ /\[[^\]]+\]\s+\[[^\]]+\]\s+\[pid \d+[^\]]*\]\s+\[(?:client|remote) ([^\]]+):\d+\]/
#       and $line =~ /\[(?:client|remote) (.+?):([0-9]{1,5})\]/ # Alternative regex with separate port capture (optional)
    ) {
        return ("Apache bad bot", $1, "apache_bad_bot", "2", "80,443", "1");
    }

    return 0; # Stop here if the logs were Apache/Virtualmin error logs (saves CPU)
}

###############################################################################
# 🟩 CSF/LFD Custom Regex: Failed SASL login (SMTP AUTH failures)
###############################################################################
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if index($_,"authentication failed")!=-1 && index($_,"SASL")!=-1 && /postfix\/(?:smtp|smtps|submission)\/smtpd\[\d+\]:.*?\[([^\]\s]+)\].*?SASL.*?authentication failed/i' /var/log/mail.log
#
###############################################################################

if (
    (
        $globlogs{SMTPAUTH_LOG}{$lgfile} or   # /var/log/auth.log
        $globlogs{POP3D_LOG}{$lgfile} or      # /var/log/mail.log
        $globlogs{IMAPD_LOG}{$lgfile}         # /var/log/mail.log
    )
    and index($line, 'authentication failed') != -1
    and index($line, 'SASL') != -1
    and $line =~ /postfix\/(?:smtp|smtps|submission)\/smtpd\[\d+\]:.*?\[([^\]\s]+)\].*?SASL.*?authentication failed/i
) {
    return ("Failed SASL login from", $1, "mysaslmatch", "3", "25,465,587,993,995", "1");
}

###############################################################################
# 🟩 Postfix rate-limit detector
###############################################################################
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if index($_,"Connection rate limit exceeded")!=-1 && /from .*?\[([\d.:a-fA-F]+)\]/' /var/log/mail.log
#
###############################################################################

{
    my %exceptions = (
    #   '11.11.11.11'         => 1, # Exception list (IPv4)
    #   'aaaa:bbbb:aaaa:bbbb' => 1, # Exception list (IPv6)
    );

    if (
        (
            $globlogs{POP3D_LOG}{$lgfile} or
            $globlogs{IMAPD_LOG}{$lgfile}
        )
        and index($line, 'Connection rate limit exceeded') != -1
        and $line =~ /from .*?\[([\d.:a-fA-F]+)\]/ # IPv4 or IPv6
    ) {
        my $ip = $1;

        # Bypass if IP is in the exception list
        return 0 if exists $exceptions{$ip};

        return ("Postfix rate-limit abuse", $ip, "postfix_rate_limit", "3", "25,465,587", "1");
    }
}

###############################################################################
# 🟩 Dovecot AUTH brute-force detector (pam_unix)
###############################################################################
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if index($_,"pam_unix(dovecot:auth):")!=-1 && /pam_unix\(dovecot:auth\): (?:authentication failure|check pass; user unknown).*?rhost=([0-9a-fA-F:\.]+)/' /var/log/auth.log
#
###############################################################################

if (
    $globlogs{SMTPAUTH_LOG}{$lgfile}
    and index($line, 'pam_unix(dovecot:auth):') != -1
    and $line =~ /pam_unix\(dovecot:auth\): (?:authentication failure|check pass; user unknown).*?rhost=([0-9a-fA-F:\.]+)/
) {
    return ("Dovecot AUTH brute-force", $1, "dovecot_auth_bruteforce", "2", "993,995,110,143", "1");
}

###############################################################################
# 🟩 Postfix SMTPS abuse (HTTP GET, invalid TLS SNI)
###############################################################################
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if index($_,"postfix/")!=-1 && (index($_,"non-SMTP command from ")!=-1 || index($_,"TLS SNI from ")!=-1) && (/non-SMTP command from .*?\[([^\]\s]+)\]/i || /TLS SNI from .*?\[([^\]\s]+)\].*?invalid/i)' /var/log/mail.log
#
###############################################################################

if (
    (
        $globlogs{SMTPAUTH_LOG}{$lgfile} or
        $globlogs{POP3D_LOG}{$lgfile} or
        $globlogs{IMAPD_LOG}{$lgfile}
    )
    and index($line, 'postfix/') != -1
    and (index($line, 'non-SMTP command from ') != -1 or index($line, 'TLS SNI from ') != -1)
    and (
        $line =~ /non-SMTP command from .*?\[([^\]\s]+)\]/i
        or $line =~ /TLS SNI from .*?\[([^\]\s]+)\].*?invalid/i
    )
) {
    return ("Postfix TLS/SMTP abuse", $1, "postfix_tls_abuse", "1", "25,465,587", "1");
}

return 0 if ($globlogs{SMTPAUTH_LOG}{$lgfile} or $globlogs{POP3D_LOG}{$lgfile} or $globlogs{IMAPD_LOG}{$lgfile}); # Stop here if the logs were auth.log or mail.log (saves CPU)

###############################################################################
# 🟩 BIND Cache Query / Open Resolver Scan
# ✔ Check syntax:
# perl -I/usr/local/csf/lib -c /usr/local/csf/bin/regex.custom.pm
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if index($_," denied")!=-1 && index($_,"query (cache) ")!=-1 && index($_,"telemetry.sury.org")==-1 && /client @\S+ (\S+)#\d+/' /var/log/named/bind.log
###############################################################################

if (
    $lgfile eq $config{BIND_LOG}
    and index($line, ' denied') != -1
    and index($line, 'query (cache) ') != -1
    and index($line, 'telemetry.sury.org') == -1
    and $line =~ /client @\S+ (\S+)#\d+/
) {
    return ("BIND Cache Query denied for", $1, "bindcache", "2", "53", "1");
}

###############################################################################
# 🟩 BIND AXFR zone transfer
###############################################################################
# ✔ Check syntax:
# perl -I/usr/local/csf/lib -c /usr/local/csf/bin/regex.custom.pm
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if index($_," denied")!=-1 && index($_,"zone transfer ")!=-1 && index($_,"/AXFR/IN\x27 denied")!=-1 && /client @\S+ (\S+)#\d+/' /var/log/named/bind.log
###############################################################################

if (
    $lgfile eq $config{BIND_LOG}
    and index($line, ' denied') != -1
    and index($line, 'zone transfer ') != -1
    and index($line, "/AXFR/IN' denied") != -1
    and $line =~ /client @\S+ (\S+)#\d+/
) {
    return ("BIND AXFR zone transfer denied for", $1, "bindaxfr", "2", "53", "1");
}

###############################################################################

    return 0;
}

1;


