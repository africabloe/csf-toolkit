#!/usr/bin/perl
###############################################################################
# Copyright 2006-2023, Way to the Web Limited
# URL: http://www.configserver.com
# Email: sales@waytotheweb.com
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
# sudo perl -ne 'print "$1\t$_" if /Firewall:\s+\*(?:TCP_IN|TCP6IN) Blocked\*.*SRC=([0-9a-fA-F\:\.]+).*DPT=22\b.*SYN/' /var/log/kern.log
###############################################################################

my $closed_ssh_port = 22; # Change if monitoring a different closed/restricted SSH port

if (
    $globlogs{IPTABLES_LOG}{$lgfile}
    and
    $line =~ /Firewall:\s+\*(?:TCP_IN|TCP6IN) Blocked\*.*SRC=([0-9a-fA-F\:\.]+).*DPT=$closed_ssh_port\b.*SYN/
) {
    my $ip = $1;
    return ( "Hidden SSH probing detected", $ip, "hidden_ssh_probe", "1", "0", "1" );
}

###############################################################################
# 🟩 Webmin / Usermin probing (monitors closed/restricted admin panel ports)
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if /Firewall:\s+\*(?:TCP_IN|TCP6IN) Blocked\*.*SRC=([0-9a-fA-F\:\.]+).*DPT=(10000|20000)\b.*SYN/' /var/log/kern.log
###############################################################################

my $webmin_port  = 10000; # Default Webmin port (change to your custom/restricted port)
my $usermin_port = 20000; # Default Usermin port (change to your custom/restricted port)

if (
    $globlogs{IPTABLES_LOG}{$lgfile}
    and
    $line =~ /Firewall:\s+\*(?:TCP_IN|TCP6IN) Blocked\*.*SRC=([0-9a-fA-F\:\.]+).*DPT=($webmin_port|$usermin_port)\b.*SYN/
) {
    my $ip = $1;
    return ( "Admin panel probing detected", $ip, "admin_probe", "1", "0", "1" );
}

###############################################################################
# 🟩 MASSCAN/ZMAP IPv6 detector
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if /Firewall:\s+\*TCP6IN Blocked\*.*SRC=([0-9a-fA-F:]+).*RES=0x00.*SYN.*URGP=0/i' /var/log/kern.log
###############################################################################

if (
    $globlogs{IPTABLES_LOG}{$lgfile}
    and $line =~ /Firewall:\s+\*TCP6IN Blocked\*.*SRC=([0-9a-fA-F:]+).*RES=0x00.*SYN.*URGP=0/i
#   and $line =~ /Firewall:\s+\*TCP6IN Blocked\*.*SRC=([0-9a-fA-F:]+).*LEN=60 .*WINDOW=(?:1024|65535).*RES=0x00.*SYN.*URGP=0/i  # Stricter fingerprint (less prone to false positives)
) {
    return ( "IPv6 masscan-style scan detected", $1, "masscan_ipv6_detect", "3", "0", "1" );
}

###############################################################################
# 🟩 ZMAP IPv4 detector
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if /SRC=([0-9]{1,3}(?:\.[0-9]{1,3}){3}).*LEN=40 .*WINDOW=65535.*RES=0x00.*SYN.*URGP=0/i' /var/log/kern.log
###############################################################################

if (
    $globlogs{IPTABLES_LOG}{$lgfile}
    and $line =~ /SRC=([0-9]{1,3}(?:\.[0-9]{1,3}){3}).*LEN=40 .*WINDOW=65535.*RES=0x00.*SYN.*URGP=0/i
) {
    return ( "ZMAP scan detected", $1, "zmap_detect", "1", "0", "1" );
}

###############################################################################
# 🟩 MASSCAN IPv4 detector
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if /SRC=([0-9]{1,3}(?:\.[0-9]{1,3}){3}).*LEN=40 .*WINDOW=1024.*RES=0x00.*SYN.*URGP=0/i' /var/log/kern.log
###############################################################################

if (
    $globlogs{IPTABLES_LOG}{$lgfile}
    and $line =~ /SRC=([0-9]{1,3}(?:\.[0-9]{1,3}){3}).*LEN=40 .*WINDOW=1024.*RES=0x00.*SYN.*URGP=0/i
) {
    return ( "MASSCAN scan detected", $1, "masscan_detect", "1", "0", "1" );
}

###############################################################################
# 🟩 Generic blocked TCP probes
# ✔ One-liner for debugging:
# sudo perl -ne 'my %ig = map { $_ => 1 } (53,80,443,25,465,587,993,995,1194,2222,22,10000,20000); if (/Firewall:\s+\*(?:TCP_IN|TCP6IN) Blocked\*.*SRC=([0-9a-fA-F\:\.]+).*DPT=(\d+).*SYN/ && !$ig{$2}) { print "$1 (DPT=$2)\t$_"; }' /var/log/kern.log
###############################################################################

my $custom_ssh_port = 2222; # Change to your real custom SSH port so you don't lock yourself out

if (
    $globlogs{IPTABLES_LOG}{$lgfile}
    and
    $line =~ /Firewall:\s+\*(?:TCP_IN|TCP6IN) Blocked\*.*SRC=([0-9a-fA-F\:\.]+).*DPT=(\d+).*SYN/
) {

    my $ip   = $1;
    my $port = $2;

    my %ignore = map { $_ => 1 } (

        # DNS / Web (add 853 if DoT is open)
        53, 80, 443,

        # Mail (add 110, 143 if plain POP3/IMAP are open)
        25, 465, 587, 993, 995,

        # VPN (change 1194 to your custom OpenVPN port if modified)
        1194,

        # Custom SSH port (so your own connections are never treated as probes)
        $custom_ssh_port
    );

    return 0 if $ignore{$port};

    # Skip ports already handled by dedicated single-hit rules above
    return 0 if (
        $port == $closed_ssh_port
        || $port == $webmin_port
        || $port == $usermin_port
    );

    return ( "Repeated blocked TCP port probes detected", $ip, "port_probe", "5", "0", "1" );
}

return 0 if $globlogs{IPTABLES_LOG}{$lgfile}; # Stop here if the log was kern.log (saves CPU)

###############################################################################
# 🟩 CSF/LFD Custom Regex: Block Apache bad bots (WordPress scanners & FPM probes)
###############################################################################
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if /\[[^\]]+\]\s+\[[^\]]+\]\s+\[pid \d+[^\]]*\]\s+\[(?:client|remote) ([^\]]+):\d+\]/' /var/log/apache2/error.log
# (or for virtualhosts)
# sudo perl -ne 'print "$1\t$_" if /\[[^\]]+\]\s+\[[^\]]+\]\s+\[pid \d+[^\]]*\]\s+\[(?:client|remote) ([^\]]+):\d+\]/' /var/log/virtualmin/*_error_log
#
###############################################################################

if (
    (
        $globlogs{HTACCESS_LOG}{$lgfile} or
        $globlogs{CUSTOM1_LOG}{$lgfile} or
        $globlogs{CUSTOM2_LOG}{$lgfile} or
        $globlogs{CUSTOM3_LOG}{$lgfile} or
        $globlogs{CUSTOM4_LOG}{$lgfile} or
        $globlogs{CUSTOM5_LOG}{$lgfile}
    )
    and (
        $line =~ /AH01071: Got error 'Primary script unknown'/i		# PHP-FPM unknown script
#		$line =~ /AH01071: Got error/i # Commented out to avoid blocking legitimate WordPress/OpenCart users
        or $line =~ /AH01797: client denied/i		# access_compat deny
        or $line =~ /AH01630: client denied/i 		# authz_core deny
        or $line =~ /AH10244: invalid URI path/i	# cgi-bin probe
        or $line =~ /AH01276: Cannot serve directory/i 	# directory listing forbidden
        or $line =~ /AH02032: Hostname .* no compatible SSL setup/i		# SSL/SNI mismatch
#		or $line =~ /AH02042: rejecting client initiated renegotiation/i # TLS renegotiation probe (harmless, may block legitimate scanners like ssllabs.com / qualys.com)
    )
    and ($line =~ /\[[^\]]+\]\s+\[[^\]]+\]\s+\[pid \d+[^\]]*\]\s+\[(?:client|remote) ([^\]]+):\d+\]/)
#   and ($line =~ /\[(?:client|remote) (.+?):([0-9]{1,5})\]/) # Alternative regex with separate port capture (optional)
) {
    return ("Apache bad bot", $1, "apache_bad_bot", "2", "80,443", "1");
}
    
return 0 if ($globlogs{HTACCESS_LOG}{$lgfile} or $globlogs{CUSTOM1_LOG}{$lgfile} or $globlogs{CUSTOM2_LOG}{$lgfile} or $globlogs{CUSTOM3_LOG}{$lgfile} or $globlogs{CUSTOM4_LOG}{$lgfile} or $globlogs{CUSTOM5_LOG}{$lgfile}); # Stop here if the logs were Apache/Virtualmin error logs (saves CPU)

###############################################################################
# 🟩 CSF/LFD Custom Regex: Failed SASL login (SMTP AUTH failures)
###############################################################################
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if /postfix\/(?:smtp|smtps|submission)\/smtpd\[\d+\]:.*?\[([^\]\s]+)\].*SASL.*authentication failed/i' /var/log/mail.log
#
###############################################################################

if (
    (
        $globlogs{SMTPAUTH_LOG}{$lgfile} or   # /var/log/auth.log
        $globlogs{POP3D_LOG}{$lgfile} or      # /var/log/mail.log
        $globlogs{IMAPD_LOG}{$lgfile}         # /var/log/mail.log
    )
    and ($line =~ /postfix\/(?:smtp|smtps|submission)\/smtpd\[\d+\]:.*?\[([^\]\s]+)\].*SASL.*authentication failed/i)
) {
    return ("Failed SASL login from", $1, "mysaslmatch", "3", "25,465,587,993,995", "1");
}

###############################################################################
# 🟩 Postfix rate-limit detector
###############################################################################
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if /Connection rate limit exceeded/i && /from .*?\[([\d.:a-fA-F]+)\]/' /var/log/mail.log
#
###############################################################################

my %exceptions = (
#    '11.11.11.11'          => 1, # Exception list (IPv4)
#    'aaaa:bbbb:aaaa:bbbb'  => 1, # Exception list (IPv6)
);

if (
    (
        $globlogs{POP3D_LOG}{$lgfile} or
        $globlogs{IMAPD_LOG}{$lgfile}
    )
    and $line =~ /Connection rate limit exceeded/i
    and $line =~ /from .*?\[([\d.:a-fA-F]+)\]/   # IPv4 or IPv6
) {
    my $ip = $1;

    # Bypass if IP is in the exception list
    if (exists $exceptions{$ip}) {
        return 0;  # Ignore rate-limit for this IP
    }

    return ("Postfix rate-limit abuse", $ip, "postfix_rate_limit", "3", "25,465,587", "1");
}

###############################################################################
# 🟩 Dovecot AUTH brute-force detector (pam_unix)
###############################################################################
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$2\t$_" if /pam_unix\(dovecot:auth\): (authentication failure|check pass; user unknown).*rhost=([0-9a-fA-F\:\.]+)/i' /var/log/auth.log
#
###############################################################################

if (
    $globlogs{SMTPAUTH_LOG}{$lgfile}
    and $line =~ /pam_unix\(dovecot:auth\): (authentication failure|check pass; user unknown).*rhost=([0-9a-fA-F\:\.]+)/i
) {
    return ("Dovecot AUTH brute-force", $2, "dovecot_auth_bruteforce", "2", "993,995,110,143", "1");
}

###############################################################################
# 🟩 Postfix SMTPS abuse (HTTP GET, invalid TLS SNI)
###############################################################################
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if /non-SMTP command from .*?\[([^\]\s]+)\]/i or /TLS SNI from .*?\[([^\]\s]+)\].*invalid/i' /var/log/mail.log
#
###############################################################################

if (
    (
        $globlogs{SMTPAUTH_LOG}{$lgfile} or
        $globlogs{POP3D_LOG}{$lgfile} or
        $globlogs{IMAPD_LOG}{$lgfile}
    )
    and (
        $line =~ /non-SMTP command from .*?\[([^\]\s]+)\]/i
        or $line =~ /TLS SNI from .*?\[([^\]\s]+)\].*invalid/i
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
# sudo perl -ne 'print "$1\t$_" if /client @\S+ (\S+)#\d+.*query \(cache\) \x27(?!.*telemetry\.sury\.org).*\x27 denied/' /var/log/named/bind.log
###############################################################################

if (($lgfile eq $config{BIND_LOG}) and ($line =~ /client @\S+ (\S+)#\d+.*query \(cache\) '(?!.*telemetry\.sury\.org).*' denied/)) {
    return ("BIND Cache Query denied for", $1, "bindcache", "2", "53", "1");
}

###############################################################################
# 🟩 BIND AXFR zone transfer
###############################################################################
# ✔ Check syntax:
# perl -I/usr/local/csf/lib -c /usr/local/csf/bin/regex.custom.pm
# ✔ One-liner for debugging:
# sudo perl -ne 'print "$1\t$_" if /client @\S+ (\S+)#\d+.*zone transfer \x27.*\/AXFR\/IN\x27 denied/' /var/log/named/bind.log
###############################################################################

if (($lgfile eq $config{BIND_LOG}) and ($line =~ /client @\S+ (\S+)#\d+.*zone transfer '.*\/AXFR\/IN' denied/)) {
    return ("BIND AXFR zone transfer denied for", $1, "bindaxfr", "2", "53", "1");
}


###############################################################################

    return 0;
}

1;


