#!/usr/bin/perl
###############################################################################
# Copyright 2006-2023, Way to the Web Limited
# URL: http://www.configserver.com
# Email: sales@waytotheweb.com
###############################################################################
# Custom Rules & Single-Pass Engine:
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
# 🟥 IPTABLES_LOG (/var/log/kern.log) — Single-Pass Optimized Engine
# 🟩 Hidden SSH probing (port 22)
# 🟩 Webmin / Usermin probing (ports 10000, 20000)
# 🟩 Honeypot port probing
# 🟩 MASSCAN / ZMAP IPv6 detector
# 🟩 ZMAP IPv4 detector
# 🟩 MASSCAN IPv4 detector
# 🟩 Generic blocked TCP probes
#
# ✔ Live test (prints [tag], IP, and full log line using active regex.custom.pm):
# sudo perl -I/usr/local/csf/lib -e 'our %globlogs=(IPTABLES_LOG=>{"/var/log/kern.log"=>1}); require "/usr/local/csf/bin/regex.custom.pm"; open my $f,"<","/var/log/kern.log" or die $!; while(my $l=<$f>){ my @r=custom_line($l,"/var/log/kern.log"); print "[$r[2]]\t$r[1]\t$l" if @r>1; }'
# ✔ Summary stats with log date range:
# sudo perl -I/usr/local/csf/lib -e 'our %globlogs=(IPTABLES_LOG=>{"/var/log/kern.log"=>1}); require "/usr/local/csf/bin/regex.custom.pm"; open my $f,"<","/var/log/kern.log" or die $!; while(<$f>){ $first ||= $1 if /^(\w+\s+\d+\s+\S+)/; $last = $1 if /^(\w+\s+\d+\s+\S+)/; my @r=custom_line($_,"/var/log/kern.log"); $c{$r[2]}++ if @r>1; } print "Period: $first -> $last\n"; printf "%6d  %s\n",$c{$_},$_ for sort{$c{$b}<=>$c{$a}} keys %c;'
###############################################################################

{
    # Built once at lfd startup (O(1) memory lookup)
    my %ignore_ports = map { $_ => 1 } (
        25, 53, 80, 443, 465, 587, 993, 995, # DNS / Web / Mail (remove 465,587,993,995 if mail clients connect via VPN only; add 853 if DoT is open)
        1194,                                # OpenVPN (update if customized)
        2222,                                # Custom SSH port (update to your real SSH port)
        10000, 20000                         # Remove 10000/20000 from here ONLY if Webmin/Usermin ports are closed/IP-restricted
    );

    my %honeypot_ports = map { $_ => 1 } (
        21, 23, 1433, 2078, 2082, 2083, 2086, 2087, 2096,
        3000, 3389, 5173, 5174, 8000, 8080, 8083, 8090, 8443, 8888
    );

    if ($globlogs{IPTABLES_LOG}{$lgfile}) {

        if (
            index($line, 'Blocked*') != -1
            and index($line, ' SYN ') != -1
            and $line =~ /Firewall:\s+\*(TCP_IN|TCP6IN) Blocked\*.*?SRC=([0-9a-fA-F:\.]+).*?DPT=(\d+)\b/
        ) {
            my ($proto, $ip, $port) = ($1, $2, $3);

            # STEP 1: Whitelist legitimate & custom service ports
            return 0 if $ignore_ports{$port};

            # STEP 2: Single-hit traps (SSH / Admin / Honeypot)
            return ( "Hidden SSH probing detected", $ip, "hidden_ssh_probe", "1", "0", "1" )
                if $port == 22;

            return ( "Admin panel probing detected", $ip, "admin_probe", "1", "0", "1" )
                if $port == 10000 || $port == 20000;

            return ( "Honeypot port probing detected", $ip, "honeypot_probe", "1", "0", "1" )
                if $honeypot_ports{$port};

            # STEP 3: Stateless Scanners (ZMAP / MASSCAN)
            if ($proto eq 'TCP_IN' && index($line, 'LEN=40 ') != -1 && index($line, 'RES=0x00 SYN URGP=0') != -1) {
                return ( "ZMAP scan detected", $ip, "zmap_detect", "1", "0", "1" )
                    if index($line, 'WINDOW=65535 ') != -1;

                return ( "MASSCAN scan detected", $ip, "masscan_detect", "1", "0", "1" )
                    if index($line, 'WINDOW=1024 ') != -1;
            }


            if ($proto eq 'TCP6IN' && index($line, 'FLOWLBL=0 ') != -1 && index($line, 'RES=0x00 SYN URGP=0') != -1) {
                return ( "IPv6 masscan-style scan detected", $ip, "masscan_ipv6_detect", "1", "0", "1" )
                    if (index($line, 'LEN=64 ') != -1 && index($line, 'WINDOW=8192 ') != -1)
                    || (index($line, 'LEN=80 ') != -1 && index($line, 'WINDOW=65535 ') != -1)
                    || (index($line, 'LEN=60 ') != -1 && (index($line, 'WINDOW=1024 ') != -1 || index($line, 'WINDOW=65535 ') != -1));
            }

            # STEP 4: Generic blocked TCP probes (all remaining closed ports)
            return ( "Repeated blocked TCP port probes detected", $ip, "port_probe", "5", "0", "1" );
        }

        return 0; # Early exit for kern.log (prevents running Web/Mail/DNS rules on firewall logs)
    }
}

###############################################################################
# 🟥 HTACCESS_LOG + CUSTOM*_LOG (/var/log/apache2/error.log & /var/log/virtualmin/*_error_log)
# 🟩 Block Apache bad bots (WordPress/CMS scanners & PHP-FPM probes)
#
# ✔ Live test (prints [tag], IP, and full log line using active regex.custom.pm):
# sudo perl -I/usr/local/csf/lib -e 'our %globlogs=(HTACCESS_LOG=>{"/var/log/apache2/error.log"=>1}); require "/usr/local/csf/bin/regex.custom.pm"; for my $f ("/var/log/apache2/error.log", glob("/var/log/virtualmin/*_error_log")){ open my $fh,"<",$f or next; while(<$fh>){ my @r=custom_line($_,"/var/log/apache2/error.log"); print "[$r[2]]\t$r[1]\t$_" if @r>1; } }'
# ✔ Summary stats with log date range:
# sudo perl -I/usr/local/csf/lib -e 'our %globlogs=(HTACCESS_LOG=>{"/var/log/apache2/error.log"=>1}); require "/usr/local/csf/bin/regex.custom.pm"; for my $f ("/var/log/apache2/error.log", glob("/var/log/virtualmin/*_error_log")){ open my $fh,"<",$f or next; while(<$fh>){ $first ||= $1 if /^\[([^\]]+)\]/; $last = $1 if /^\[([^\]]+)\]/; my @r=custom_line($_,"/var/log/apache2/error.log"); $c{$r[2]}++ if @r>1; } } print "Period: $first -> $last\n"; printf "%6d  %s\n",$c{$_},$_ for sort{$c{$b}<=>$c{$a}} keys %c;'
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
#           or index($line, 'AH01071: Got error') != -1                            # Disabled to avoid blocking legitimate WordPress/OpenCart users
            or index($line, 'AH01797: client denied') != -1                        # access_compat deny
            or index($line, 'AH01630: client denied') != -1                        # authz_core deny
            or index($line, 'AH10244: invalid URI path') != -1                     # cgi-bin probe
            or index($line, 'AH01276: Cannot serve directory') != -1               # directory listing forbidden
            or (index($line, 'AH02032: Hostname ') != -1 and index($line, 'no compatible SSL setup') != -1) # SSL/SNI mismatch
#           or index($line, 'AH02042: rejecting client initiated renegotiation') != -1 # TLS renegotiation probe (may block legitimate scanners like SSL Labs / Qualys)
        )
        and $line =~ /\[[^\]]+\]\s+\[[^\]]+\]\s+\[pid \d+[^\]]*\]\s+\[(?:client|remote) ([^\]]+):\d+\]/
#       and $line =~ /\[(?:client|remote) (.+?):([0-9]{1,5})\]/ # Alternative regex with separate port capture (optional)
    ) {
        return ("Apache bad bot", $1, "apache_bad_bot", "2", "80,443", "1");
    }

    return 0; # Early exit for Apache/Virtualmin error logs (prevents running Mail/DNS rules on web logs)
}

###############################################################################
# 🟥 SMTPAUTH_LOG + POP3D_LOG + IMAPD_LOG (/var/log/auth.log & /var/log/mail.log)
# 🟩 Failed SASL login (SMTP AUTH failures)
# 🟩 Postfix rate-limit detector
# 🟩 Dovecot AUTH brute-force detector (pam_unix)
# 🟩 Postfix SMTPS abuse (HTTP GET, invalid TLS SNI)
#
# ✔ Live test (prints [tag], IP, and full log line using active regex.custom.pm):
# sudo perl -I/usr/local/csf/lib -e 'our %globlogs=(POP3D_LOG=>{"/var/log/mail.log"=>1},SMTPAUTH_LOG=>{"/var/log/auth.log"=>1}); require "/usr/local/csf/bin/regex.custom.pm"; for my $f ("/var/log/mail.log","/var/log/auth.log"){ open my $fh,"<",$f or next; while(my $l=<$fh>){ my @r=custom_line($l,$f); print "[$r[2]]\t$r[1]\t$l" if @r>1; } }'
# ✔ Summary stats with log date range:
# sudo perl -I/usr/local/csf/lib -e 'our %globlogs=(POP3D_LOG=>{"/var/log/mail.log"=>1},SMTPAUTH_LOG=>{"/var/log/auth.log"=>1}); require "/usr/local/csf/bin/regex.custom.pm"; for my $f ("/var/log/mail.log","/var/log/auth.log"){ open my $fh,"<",$f or next; while(<$fh>){ $first ||= $1 if /^(\w+\s+\d+\s+\S+)/; $last = $1 if /^(\w+\s+\d+\s+\S+)/; my @r=custom_line($_,$f); $c{$r[2]}++ if @r>1; } } print "Period: $first -> $last\n"; printf "%6d  %s\n",$c{$_},$_ for sort{$c{$b}<=>$c{$a}} keys %c;'
###############################################################################
{
    # Built once at lfd startup (O(1) memory lookup)
    my %postfix_exceptions = (
    #   '11.11.11.11'         => 1, # Whitelist IPv4
    #   'aaaa:bbbb:aaaa:bbbb' => 1, # Whitelist IPv6
    );

    if (
        $globlogs{SMTPAUTH_LOG}{$lgfile}    # /var/log/auth.log
        or $globlogs{POP3D_LOG}{$lgfile}    # /var/log/mail.log
        or $globlogs{IMAPD_LOG}{$lgfile}    # /var/log/mail.log
    ) {

        # 1. Failed SASL login (SMTP AUTH failures)
        if (
            index($line, 'authentication failed') != -1
            and index($line, 'SASL') != -1
            and $line =~ /postfix\/(?:smtp|smtps|submission)\/smtpd\[\d+\]:.*?\[([^\]\s]+)\].*?SASL.*?authentication failed/i
        ) {
            return ("Failed SASL login from", $1, "mysaslmatch", "3", "25,465,587,993,995", "1");
        }

        # 2. Postfix rate-limit detector
        if (
            index($line, 'Connection rate limit exceeded') != -1
            and $line =~ /from .*?\[([\d.:a-fA-F]+)\]/
        ) {
            my $ip = $1;
            return 0 if exists $postfix_exceptions{$ip};
            return ("Postfix rate-limit abuse", $ip, "postfix_rate_limit", "3", "25,465,587", "1");
        }

        # 3. Dovecot AUTH brute-force detector (pam_unix)
        if (
            index($line, 'pam_unix(dovecot:auth):') != -1
            and $line =~ /pam_unix\(dovecot:auth\): (?:authentication failure|check pass; user unknown).*?rhost=([0-9a-fA-F:\.]+)/
        ) {
            return ("Dovecot AUTH brute-force", $1, "dovecot_auth_bruteforce", "2", "993,995,110,143", "1");
        }

        # 4. Postfix SMTPS abuse (HTTP GET, invalid TLS SNI — guarded by postfix/ to ignore sudo logs in auth.log)
        if (
            index($line, 'postfix/') != -1
            and (index($line, 'non-SMTP command from ') != -1 or index($line, 'TLS SNI from ') != -1)
            and (
                $line =~ /non-SMTP command from .*?\[([^\]\s]+)\]/i
                or $line =~ /TLS SNI from .*?\[([^\]\s]+)\].*?invalid/i
            )
        ) {
            return ("Postfix TLS/SMTP abuse", $1, "postfix_tls_abuse", "1", "25,465,587", "1");
        }

        return 0; # Early exit for auth.log / mail.log
    }
}

###############################################################################
# 🟥 BIND_LOG (/var/log/named/bind.log)
# 🟩 BIND Cache Query / Open Resolver Scan (excludes telemetry.sury.org)
# 🟩 BIND AXFR zone transfer
#
# ✔ Live test (prints [tag], IP, and full log line using active regex.custom.pm):
# sudo perl -I/usr/local/csf/lib -e 'our %config=(BIND_LOG=>"/var/log/named/bind.log"); require "/usr/local/csf/bin/regex.custom.pm"; open my $f,"<","/var/log/named/bind.log" or die $!; while(my $l=<$f>){ my @r=custom_line($l,"/var/log/named/bind.log"); print "[$r[2]]\t$r[1]\t$l" if @r>1; }'
# ✔ Summary stats with log date range:
# sudo perl -I/usr/local/csf/lib -e 'our %config=(BIND_LOG=>"/var/log/named/bind.log"); require "/usr/local/csf/bin/regex.custom.pm"; open my $f,"<","/var/log/named/bind.log" or die $!; while(<$f>){ $first ||= $1 if /^(\S+\s+\S+)/; $last = $1 if /^(\S+\s+\S+)/; my @r=custom_line($_,"/var/log/named/bind.log"); $c{$r[2]}++ if @r>1; } print "Period: $first -> $last\n"; printf "%6d  %s\n",$c{$_},$_ for sort{$c{$b}<=>$c{$a}} keys %c;'
###############################################################################

if ($lgfile eq $config{BIND_LOG}) {

    if (
        index($line, ' denied') != -1
        and $line =~ /client @\S+ (\S+)#\d+/
    ) {
        my $ip = $1;

        # 1. BIND Cache Query / Open Resolver Scan (excludes telemetry.sury.org)
        if (
            index($line, 'query (cache) ') != -1
            and index($line, 'telemetry.sury.org') == -1
        ) {
            return ("BIND Cache Query denied for", $ip, "bindcache", "2", "53", "1");
        }

        # 2. BIND AXFR zone transfer
        if (
            index($line, 'zone transfer ') != -1
            and index($line, "/AXFR/IN' denied") != -1
        ) {
            return ("BIND AXFR zone transfer denied for", $ip, "bindaxfr", "2", "53", "1");
        }
    }

    return 0; # Early exit for bind.log
}

###############################################################################
    return 0;
}

1;
