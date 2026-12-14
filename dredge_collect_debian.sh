#!/usr/bin/env bash
# =============================================================================
# Dredge Collection Script — Debian-family Linux Endpoint Security Auditor
#
# Collects security-relevant data from a Debian-family host (Debian, Ubuntu,
# Linux Mint, Raspberry Pi OS, Kali, and other apt/dpkg + systemd systems) and
# writes ONE JSON file for the Dredge Python analyzer (dredge.py).
#
# READ-ONLY. This script only *reads* host state. It makes no configuration
# change: no apt install, no systemctl enable/start/stop, no sysctl -w, no
# useradd/usermod, no file writes except its own output JSON (and, if --quiet
# is not set, progress to stderr). `apt-get -s` is simulate-only.
#
# It is the Debian-family sibling of dredge_collect.ps1 (Windows) and emits the
# SAME envelope plus a common Linux section schema that the analyzer's Linux
# family analyzers consume. Other Linux families (RHEL/Arch/SUSE) get their own
# collector that normalizes into this same schema.
#
# Usage:
#   ./dredge_collect_debian.sh [-o OUTPUT_DIR] [--skip "s1 s2"] [--quiet]
#   (run as root for the fullest data — shadow/sudoers/sshd -T/auditctl; it
#    degrades honestly to non-root with those sections marked skipped.)
# =============================================================================
set -u
umask 077

DREDGE_COLLECTOR_VERSION="1.8.0"

OUTPUT_DIR="."
QUIET=0
SKIP_INPUT=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o|--output) OUTPUT_DIR="$2"; shift 2;;
        --skip)      SKIP_INPUT="$2"; shift 2;;
        -q|--quiet)  QUIET=1; shift;;
        -h|--help)
            grep '^# ' "$0" | sed 's/^# \{0,1\}//'; exit 0;;
        *) echo "Unknown argument: $1" >&2; exit 2;;
    esac
done

log() { [ "$QUIET" -eq 1 ] || printf '%s\n' "$*" >&2; }

is_skipped() {
    # word-boundary match against the space-separated skip list
    case " $SKIP_INPUT " in *" $1 "*) return 0;; *) return 1;; esac
}

START_EPOCH=$(date +%s)
START_ISO=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)
HOSTNAME_S=$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || echo "unknown")
FQDN_S=$(hostname -f 2>/dev/null || echo "$HOSTNAME_S")
IS_ROOT=false; [ "$(id -u 2>/dev/null || echo 1)" = "0" ] && IS_ROOT=true
COLLECTOR_USER="$(id -un 2>/dev/null || echo unknown)@${HOSTNAME_S}"

# -------- JSON helpers --------------------------------------------------------
# js: emit a JSON-escaped string value (with surrounding quotes) for stdin arg.
js() {
    # escapes \ " and control chars; newlines/tabs -> \n \t
    printf '%s' "$1" | awk '
    BEGIN { printf "\"" }
    {
        s=$0
        gsub(/\\/,"\\\\",s)
        gsub(/"/,"\\\"",s)
        gsub(/\t/,"\\t",s)
        gsub(/\r/,"\\r",s)
        printf "%s", (NR>1 ? "\\n" : "") s
    }
    END { printf "\"" }'
}
# jnum: numeric or null (unquoted). Falls back to 0 for non-numeric.
jnum() {
    case "$1" in
        ''|*[!0-9.-]*) printf '0';;
        *) printf '%s' "$1";;
    esac
}
jbool() { if [ "$1" = "true" ] || [ "$1" = "1" ] || [ "$1" = "yes" ]; then printf 'true'; else printf 'false'; fi; }

# Section accumulation. Each section function prints a JSON *value* (object or
# array) to stdout; run_section captures it and records the manifest.
SECTIONS_JSON=""      # accumulates  "key": <value>,
COLLECTED=""
SKIPPED=""
FAILED=""
ERRORS_JSON=""

add_section() {   # add_section <key> <json-value>
    SECTIONS_JSON="${SECTIONS_JSON}  $(js "$1"): $2,
"
}

run_section() {   # run_section <key> <function-name>
    local key="$1" fn="$2" out rc
    if is_skipped "$key"; then
        SKIPPED="${SKIPPED}${key} "
        log "  [skip] $key"
        return
    fi
    out=$("$fn" 2>/dev/null); rc=$?
    if [ $rc -ne 0 ] || [ -z "$out" ]; then
        FAILED="${FAILED}${key} "
        ERRORS_JSON="${ERRORS_JSON}    {\"section\": $(js "$key"), \"error\": $(js "collector returned rc=$rc or empty output")},
"
        add_section "$key" "{\"error\": $(js "section collection failed (rc=$rc)")}"
        log "  [fail] $key"
        return
    fi
    add_section "$key" "$out"
    COLLECTED="${COLLECTED}${key} "
    log "  [ok]   $key"
}

# =============================================================================
# SECTION COLLECTORS  (each prints a JSON value)
# =============================================================================

sec_system_info() {
    local pretty id ver codename kernel arch uptime_s uptime_days virt sb ptype selinux aa ipaddrs
    if [ -r /etc/os-release ]; then
        . /etc/os-release 2>/dev/null
        pretty="${PRETTY_NAME:-}"; id="${ID:-}"; ver="${VERSION_ID:-}"
        codename="${VERSION_CODENAME:-}"
    fi
    kernel=$(uname -r 2>/dev/null)
    arch=$(uname -m 2>/dev/null)
    uptime_s=$(cut -d. -f1 /proc/uptime 2>/dev/null); uptime_s=$(jnum "${uptime_s:-0}")
    uptime_days=$(( uptime_s / 86400 ))
    virt=$(systemd-detect-virt 2>/dev/null || echo "unknown")
    if command -v mokutil >/dev/null 2>&1; then
        if mokutil --sb-state 2>/dev/null | grep -qi enabled; then sb=true; else sb=false; fi
    else sb=null; fi
    # product type heuristic: display-manager or desktop target => workstation
    if systemctl get-default 2>/dev/null | grep -q graphical || \
       systemctl is-enabled display-manager 2>/dev/null | grep -q enabled; then
        ptype="workstation"; else ptype="server"; fi
    aa="none"
    if command -v aa-status >/dev/null 2>&1 && aa-status --enabled 2>/dev/null; then aa="apparmor"; fi
    if command -v getenforce >/dev/null 2>&1; then aa="selinux-$(getenforce 2>/dev/null | tr 'A-Z' 'a-z')"; fi
    # primary non-loopback IPv4 addresses
    ipaddrs=""
    while IFS= read -r a; do
        [ -n "$a" ] && ipaddrs="${ipaddrs}{\"ip_address\": $(js "$a")},"
    done <<EOF
$(ip -o -4 addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1)
EOF
    ipaddrs="[${ipaddrs%,}]"

    printf '{\n'
    printf '    "os_name": %s,\n' "$(js "${pretty:-Linux}")"
    printf '    "os_id": %s,\n' "$(js "${id:-}")"
    printf '    "os_version": %s,\n' "$(js "${ver:-}")"
    printf '    "os_codename": %s,\n' "$(js "${codename:-}")"
    printf '    "os_build": %s,\n' "$(js "${kernel:-}")"
    printf '    "kernel": %s,\n' "$(js "${kernel:-}")"
    printf '    "arch": %s,\n' "$(js "${arch:-}")"
    printf '    "virtualization": %s,\n' "$(js "${virt:-unknown}")"
    printf '    "uptime_days": %s,\n' "$uptime_days"
    printf '    "secure_boot": %s,\n' "${sb}"
    printf '    "os_product_type": %s,\n' "$(js "$ptype")"
    printf '    "mandatory_access_control": %s,\n' "$(js "$aa")"
    printf '    "ip_addresses": %s\n' "$ipaddrs"
    printf '  }'
}

sec_installed_software() {
    command -v dpkg-query >/dev/null 2>&1 || return 1
    local rows=""
    while IFS='	' read -r name ver; do
        [ -n "$name" ] || continue
        rows="${rows}{\"name\": $(js "$name"), \"version\": $(js "$ver"), \"publisher\": \"\", \"install_date\": \"\"},"
    done <<EOF
$(dpkg-query -W -f='${Package}\t${Version}\n' 2>/dev/null | sort)
EOF
    printf '[%s]' "${rows%,}"
}

sec_updates() {
    local sec_n all_n ua rows pkg
    # apt-get -s upgrade is SIMULATE-ONLY (no changes).
    local sim; sim=$(LC_ALL=C apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null)
    all_n=$(printf '%s\n' "$sim" | grep -c '^Inst ')
    sec_n=$(printf '%s\n' "$sim" | grep '^Inst ' | grep -Eci 'security|-security')
    rows=""
    while IFS= read -r pkg; do
        [ -n "$pkg" ] && rows="${rows}$(js "$pkg"),"
    done <<EOF
$(printf '%s\n' "$sim" | grep '^Inst ' | grep -Ei 'security|-security' | sed 's/^Inst //' | awk '{print $1" "$2}')
EOF
    if [ -f /etc/apt/apt.conf.d/20auto-upgrades ] && \
       grep -q 'Unattended-Upgrade *"1"' /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null; then ua=true; else ua=false; fi
    printf '{\n'
    printf '    "security_updates_pending": %s,\n' "$(jnum "$sec_n")"
    printf '    "all_updates_pending": %s,\n' "$(jnum "$all_n")"
    printf '    "unattended_upgrades_enabled": %s,\n' "$ua"
    printf '    "security_packages": [%s]\n' "${rows%,}"
    printf '  }'
}

sec_services() {
    command -v systemctl >/dev/null 2>&1 || return 1
    local rows="" name load active sub enabled
    while IFS= read -r line; do
        name=$(printf '%s' "$line" | awk '{print $1}')
        case "$name" in *.service) ;; *) continue;; esac
        load=$(printf '%s' "$line" | awk '{print $2}')
        active=$(printf '%s' "$line" | awk '{print $3}')
        sub=$(printf '%s' "$line" | awk '{print $4}')
        enabled=$(systemctl is-enabled "$name" 2>/dev/null || echo unknown)
        rows="${rows}{\"name\": $(js "$name"), \"display_name\": \"\", \"status\": $(js "$active"), \"sub\": $(js "$sub"), \"start_type\": $(js "$enabled"), \"start_account\": \"\"},"
    done <<EOF
$(systemctl list-units --type=service --all --no-legend --plain 2>/dev/null)
EOF
    printf '[%s]' "${rows%,}"
}

sec_open_ports() {
    command -v ss >/dev/null 2>&1 || return 1
    local rows="" proto laddr port procname
    # -H omits header on modern ss; parse defensively regardless
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        proto=$(printf '%s' "$line" | awk '{print $1}')
        laddr=$(printf '%s' "$line" | awk '{print $5}')
        port=$(printf '%s' "$laddr" | sed 's/.*://')
        procname=$(printf '%s' "$line" | sed -n 's/.*users:(("\([^"]*\)".*/\1/p')
        case "$port" in ''|*[!0-9]*) continue;; esac
        rows="${rows}{\"port\": $(jnum "$port"), \"protocol\": $(js "$proto"), \"state\": \"LISTEN\", \"address\": $(js "${laddr%:*}"), \"process\": $(js "$procname")},"
    done <<EOF
$(ss -H -tulnp 2>/dev/null || ss -tulnp 2>/dev/null | tail -n +2)
EOF
    printf '[%s]' "${rows%,}"
}

sec_network_config() {
    local manager="unknown" fwd adapters dns gw
    if systemctl is-active NetworkManager >/dev/null 2>&1; then manager="NetworkManager"
    elif systemctl is-active systemd-networkd >/dev/null 2>&1; then manager="systemd-networkd"
    elif [ -f /etc/network/interfaces ]; then manager="ifupdown"; fi
    fwd=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)
    gw=$(ip -o -4 route show default 2>/dev/null | awk '{print $3; exit}')
    adapters=""
    while IFS= read -r iface; do
        [ -n "$iface" ] || continue
        case "$iface" in lo) continue;; esac
        local ipc mac
        ipc=$(ip -o -4 addr show dev "$iface" 2>/dev/null | awk '{print $4}' | head -1)
        mac=$(cat /sys/class/net/"$iface"/address 2>/dev/null)
        adapters="${adapters}{\"description\": $(js "$iface"), \"ip_address\": $(js "${ipc%/*}"), \"subnet\": $(js "${ipc#*/}"), \"gateway\": $(js "${gw:-}"), \"mac_address\": $(js "${mac:-}"), \"dhcp_enabled\": false},"
    done <<EOF
$(ls /sys/class/net 2>/dev/null)
EOF
    dns=""
    while IFS= read -r d; do
        [ -n "$d" ] && dns="${dns}$(js "$d"),"
    done <<EOF
$( { resolvectl dns 2>/dev/null | awk '{for(i=2;i<=NF;i++)print $i}'; grep -h '^nameserver' /etc/resolv.conf 2>/dev/null | awk '{print $2}'; } | sort -u )
EOF
    printf '{\n'
    printf '    "manager": %s,\n' "$(js "$manager")"
    printf '    "ip_forward": %s,\n' "$( [ "$fwd" = "1" ] && echo true || echo false )"
    printf '    "dns_servers": [%s],\n' "${dns%,}"
    printf '    "adapters": [%s]\n' "${adapters%,}"
    printf '  }'
}

sec_firewall() {
    local manager="none" enabled=false def="unknown" count=0
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then
        manager="ufw"; enabled=true
        ufw status verbose 2>/dev/null | grep -qi 'deny (incoming)' && def="deny"
        ufw status verbose 2>/dev/null | grep -qi 'allow (incoming)' && def="allow"
        count=$(ufw status numbered 2>/dev/null | grep -c '^\[')
    elif command -v nft >/dev/null 2>&1 && [ -n "$(nft list ruleset 2>/dev/null)" ]; then
        manager="nftables"; enabled=true
        count=$(nft list ruleset 2>/dev/null | grep -c '')
        nft list ruleset 2>/dev/null | grep -qiE 'policy drop' && def="deny"
    elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state 2>/dev/null | grep -qi running; then
        manager="firewalld"; enabled=true
    elif command -v iptables >/dev/null 2>&1; then
        manager="iptables"
        count=$(iptables -S 2>/dev/null | grep -c '^-A')
        if iptables -S 2>/dev/null | grep -qE '^-P INPUT DROP'; then enabled=true; def="deny"
        elif [ "$count" -gt 0 ]; then enabled=true; fi
    fi
    printf '{"manager": %s, "enabled": %s, "default_incoming": %s, "rule_count": %s}' \
        "$(js "$manager")" "$enabled" "$(js "$def")" "$(jnum "$count")"
}

sec_users() {
    local local_users="" uid0="" sysacct_login="" u name uid gid shell home issys pwstat
    while IFS=: read -r name _ uid gid _ home shell; do
        [ -n "$name" ] || continue
        if [ "$uid" -ge 1000 ] 2>/dev/null && [ "$uid" -ne 65534 ] 2>/dev/null; then issys=false; else issys=true; fi
        [ "$uid" = "0" ] && uid0="${uid0}$(js "$name"),"
        pwstat="na"
        if [ "$IS_ROOT" = true ]; then
            local sp; sp=$(getent shadow "$name" 2>/dev/null | cut -d: -f2)
            case "$sp" in
                ''|'*'|'!'*) pwstat="locked_or_na";;
                *) pwstat="set";;
            esac
            [ -z "$sp" ] && pwstat="empty"
        fi
        # system account with an interactive login shell (excluding root/sync)
        case "$shell" in
            */nologin|*/false|/bin/sync|'') :;;
            *) [ "$issys" = true ] && [ "$name" != "root" ] && \
                 sysacct_login="${sysacct_login}$(js "$name"),";;
        esac
        local_users="${local_users}{\"name\": $(js "$name"), \"uid\": $(jnum "$uid"), \"gid\": $(jnum "$gid"), \"shell\": $(js "$shell"), \"home\": $(js "$home"), \"is_system\": $issys, \"password_status\": $(js "$pwstat")},"
    done <<EOF
$(getent passwd 2>/dev/null)
EOF

    # empty-password accounts (root only — needs shadow)
    local empties=""
    if [ "$IS_ROOT" = true ]; then
        while IFS=: read -r name sp _; do
            [ -z "$sp" ] && [ -n "$name" ] && empties="${empties}$(js "$name"),"
        done <<EOF
$(getent shadow 2>/dev/null)
EOF
    fi

    # sudoers (root only readable)
    local sudoers=""
    if [ "$IS_ROOT" = true ]; then
        while IFS= read -r line; do
            printf '%s' "$line" | grep -qE '^[[:space:]]*#|^[[:space:]]*$|^Defaults' && continue
            printf '%s' "$line" | grep -qE 'ALL *= *\(' || continue
            local principal nopw allcmd
            principal=$(printf '%s' "$line" | awk '{print $1}')
            if printf '%s' "$line" | grep -qi 'NOPASSWD'; then nopw=true; else nopw=false; fi
            if printf '%s' "$line" | grep -qE '\) *ALL *$|\)ALL$'; then allcmd=true; else allcmd=false; fi
            sudoers="${sudoers}{\"principal\": $(js "$principal"), \"nopasswd\": $nopw, \"all_commands\": $allcmd, \"raw\": $(js "$line")},"
        done <<EOF
$(cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null)
EOF
    fi

    # sudo/admin group members
    local sudogrp=""
    while IFS= read -r m; do [ -n "$m" ] && sudogrp="${sudogrp}$(js "$m"),"; done <<EOF
$( { getent group sudo 2>/dev/null | cut -d: -f4; getent group admin 2>/dev/null | cut -d: -f4; } | tr ',' '\n' | sort -u | grep -v '^$' )
EOF

    # password aging policy (login.defs)
    local pmax pmin pwarn plen
    pmax=$(awk '/^PASS_MAX_DAYS/{print $2}' /etc/login.defs 2>/dev/null | head -1)
    pmin=$(awk '/^PASS_MIN_DAYS/{print $2}' /etc/login.defs 2>/dev/null | head -1)
    pwarn=$(awk '/^PASS_WARN_AGE/{print $2}' /etc/login.defs 2>/dev/null | head -1)
    plen=$(grep -rhoP 'minlen\s*=\s*\K[0-9]+' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/ 2>/dev/null | head -1)

    printf '{\n'
    printf '    "local_users": [%s],\n' "${local_users%,}"
    printf '    "uid0_accounts": [%s],\n' "${uid0%,}"
    printf '    "empty_password_accounts": [%s],\n' "${empties%,}"
    printf '    "system_accounts_with_login_shell": [%s],\n' "${sysacct_login%,}"
    printf '    "sudoers_entries": [%s],\n' "${sudoers%,}"
    printf '    "sudo_group_members": [%s],\n' "${sudogrp%,}"
    printf '    "password_policy": {"PASS_MAX_DAYS": %s, "PASS_MIN_DAYS": %s, "PASS_WARN_AGE": %s, "pwquality_minlen": %s}\n' \
        "$(jnum "${pmax:-0}")" "$(jnum "${pmin:-0}")" "$(jnum "${pwarn:-0}")" "$(jnum "${plen:-0}")"
    printf '  }'
}

sec_ssh_config() {
    [ -f /etc/ssh/sshd_config ] || return 1
    local eff
    if [ "$IS_ROOT" = true ] && command -v sshd >/dev/null 2>&1; then
        eff=$(sshd -T 2>/dev/null)
    fi
    get() {   # effective value: prefer sshd -T, else parsed file (last wins)
        local key="$1" v=""
        if [ -n "${eff:-}" ]; then
            v=$(printf '%s\n' "$eff" | awk -v k="$(printf '%s' "$1" | tr 'A-Z' 'a-z')" 'tolower($1)==k{print $2; exit}')
        fi
        [ -z "$v" ] && v=$(grep -iE "^[[:space:]]*${key}[[:space:]]" /etc/ssh/sshd_config 2>/dev/null | tail -1 | awk '{print $2}')
        printf '%s' "$v"
    }
    printf '{\n'
    printf '    "present": true,\n'
    printf '    "effective_source": %s,\n' "$(js "$( [ -n "${eff:-}" ] && echo 'sshd -T' || echo 'sshd_config file')")"
    printf '    "PermitRootLogin": %s,\n' "$(js "$(get PermitRootLogin)")"
    printf '    "PasswordAuthentication": %s,\n' "$(js "$(get PasswordAuthentication)")"
    printf '    "PermitEmptyPasswords": %s,\n' "$(js "$(get PermitEmptyPasswords)")"
    printf '    "X11Forwarding": %s,\n' "$(js "$(get X11Forwarding)")"
    printf '    "MaxAuthTries": %s,\n' "$(js "$(get MaxAuthTries)")"
    printf '    "ClientAliveInterval": %s,\n' "$(js "$(get ClientAliveInterval)")"
    printf '    "AllowTcpForwarding": %s,\n' "$(js "$(get AllowTcpForwarding)")"
    printf '    "LoginGraceTime": %s,\n' "$(js "$(get LoginGraceTime)")"
    printf '    "Protocol": %s\n' "$(js "$(get Protocol)")"
    printf '  }'
}

sec_kernel_hardening() {
    local keys="kernel.randomize_va_space kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope net.ipv4.ip_forward net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.secure_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.accept_source_route net.ipv4.conf.all.log_martians net.ipv4.conf.all.rp_filter net.ipv4.tcp_syncookies net.ipv4.icmp_echo_ignore_broadcasts net.ipv6.conf.all.accept_redirects net.ipv6.conf.all.accept_ra fs.suid_dumpable fs.protected_hardlinks fs.protected_symlinks fs.protected_fifos fs.protected_regular kernel.unprivileged_bpf_disabled net.core.bpf_jit_harden kernel.sysrq kernel.core_uses_pid"
    local out="" k v
    for k in $keys; do
        v=$(sysctl -n "$k" 2>/dev/null)
        [ -n "$v" ] && out="${out}$(js "$k"): $(js "$v"),
    "
    done
    printf '{\n    %s\n  }' "${out%,
    }"
}

sec_filesystem() {
    local mounts="" m opts
    while read -r _dev mp _fstype mopts _; do
        case "$mp" in /tmp|/var|/var/tmp|/var/log|/home|/boot|/dev/shm)
            mounts="${mounts}{\"mount\": $(js "$mp"), \"options\": $(js "$mopts")},";;
        esac
    done <<EOF
$(cat /proc/mounts 2>/dev/null)
EOF
    # key file perms
    local passwd_p shadow_p gshadow_p
    passwd_p=$(stat -c '%a' /etc/passwd 2>/dev/null)
    shadow_p=$(stat -c '%a' /etc/shadow 2>/dev/null)
    gshadow_p=$(stat -c '%a' /etc/gshadow 2>/dev/null)
    # world-writable dirs without sticky bit (bounded to common roots, read-only)
    local ww=""
    while IFS= read -r p; do
        [ -n "$p" ] && ww="${ww}$(js "$p"),"
    done <<EOF
$(find /etc /var /usr /opt /srv -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null | head -50)
EOF
    # unexpected SUID/SGID binaries (flag those outside the standard allow-list)
    local std="/usr/bin/sudo /usr/bin/su /usr/bin/passwd /usr/bin/chsh /usr/bin/chfn /usr/bin/gpasswd /usr/bin/newgrp /usr/bin/mount /usr/bin/umount /usr/bin/pkexec /usr/bin/fusermount /usr/bin/fusermount3 /usr/lib/dbus-1.0/dbus-daemon-launch-helper /usr/lib/openssh/ssh-keysign /usr/libexec/polkit-agent-helper-1 /usr/bin/ping /bin/ping /bin/su /bin/mount /bin/umount /usr/bin/crontab /usr/bin/at /usr/bin/wall /usr/bin/write /usr/bin/expiry /usr/bin/chage /usr/sbin/pppd /usr/bin/ssh-agent"
    local suid=""
    while IFS= read -r p; do
        [ -n "$p" ] || continue
        case " $std " in *" $p "*) continue;; esac
        suid="${suid}$(js "$p"),"
    done <<EOF
$(find /usr /bin /sbin /opt -xdev -type f -perm -4000 2>/dev/null | head -200)
EOF
    printf '{\n'
    printf '    "mounts": [%s],\n' "${mounts%,}"
    printf '    "etc_passwd_perms": %s,\n' "$(js "${passwd_p:-}")"
    printf '    "etc_shadow_perms": %s,\n' "$(js "${shadow_p:-}")"
    printf '    "etc_gshadow_perms": %s,\n' "$(js "${gshadow_p:-}")"
    printf '    "world_writable_no_sticky": [%s],\n' "${ww%,}"
    printf '    "unexpected_suid": [%s]\n' "${suid%,}"
    printf '  }'
}

sec_cron() {
    local ca aa cron_perm ww=""
    [ -f /etc/cron.allow ] && ca=true || ca=false
    [ -f /etc/at.allow ] && aa=true || aa=false
    cron_perm=$(stat -c '%a' /etc/crontab 2>/dev/null)
    while IFS= read -r p; do [ -n "$p" ] && ww="${ww}$(js "$p"),"; done <<EOF
$(find /etc/cron* -xdev -perm -0002 2>/dev/null | head -30)
EOF
    printf '{"cron_allow_present": %s, "at_allow_present": %s, "crontab_perms": %s, "world_writable_cron": [%s]}' \
        "$ca" "$aa" "$(js "${cron_perm:-}")" "${ww%,}"
}

sec_logging() {
    local auditd_i=false auditd_e=false rsyslog_e=false journ_persist=false ts="none" ts_e=false
    dpkg-query -W auditd >/dev/null 2>&1 && auditd_i=true
    systemctl is-active auditd >/dev/null 2>&1 && auditd_e=true
    systemctl is-enabled rsyslog >/dev/null 2>&1 | grep -q enabled && rsyslog_e=true
    { [ -d /var/log/journal ] || grep -qi '^Storage=persistent' /etc/systemd/journald.conf 2>/dev/null; } && journ_persist=true
    if systemctl is-active chrony >/dev/null 2>&1 || systemctl is-active chronyd >/dev/null 2>&1; then ts="chrony"; ts_e=true
    elif systemctl is-active systemd-timesyncd >/dev/null 2>&1; then ts="systemd-timesyncd"; ts_e=true
    elif systemctl is-active ntp >/dev/null 2>&1 || systemctl is-active ntpd >/dev/null 2>&1; then ts="ntp"; ts_e=true; fi
    printf '{"auditd_installed": %s, "auditd_enabled": %s, "rsyslog_enabled": %s, "journald_persistent": %s, "time_sync": %s, "time_sync_enabled": %s}' \
        "$auditd_i" "$auditd_e" "$rsyslog_e" "$journ_persist" "$(js "$ts")" "$ts_e"
}

sec_modules() {
    command -v lsmod >/dev/null 2>&1 || return 1
    local flagged="cramfs freevxfs jffs2 hfs hfsplus udf usb-storage dccp sctp rds tipc" loaded="" unneeded="" m
    while IFS= read -r m; do [ -n "$m" ] && loaded="${loaded}$(js "$m"),"; done <<EOF
$(lsmod 2>/dev/null | awk 'NR>1{print $1}' | sort)
EOF
    for m in $flagged; do
        if lsmod 2>/dev/null | awk '{print $1}' | grep -qx "$(printf '%s' "$m" | tr '-' '_')"; then
            unneeded="${unneeded}$(js "$m"),"
        fi
    done
    printf '{"loaded_count": %s, "unneeded_loaded": [%s]}' \
        "$(lsmod 2>/dev/null | awk 'NR>1' | grep -c '')" "${unneeded%,}"
}

sec_insecure_packages() {
    local risky="telnetd inetutils-telnetd rsh-server rsh-client rsh-redone-server nis tftpd tftpd-hpa talk talkd xinetd ldap-utils ftp vsftpd inetutils-inetd" present="" p
    for p in $risky; do
        dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' && present="${present}$(js "$p"),"
    done
    printf '[%s]' "${present%,}"
}

sec_apparmor() {
    command -v aa-status >/dev/null 2>&1 || return 1
    local enabled=false enforce=0 complain=0
    if aa-status --enabled 2>/dev/null; then enabled=true; fi
    enforce=$(aa-status 2>/dev/null | grep -oP '\d+(?= profiles are in enforce)' | head -1)
    complain=$(aa-status 2>/dev/null | grep -oP '\d+(?= profiles are in complain)' | head -1)
    printf '{"enabled": %s, "profiles_enforce": %s, "profiles_complain": %s}' \
        "$enabled" "$(jnum "${enforce:-0}")" "$(jnum "${complain:-0}")"
}

sec_boot() {
    local grubpw=false perms
    { grep -rqi 'password_pbkdf2\|set superusers' /etc/grub.d/ /boot/grub/grub.cfg 2>/dev/null; } && grubpw=true
    perms=$(stat -c '%a' /boot/grub/grub.cfg 2>/dev/null)
    printf '{"grub_password_set": %s, "grub_cfg_perms": %s}' "$grubpw" "$(js "${perms:-}")"
}

# =============================================================================
# RUN
# =============================================================================
log "Dredge Debian collector v${DREDGE_COLLECTOR_VERSION} — host ${HOSTNAME_S} (root=${IS_ROOT})"

run_section system_info        sec_system_info
run_section installed_software sec_installed_software
run_section updates            sec_updates
run_section services           sec_services
run_section open_ports         sec_open_ports
run_section network_config     sec_network_config
run_section firewall           sec_firewall
run_section users              sec_users
run_section ssh_config         sec_ssh_config
run_section kernel_hardening   sec_kernel_hardening
run_section filesystem         sec_filesystem
run_section cron               sec_cron
run_section logging            sec_logging
run_section modules            sec_modules
run_section insecure_packages  sec_insecure_packages
run_section apparmor           sec_apparmor
run_section boot               sec_boot

END_ISO=$(date -u +%Y-%m-%dT%H:%M:%SZ)
DURATION=$(( $(date +%s) - START_EPOCH ))

mkdir -p "$OUTPUT_DIR" 2>/dev/null
OUT_FILE="${OUTPUT_DIR}/dredge_collection_${HOSTNAME_S}_$(date +%Y%m%d_%H%M%S).json"

# assemble manifest arrays
arr() { local a="" w; for w in $1; do a="${a}$(js "$w"),"; done; printf '[%s]' "${a%,}"; }

# clean the error list: $() drops trailing newlines, then strip the last comma
ERR_CLEAN=$(printf '%s' "$ERRORS_JSON"); ERR_CLEAN="${ERR_CLEAN%,}"

{
    printf '{\n'
    printf '  "dredge_version": %s,\n' "$(js "$DREDGE_COLLECTOR_VERSION")"
    printf '  "platform": "linux",\n'
    printf '  "os_family": "debian",\n'
    printf '  "collector_method": "debian_shell",\n'
    printf '  "collection_timestamp": %s,\n' "$(js "$START_ISO")"
    printf '  "collection_completed": %s,\n' "$(js "$END_ISO")"
    printf '  "collection_duration_seconds": %s,\n' "$(jnum "$DURATION")"
    printf '  "hostname": %s,\n' "$(js "$HOSTNAME_S")"
    printf '  "fqdn": %s,\n' "$(js "$FQDN_S")"
    printf '  "collector_user": %s,\n' "$(js "$COLLECTOR_USER")"
    printf '  "collector_is_root": %s,\n' "$IS_ROOT"
    printf '  "sections_collected": %s,\n' "$(arr "$COLLECTED")"
    printf '  "sections_skipped": %s,\n' "$(arr "$SKIPPED")"
    printf '  "sections_failed": %s,\n' "$(arr "$FAILED")"
    if [ -n "$ERR_CLEAN" ]; then
        printf '  "section_errors": [\n%s\n  ],\n' "$ERR_CLEAN"
    else
        printf '  "section_errors": [],\n'
    fi
    printf '%s' "$SECTIONS_JSON"
    # strip trailing comma+newline from the last section and close
    printf '  "_schema": "dredge-linux-1"\n'
    printf '}\n'
} > "$OUT_FILE"

if [ "$QUIET" -eq 0 ]; then
    printf '\n' >&2
    printf 'Collection complete: %s sections, %s failed, %ss\n' \
        "$(printf '%s' "$COLLECTED" | wc -w)" "$(printf '%s' "$FAILED" | wc -w)" "$DURATION" >&2
    printf 'Output: %s\n' "$OUT_FILE" >&2
fi
printf '%s\n' "$OUT_FILE"
