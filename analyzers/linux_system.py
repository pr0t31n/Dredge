"""Linux system analyzer — OS support lifecycle, patching, logging, time sync.

Consumes the common Linux schema emitted by the family collectors
(dredge_collect_debian.sh et al.): ``system_info``, ``updates``, ``logging``.
"""
from datetime import datetime, timezone
from analyzers.base import BaseAnalyzer

# Debian/Ubuntu end-of-life (end of standard security support). Dates are the
# end of free security support; Ubuntu ESM may extend but is not assumed.
_EOL = {
    ("debian", "8"):  "2018-06-17", ("debian", "9"): "2020-07-18",
    ("debian", "10"): "2024-06-30", ("debian", "11"): "2026-08-31",
    ("debian", "12"): "2028-06-30", ("debian", "13"): "2030-06-30",
    ("ubuntu", "16.04"): "2021-04-30", ("ubuntu", "18.04"): "2023-05-31",
    ("ubuntu", "20.04"): "2025-05-31", ("ubuntu", "22.04"): "2027-04-30",
    ("ubuntu", "24.04"): "2029-04-30",
}


class LinuxSystemAnalyzer(BaseAnalyzer):
    def analyze(self):
        self._check_os_support()
        self._check_security_updates()
        self._check_unattended_upgrades()
        self._check_time_sync()
        self._check_logging()
        self._check_auditd()
        return self.findings

    # -- OS lifecycle ---------------------------------------------------------
    def _check_os_support(self):
        si = self._get_section("system_info", {}) or {}
        osid = str(si.get("os_id", "")).lower()
        ver = str(si.get("os_version", "")).strip()
        name = si.get("os_name", "Linux")
        eol = _EOL.get((osid, ver))
        if not eol:
            return
        try:
            eol_dt = datetime.strptime(eol, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            return
        if datetime.now(timezone.utc) > eol_dt:
            self._add_finding(
                "DR-LNX-001", "Operating System: Unsupported Release", "HIGH",
                f"The host runs {name} ({osid} {ver}), whose standard security "
                f"support ended {eol}. It no longer receives security updates.",
                "Unsupported releases accumulate unpatched vulnerabilities with "
                "no vendor fixes, giving attackers reliable public exploits.",
                f"Upgrade to a supported {osid} release. If upgrade is not yet "
                "possible, enrol in extended security maintenance (e.g. Ubuntu "
                "Pro/ESM, Debian LTS) and isolate the host.",
                nist="PR.IP-12", remediation_effort="Hard",
                remediation_component="Operating System",
                mitre_attack=["T1190"])
        else:
            self._add_finding(
                "DR-LNX-002", "Operating System: Release Identified", "INFO",
                f"Host runs {name} ({osid} {ver}); standard security support "
                f"ends {eol}.",
                "Informational: track the support horizon for planning.",
                "No action required while supported; plan the upgrade before EOL.",
                remediation_effort="Easy")

    # -- patching -------------------------------------------------------------
    def _check_security_updates(self):
        upd = self._get_section("updates", {}) or {}
        sec = upd.get("security_updates_pending")
        allp = upd.get("all_updates_pending")
        if not isinstance(sec, int):
            return
        if sec > 0:
            pkgs = upd.get("security_packages", []) or []
            sample = ", ".join(p for p in pkgs[:15] if isinstance(p, str))
            self._add_finding(
                "DR-LNX-003", "Patch Management: Pending Security Updates",
                "HIGH" if sec >= 5 else "MEDIUM",
                f"{sec} security update(s) are pending installation"
                + (f" ({allp} updates total)." if isinstance(allp, int) else ".")
                + (f" e.g.: {sample}" if sample else ""),
                "Unpatched packages with known CVEs are a primary remote and "
                "local compromise vector.",
                "Apply security updates (apt-get update && apt-get upgrade) and "
                "establish a regular patch cadence.",
                output=sample, nist="ID.RA-1", remediation_effort="Easy",
                remediation_component="Patch Management",
                mitre_attack=["T1203"])

    def _check_unattended_upgrades(self):
        upd = self._get_section("updates", {}) or {}
        if "unattended_upgrades_enabled" not in upd:
            return
        if upd.get("unattended_upgrades_enabled") is False:
            self._add_finding(
                "DR-LNX-004",
                "Patch Management: Automatic Security Updates Disabled", "LOW",
                "Unattended-upgrades is not enabled, so security updates are "
                "not applied automatically.",
                "Hosts without automated patching drift out of compliance and "
                "stay exposed to patched vulnerabilities for longer.",
                "Install and enable unattended-upgrades for the security "
                "pocket (dpkg-reconfigure -plow unattended-upgrades).",
                nist="PR.IP-12", remediation_effort="Easy",
                remediation_component="Patch Management")

    # -- time / logging -------------------------------------------------------
    def _check_time_sync(self):
        lg = self._get_section("logging", {}) or {}
        if "time_sync_enabled" not in lg:
            return
        if not lg.get("time_sync_enabled"):
            self._add_finding(
                "DR-LNX-005", "Logging: Time Synchronisation Not Active", "LOW",
                "No active time-synchronisation service (chrony, "
                "systemd-timesyncd or ntp) was detected.",
                "Clock drift undermines log correlation, certificate validation "
                "and Kerberos-style authentication.",
                "Enable a time-sync service (e.g. systemctl enable --now "
                "systemd-timesyncd) pointing at an authorised NTP source.",
                nist="PR.PT-1", remediation_effort="Easy")

    def _check_logging(self):
        lg = self._get_section("logging", {}) or {}
        if not lg:
            return
        if lg.get("rsyslog_enabled") is False and lg.get("journald_persistent") is False:
            self._add_finding(
                "DR-LNX-006", "Logging: No Persistent System Logging", "MEDIUM",
                "Neither rsyslog nor persistent journald storage is active, so "
                "system logs do not survive a reboot.",
                "Without durable logs, incident investigation and tamper "
                "detection are not possible after a restart or crash.",
                "Enable rsyslog, or set journald Storage=persistent and create "
                "/var/log/journal.",
                nist="PR.PT-1", remediation_effort="Easy",
                remediation_component="Logging")

    def _check_auditd(self):
        lg = self._get_section("logging", {}) or {}
        if "auditd_installed" not in lg:
            return
        if not lg.get("auditd_installed"):
            self._add_finding(
                "DR-LNX-007", "Logging: Audit Daemon Not Installed", "LOW",
                "The Linux audit daemon (auditd) is not installed, so "
                "kernel-level audit events are not recorded.",
                "auditd provides the authoritative record of privileged "
                "actions and security-relevant syscalls required by most "
                "compliance baselines (CIS, STIG).",
                "Install auditd, enable it, and deploy an audit ruleset "
                "(e.g. the CIS/STIG rules).",
                nist="DE.CM-1", remediation_effort="Moderate",
                remediation_component="Logging")
        elif lg.get("auditd_enabled") is False:
            self._add_finding(
                "DR-LNX-008", "Logging: Audit Daemon Not Running", "LOW",
                "auditd is installed but not active.",
                "Installed-but-stopped auditd records nothing; the audit trail "
                "has a gap.",
                "Enable and start auditd (systemctl enable --now auditd).",
                nist="DE.CM-1", remediation_effort="Easy",
                remediation_component="Logging")
