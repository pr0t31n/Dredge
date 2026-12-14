"""Linux account/authentication analyzer.

Consumes ``users`` from the common Linux schema: local_users, uid0_accounts,
empty_password_accounts, system_accounts_with_login_shell, sudoers_entries,
sudo_group_members, password_policy.
"""
from analyzers.base import BaseAnalyzer


class LinuxAccountAnalyzer(BaseAnalyzer):
    def analyze(self):
        u = self._get_section("users", {}) or {}
        self._check_uid0(u)
        self._check_empty_passwords(u)
        self._check_sudoers(u)
        self._check_system_login_shells(u)
        self._check_password_policy(u)
        self._check_sudo_members(u)
        return self.findings

    def _check_uid0(self, u):
        uid0 = u.get("uid0_accounts", []) or []
        extra = [a for a in uid0 if a and a != "root"]
        if extra:
            self._add_finding(
                "DR-LNX-010", "Authentication: Multiple UID 0 Accounts",
                "HIGH",
                "Account(s) other than root have UID 0 (full superuser): "
                + ", ".join(extra) + ".",
                "Any UID 0 account is root-equivalent. Extra UID 0 accounts are "
                "a common persistence/backdoor technique and defeat "
                "accountability.",
                "Remove or change the UID of non-root UID 0 accounts; grant "
                "administrative access via sudo instead.",
                output=", ".join(extra), nist="PR.AC-4",
                remediation_effort="Moderate",
                remediation_component="User Accounts",
                mitre_attack=["T1136", "T1078.003"])

    def _check_empty_passwords(self, u):
        empties = u.get("empty_password_accounts", []) or []
        if empties:
            self._add_finding(
                "DR-LNX-011", "Authentication: Account With Empty Password",
                "CRITICAL",
                "Account(s) have an empty password hash in /etc/shadow: "
                + ", ".join(empties) + ".",
                "An empty password allows login with no credential, a trivial "
                "local (and sometimes remote) full compromise.",
                "Lock or set a strong password on these accounts "
                "(passwd -l <user>) and audit how they were created.",
                output=", ".join(empties), nist="PR.AC-1",
                remediation_effort="Easy",
                remediation_component="User Accounts",
                mitre_attack=["T1078"])

    def _check_sudoers(self, u):
        for e in u.get("sudoers_entries", []) or []:
            if not isinstance(e, dict):
                continue
            if e.get("nopasswd") and e.get("all_commands"):
                self._add_finding(
                    "DR-LNX-012",
                    "Privilege Escalation: Passwordless Full sudo", "HIGH",
                    f"sudoers grants {e.get('principal', '?')} passwordless "
                    f"sudo to ALL commands: {e.get('raw', '')}",
                    "NOPASSWD:ALL turns any compromise of that principal (or a "
                    "hijacked session) into instant, unauthenticated root.",
                    "Require a password for sudo, and scope sudoers to the "
                    "specific commands each role needs.",
                    output=e.get("raw", ""), nist="PR.AC-4",
                    remediation_effort="Moderate",
                    remediation_component="Sudo Configuration",
                    mitre_attack=["T1548.003"])
            elif e.get("nopasswd"):
                self._add_finding(
                    "DR-LNX-013",
                    "Privilege Escalation: Passwordless sudo Rule", "MEDIUM",
                    f"sudoers grants {e.get('principal', '?')} passwordless "
                    f"sudo for specific commands: {e.get('raw', '')}",
                    "NOPASSWD rules remove the re-authentication checkpoint; if "
                    "the command is exploitable (shell escape, wildcard) it can "
                    "lead to privilege escalation.",
                    "Remove NOPASSWD where possible and verify the permitted "
                    "commands cannot spawn a shell.",
                    output=e.get("raw", ""), nist="PR.AC-4",
                    remediation_effort="Moderate",
                    remediation_component="Sudo Configuration")

    def _check_system_login_shells(self, u):
        sysl = u.get("system_accounts_with_login_shell", []) or []
        if sysl:
            self._add_finding(
                "DR-LNX-014",
                "Authentication: System Account With Login Shell", "LOW",
                "System/service account(s) have an interactive login shell: "
                + ", ".join(sysl) + ".",
                "Service accounts with a shell widen the attack surface for "
                "lateral movement and persistence if the service is "
                "compromised.",
                "Set the shell of non-login service accounts to "
                "/usr/sbin/nologin.",
                output=", ".join(sysl), nist="PR.AC-4",
                remediation_effort="Easy",
                remediation_component="User Accounts")

    def _check_password_policy(self, u):
        pp = u.get("password_policy", {}) or {}
        pmax = pp.get("PASS_MAX_DAYS")
        if isinstance(pmax, int) and (pmax == 0 or pmax > 365):
            self._add_finding(
                "DR-LNX-015", "Authentication: Weak Password Expiry Policy",
                "LOW",
                f"PASS_MAX_DAYS is {pmax} in /etc/login.defs "
                "(passwords never expire or expire too slowly).",
                "A missing or very long maximum password age lets compromised "
                "credentials remain valid indefinitely.",
                "Set PASS_MAX_DAYS to an organisation-appropriate value "
                "(commonly 365 or less) in /etc/login.defs.",
                nist="PR.AC-1", remediation_effort="Easy",
                remediation_component="Password Policy")
        minlen = pp.get("pwquality_minlen")
        if isinstance(minlen, int) and 0 < minlen < 12:
            self._add_finding(
                "DR-LNX-016",
                "Authentication: Weak Password-Length Requirement", "LOW",
                f"pam_pwquality minlen is {minlen} (below the commonly "
                "recommended 12+).",
                "Short minimum password length permits easily brute-forced or "
                "guessed credentials.",
                "Raise minlen to at least 12 in "
                "/etc/security/pwquality.conf.",
                nist="PR.AC-1", remediation_effort="Easy",
                remediation_component="Password Policy")

    def _check_sudo_members(self, u):
        members = u.get("sudo_group_members", []) or []
        if members:
            self._add_finding(
                "DR-LNX-017", "Authentication: Sudo Group Membership", "INFO",
                "Members of the sudo/admin group: " + ", ".join(members) + ".",
                "Informational inventory of administrative accounts for review "
                "against the authorised-administrator list.",
                "Confirm each member still requires administrative access; "
                "remove stale entries.",
                output=", ".join(members), remediation_effort="Easy")
