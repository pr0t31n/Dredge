"""Linux SSH daemon hardening analyzer.

Consumes ``ssh_config`` from the common Linux schema (effective sshd values,
from ``sshd -T`` when the collector ran as root, else parsed sshd_config).
"""
from analyzers.base import BaseAnalyzer


def _norm(v):
    return str(v or "").strip().lower()


class LinuxSSHAnalyzer(BaseAnalyzer):
    def analyze(self):
        s = self._get_section("ssh_config", {}) or {}
        if not s or not s.get("present"):
            return self.findings
        self._root_login(s)
        self._password_auth(s)
        self._empty_passwords(s)
        self._x11(s)
        self._max_auth_tries(s)
        self._login_grace(s)
        return self.findings

    def _root_login(self, s):
        v = _norm(s.get("PermitRootLogin"))
        if v == "yes":
            self._add_finding(
                "DR-LNX-020", "SSH Hardening: Root Login Permitted", "HIGH",
                "sshd PermitRootLogin is 'yes' — direct remote root login over "
                "SSH is allowed.",
                "Direct root login removes per-user accountability and exposes "
                "the most privileged account to password guessing.",
                "Set PermitRootLogin to 'no' (or 'prohibit-password' for "
                "key-only break-glass) and restart sshd.",
                output=f"PermitRootLogin {s.get('PermitRootLogin')}",
                nist="PR.AC-4", remediation_effort="Easy",
                remediation_component="SSH Configuration",
                mitre_attack=["T1021.004"])

    def _password_auth(self, s):
        if _norm(s.get("PasswordAuthentication")) == "yes":
            self._add_finding(
                "DR-LNX-021", "SSH Hardening: Password Authentication Enabled",
                "MEDIUM",
                "sshd PasswordAuthentication is 'yes' — SSH accepts password "
                "logins.",
                "Password authentication is susceptible to brute-force and "
                "credential-stuffing attacks that key-based auth resists.",
                "Deploy SSH keys and set PasswordAuthentication to 'no' "
                "(with KbdInteractiveAuthentication no).",
                output=f"PasswordAuthentication {s.get('PasswordAuthentication')}",
                nist="PR.AC-7", remediation_effort="Moderate",
                remediation_component="SSH Configuration",
                mitre_attack=["T1110"])

    def _empty_passwords(self, s):
        if _norm(s.get("PermitEmptyPasswords")) == "yes":
            self._add_finding(
                "DR-LNX-022", "SSH Hardening: Empty Passwords Permitted",
                "CRITICAL",
                "sshd PermitEmptyPasswords is 'yes' — accounts with blank "
                "passwords can log in over SSH.",
                "Combined with any empty-password account this is a remote, "
                "unauthenticated root/user compromise.",
                "Set PermitEmptyPasswords to 'no' and restart sshd.",
                output=f"PermitEmptyPasswords {s.get('PermitEmptyPasswords')}",
                nist="PR.AC-1", remediation_effort="Easy",
                remediation_component="SSH Configuration",
                mitre_attack=["T1021.004"])

    def _x11(self, s):
        if _norm(s.get("X11Forwarding")) == "yes":
            self._add_finding(
                "DR-LNX-023", "SSH Hardening: X11 Forwarding Enabled", "LOW",
                "sshd X11Forwarding is 'yes'.",
                "X11 forwarding exposes the client X server to the remote host "
                "and can enable keystroke capture from a compromised server.",
                "Set X11Forwarding to 'no' unless a specific workflow requires "
                "it.",
                output=f"X11Forwarding {s.get('X11Forwarding')}",
                nist="PR.PT-3", remediation_effort="Easy",
                remediation_component="SSH Configuration")

    def _max_auth_tries(self, s):
        try:
            n = int(str(s.get("MaxAuthTries")).strip())
        except (TypeError, ValueError):
            return
        if n > 4:
            self._add_finding(
                "DR-LNX-024", "SSH Hardening: High MaxAuthTries", "LOW",
                f"sshd MaxAuthTries is {n} (recommended 4 or fewer).",
                "A high MaxAuthTries allows more password guesses per "
                "connection, aiding brute-force attacks.",
                "Set MaxAuthTries to 4 or less in sshd_config.",
                output=f"MaxAuthTries {n}", nist="PR.AC-7",
                remediation_effort="Easy",
                remediation_component="SSH Configuration")

    def _login_grace(self, s):
        raw = str(s.get("LoginGraceTime", "")).strip()
        try:
            n = int(raw)
        except (TypeError, ValueError):
            return
        if n == 0 or n > 60:
            self._add_finding(
                "DR-LNX-025", "SSH Hardening: Long LoginGraceTime", "LOW",
                f"sshd LoginGraceTime is {n} seconds (0 = unlimited).",
                "A long or unlimited grace time keeps unauthenticated "
                "connections open, aiding resource-exhaustion and brute-force "
                "attacks.",
                "Set LoginGraceTime to 60 seconds or less.",
                output=f"LoginGraceTime {n}", nist="PR.AC-7",
                remediation_effort="Easy",
                remediation_component="SSH Configuration")
