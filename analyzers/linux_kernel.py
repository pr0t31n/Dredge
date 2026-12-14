"""Linux kernel-hardening analyzer — sysctl posture, kernel modules, MAC.

Consumes ``kernel_hardening`` (sysctl key->value strings), ``modules`` and
``apparmor`` from the common Linux schema.
"""
from analyzers.base import BaseAnalyzer

# key -> (expected_value, risk, short_label, why)
_SYSCTL = {
    "kernel.randomize_va_space": ("2", "MEDIUM", "ASLR",
        "Address-space layout randomisation is weakened or disabled, making "
        "memory-corruption exploits more reliable."),
    "kernel.kptr_restrict": ("1", "LOW", "Kernel Pointer Exposure",
        "Kernel pointers are exposed to unprivileged users, aiding local "
        "exploit development."),
    "kernel.dmesg_restrict": ("1", "LOW", "Kernel Log Exposure",
        "Unprivileged users can read the kernel ring buffer, which can leak "
        "addresses and sensitive state."),
    "kernel.yama.ptrace_scope": ("1", "LOW", "Unrestricted ptrace",
        "Unrestricted ptrace lets a process inspect/inject into other "
        "processes of the same user, aiding credential theft."),
    "net.ipv4.conf.all.accept_redirects": ("0", "LOW", "ICMP Redirects Accepted",
        "Accepting ICMP redirects allows an attacker to alter the host's "
        "routing table (traffic interception)."),
    "net.ipv4.conf.all.accept_source_route": ("0", "LOW",
        "Source Routing Accepted",
        "Source-routed packets can bypass network controls and spoof paths."),
    "net.ipv4.conf.all.rp_filter": ("1", "LOW", "Reverse-Path Filtering Off",
        "Without reverse-path filtering the host accepts spoofed source "
        "addresses."),
    "net.ipv4.tcp_syncookies": ("1", "LOW", "TCP SYN Cookies Disabled",
        "SYN cookies protect against SYN-flood denial of service."),
    "fs.suid_dumpable": ("0", "MEDIUM", "SUID Core Dumps Enabled",
        "Allowing SUID programs to dump core can leak sensitive memory "
        "(credentials, keys) to disk."),
    "fs.protected_hardlinks": ("1", "LOW", "Hardlink Protection Off",
        "Disabled hardlink protection enables a class of local symlink/"
        "hardlink TOCTOU attacks."),
    "fs.protected_symlinks": ("1", "LOW", "Symlink Protection Off",
        "Disabled symlink protection enables local symlink-following "
        "attacks in world-writable directories."),
}

_UNNEEDED_MOD_RISK = "LOW"


class LinuxKernelAnalyzer(BaseAnalyzer):
    def analyze(self):
        self._check_sysctl()
        self._check_modules()
        self._check_apparmor()
        return self.findings

    def _check_sysctl(self):
        kh = self._get_section("kernel_hardening", {}) or {}
        if not kh:
            return
        for key, (expected, risk, label, why) in _SYSCTL.items():
            if key not in kh:
                continue  # not collected on this host; no assertion
            val = str(kh.get(key)).strip()
            if val != expected:
                self._add_finding(
                    "DR-LNX-040", "Kernel Hardening: Insecure Kernel Parameter",
                    risk,
                    f"{label}: sysctl {key} = {val} (hardened value: "
                    f"{expected}). {why}",
                    why,
                    f"Set {key}={expected} in /etc/sysctl.d/ and apply with "
                    "sysctl --system.",
                    output=f"{key}={val}", nist="PR.IP-1",
                    remediation_effort="Easy",
                    remediation_component="Kernel Parameters")

    def _check_modules(self):
        m = self._get_section("modules", {}) or {}
        unneeded = m.get("unneeded_loaded", []) or []
        if unneeded:
            self._add_finding(
                "DR-LNX-041", "Kernel Hardening: Unnecessary Module Loaded",
                _UNNEEDED_MOD_RISK,
                "Unnecessary/legacy kernel module(s) are loaded: "
                + ", ".join(unneeded) + ".",
                "Unused modules (legacy filesystems, rare protocols, "
                "usb-storage) expand the kernel attack surface and may enable "
                "data exfiltration.",
                "Blacklist unneeded modules in /etc/modprobe.d/ "
                "(install <mod> /bin/true) and unload them.",
                output=", ".join(unneeded), nist="PR.IP-1",
                remediation_effort="Easy",
                remediation_component="Kernel Modules")

    def _check_apparmor(self):
        aa = self._get_section("apparmor", {})
        if not isinstance(aa, dict) or "enabled" not in aa:
            return
        if not aa.get("enabled"):
            self._add_finding(
                "DR-LNX-042",
                "Mandatory Access Control: AppArmor Not Enabled", "LOW",
                "AppArmor is not enabled on this host.",
                "Without a mandatory-access-control layer, a compromised "
                "service runs with the full discretionary permissions of its "
                "user, increasing blast radius.",
                "Enable AppArmor (or SELinux) and load enforcing profiles for "
                "network-facing services.",
                nist="PR.PT-3", remediation_effort="Moderate",
                remediation_component="Mandatory Access Control")
