"""Linux filesystem & boot hardening analyzer.

Consumes ``filesystem`` (mounts, file perms, world-writable dirs, SUID set),
``cron`` and ``boot`` from the common Linux schema.
"""
from analyzers.base import BaseAnalyzer

# Partitions that should carry these mount options (CIS filesystem controls).
_MOUNT_EXPECT = {
    "/tmp": ["nodev", "nosuid", "noexec"],
    "/var/tmp": ["nodev", "nosuid", "noexec"],
    "/dev/shm": ["nodev", "nosuid", "noexec"],
    "/home": ["nodev"],
}


class LinuxFilesystemAnalyzer(BaseAnalyzer):
    def analyze(self):
        fs = self._get_section("filesystem", {}) or {}
        self._check_shadow_perms(fs)
        self._check_mount_options(fs)
        self._check_world_writable(fs)
        self._check_suid(fs)
        self._check_cron()
        self._check_grub()
        return self.findings

    def _check_shadow_perms(self, fs):
        perms = str(fs.get("etc_shadow_perms", "")).strip()
        if perms and perms not in ("640", "600", "400", "000", "060"):
            self._add_finding(
                "DR-LNX-050", "Filesystem: Overly Permissive /etc/shadow",
                "HIGH",
                f"/etc/shadow has permissions {perms} (expected 640 or "
                "stricter).",
                "A world- or group-readable shadow file exposes password "
                "hashes for offline cracking.",
                "chown root:shadow /etc/shadow && chmod 640 /etc/shadow.",
                output=f"/etc/shadow {perms}", nist="PR.AC-1",
                remediation_effort="Easy",
                remediation_component="File Permissions",
                mitre_attack=["T1003.008"])

    def _check_mount_options(self, fs):
        mounts = {m.get("mount"): m.get("options", "")
                  for m in fs.get("mounts", []) or [] if isinstance(m, dict)}
        # /tmp separate partition
        if mounts and "/tmp" not in mounts:
            self._add_finding(
                "DR-LNX-051", "Filesystem: /tmp Not a Separate Partition",
                "LOW",
                "/tmp is not mounted as its own filesystem.",
                "Without a separate /tmp, the nodev/nosuid/noexec protections "
                "cannot be applied and /tmp can exhaust the root filesystem.",
                "Create a dedicated /tmp (partition or tmpfs) with "
                "nodev,nosuid,noexec.",
                nist="PR.IP-1", remediation_effort="Moderate",
                remediation_component="Filesystem Layout")
        for mp, expected in _MOUNT_EXPECT.items():
            if mp not in mounts:
                continue
            opts = str(mounts[mp])
            missing = [o for o in expected if o not in opts]
            if missing:
                self._add_finding(
                    "DR-LNX-052", "Filesystem: Weak Mount Options", "LOW",
                    f"{mp} is missing recommended mount option(s): "
                    + ", ".join(missing) + f" (current: {opts}).",
                    "Missing nodev/nosuid/noexec on writable partitions allows "
                    "device nodes, setuid binaries or executables to be placed "
                    "and run from user-writable storage.",
                    f"Add {', '.join(missing)} to the {mp} entry in /etc/fstab "
                    "and remount.",
                    output=f"{mp}: {opts}", nist="PR.IP-1",
                    remediation_effort="Moderate",
                    remediation_component="Filesystem Layout")

    def _check_world_writable(self, fs):
        ww = fs.get("world_writable_no_sticky", []) or []
        if ww:
            sample = ", ".join(ww[:20])
            self._add_finding(
                "DR-LNX-053",
                "Filesystem: World-Writable Directory Without Sticky Bit",
                "MEDIUM",
                f"{len(ww)} world-writable director(ies) lack the sticky bit, "
                f"e.g.: {sample}",
                "Any user can rename or delete other users' files in a "
                "world-writable directory without the sticky bit, enabling "
                "file-squatting and symlink attacks.",
                "Add the sticky bit (chmod +t) or tighten permissions on these "
                "directories.",
                output=sample, nist="PR.AC-4", remediation_effort="Easy",
                remediation_component="File Permissions")

    def _check_suid(self, fs):
        suid = fs.get("unexpected_suid", []) or []
        if suid:
            sample = ", ".join(suid[:20])
            self._add_finding(
                "DR-LNX-054", "Privilege Escalation: Unexpected SUID Binary",
                "MEDIUM",
                f"{len(suid)} SUID binar(ies) outside the standard allow-list "
                f"were found, e.g.: {sample}",
                "Non-standard SUID binaries are a classic local "
                "privilege-escalation vector, especially interpreters, editors "
                "or GTFOBins-listed tools.",
                "Review each SUID binary; remove the SUID bit (chmod u-s) where "
                "it is not required and investigate any unknown binaries.",
                output=sample, nist="PR.AC-4", remediation_effort="Moderate",
                remediation_component="File Permissions",
                mitre_attack=["T1548.001"])

    def _check_cron(self):
        c = self._get_section("cron", {}) or {}
        ww = c.get("world_writable_cron", []) or []
        if ww:
            self._add_finding(
                "DR-LNX-055", "Persistence: World-Writable Cron Location",
                "HIGH",
                "World-writable cron file/directory(ies) found: "
                + ", ".join(ww) + ".",
                "Any user who can write to a cron location can schedule "
                "commands that run as root — a direct privilege-escalation and "
                "persistence path.",
                "Restrict cron directories to root:root 0700/0600.",
                output=", ".join(ww), nist="PR.AC-4",
                remediation_effort="Easy",
                remediation_component="Scheduled Tasks",
                mitre_attack=["T1053.003"])

    def _check_grub(self):
        b = self._get_section("boot", {})
        if not isinstance(b, dict) or "grub_password_set" not in b:
            return
        if b.get("grub_password_set") is False:
            prod = str(self.os_info.get("product_type", "")).lower()
            self._add_finding(
                "DR-LNX-056", "Boot Security: No GRUB Bootloader Password",
                "LOW" if "server" in prod else "MEDIUM",
                "No GRUB bootloader password is set.",
                "Without a bootloader password, anyone with console/physical "
                "access can edit boot parameters (e.g. init=/bin/bash) to gain "
                "root without credentials.",
                "Set a GRUB superuser and password_pbkdf2 and regenerate "
                "grub.cfg, where physical access is a concern.",
                nist="PR.AC-2", remediation_effort="Moderate",
                remediation_component="Boot Configuration",
                mitre_attack=["T1200"])
