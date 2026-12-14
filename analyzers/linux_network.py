"""Linux network-posture analyzer — firewall, routing, exposed services,
insecure packages.

Consumes ``firewall``, ``network_config``, ``open_ports``,
``insecure_packages`` from the common Linux schema.
"""
from analyzers.base import BaseAnalyzer

# Services that should essentially never listen on a non-loopback address.
_CLEARTEXT_PORTS = {
    21: "FTP", 23: "Telnet", 512: "rexec", 513: "rlogin", 514: "rsh",
    69: "TFTP", 79: "finger", 111: "rpcbind", 2049: "NFS",
}


def _is_public(addr):
    a = str(addr or "")
    return a not in ("127.0.0.1", "::1", "localhost", "[::1]") and \
        not a.startswith("127.")


class LinuxNetworkAnalyzer(BaseAnalyzer):
    def analyze(self):
        self._check_firewall()
        self._check_ip_forward()
        self._check_exposed_services()
        self._check_insecure_packages()
        return self.findings

    def _check_firewall(self):
        fw = self._get_section("firewall", {}) or {}
        if not fw:
            return
        mgr = str(fw.get("manager", "none")).lower()
        if mgr == "none" or not fw.get("enabled"):
            self._add_finding(
                "DR-LNX-030", "Host Firewall: No Active Firewall", "MEDIUM",
                "No active host firewall was detected (ufw/nftables/iptables/"
                "firewalld all inactive or absent).",
                "Without a host firewall, every listening service is reachable "
                "from any network the host is attached to, enlarging the remote "
                "attack surface.",
                "Enable a host firewall with a default-deny inbound policy "
                "(e.g. ufw default deny incoming; ufw enable) and allow only "
                "required ports.",
                output=f"manager={fw.get('manager')} enabled={fw.get('enabled')}",
                nist="PR.AC-5", remediation_effort="Easy",
                remediation_component="Host Firewall")
        elif str(fw.get("default_incoming", "")).lower() == "allow":
            self._add_finding(
                "DR-LNX-031", "Host Firewall: Default-Allow Inbound Policy",
                "MEDIUM",
                f"The host firewall ({fw.get('manager')}) is active but its "
                "default inbound policy is allow.",
                "A default-allow policy means any service that starts is "
                "immediately exposed unless an explicit deny rule exists.",
                "Set the default inbound policy to deny and allow only the "
                "required services.",
                output=f"default_incoming=allow", nist="PR.AC-5",
                remediation_effort="Easy",
                remediation_component="Host Firewall")

    def _check_ip_forward(self):
        nc = self._get_section("network_config", {}) or {}
        if nc.get("ip_forward") is True:
            prod = str(self.os_info.get("product_type", "")).lower()
            self._add_finding(
                "DR-LNX-032", "Network Configuration: IP Forwarding Enabled",
                "LOW" if "server" in prod else "MEDIUM",
                "net.ipv4.ip_forward is enabled — the host routes packets "
                "between interfaces.",
                "On a host that is not an intended router/gateway, IP "
                "forwarding can be abused for pivoting and to bypass network "
                "segmentation.",
                "If the host is not a router, set net.ipv4.ip_forward=0 in "
                "/etc/sysctl.d and reload sysctl.",
                nist="PR.AC-5", remediation_effort="Easy",
                remediation_component="Kernel Parameters")

    def _check_exposed_services(self):
        for p in self._get_section("open_ports", []) or []:
            if not isinstance(p, dict):
                continue
            port = p.get("port")
            if not _is_public(p.get("address")):
                continue
            name = _CLEARTEXT_PORTS.get(port)
            if name:
                self._add_finding(
                    "DR-LNX-033",
                    "Exposed Service: Cleartext/Legacy Service Listening",
                    "HIGH",
                    f"{name} is listening on {p.get('address')}:{port} "
                    f"(process: {p.get('process') or 'unknown'}).",
                    "Legacy/cleartext services transmit credentials and data "
                    "without encryption and have a long history of remote "
                    "vulnerabilities.",
                    f"Disable {name} and use an encrypted replacement "
                    "(e.g. SSH/SFTP instead of Telnet/FTP/rsh).",
                    output=f"{p.get('protocol')}/{port} {p.get('process')}",
                    service=name, nist="PR.DS-2", remediation_effort="Moderate",
                    remediation_component="Network Services",
                    mitre_attack=["T1040"])

    def _check_insecure_packages(self):
        pkgs = self._get_section("insecure_packages", []) or []
        if pkgs:
            self._add_finding(
                "DR-LNX-034", "Network Services: Insecure Package Installed",
                "MEDIUM",
                "Insecure/legacy network package(s) are installed: "
                + ", ".join(pkgs) + ".",
                "Packages such as telnetd, rsh-server, tftpd and NIS provide "
                "cleartext or weakly-authenticated services and are frequent "
                "footholds even when not currently running.",
                "Remove unneeded legacy packages (apt-get purge) and replace "
                "with encrypted equivalents.",
                output=", ".join(pkgs), nist="PR.IP-1",
                remediation_effort="Easy",
                remediation_component="Installed Software")
