import uuid
from datetime import datetime, timezone


class BaseAnalyzer:
    def __init__(self, collection_data, hostname, ip, os_info=None, threat_intel=None):
        self.data = collection_data
        self.hostname = hostname
        self.ip = ip
        self.os_info = os_info or {}
        self.ti = threat_intel
        self.findings = []

    def analyze(self):
        raise NotImplementedError

    def _add_finding(self, catalogue_id, title, risk, description, impact,
                     remediation, **kwargs):
        now_iso = datetime.now(timezone.utc).isoformat()
        finding = {
            "id": str(uuid.uuid4()),
            "tool": "dredge",
            "catalogue_id": catalogue_id,
            "title": title,
            "datetime": now_iso,
            "ip": self.ip,
            "port": 0,
            "hostname": self.hostname,
            "risk": risk,
            "command": "dredge_collect.ps1",
            "description": description,
            "impact": impact,
            "sources": "dredge",
            "affected": kwargs.get("affected", self.hostname),
            "remediation": remediation,
            "exploitdb": False,
            "metasploit": False,
            "exploit_details": [],
            "scope": "endpoint",
            "output": kwargs.get("output", ""),
            "output_file": kwargs.get("output_file", ""),
            "cves": kwargs.get("cves", ""),
            "service": kwargs.get("service", ""),
            "owasp": kwargs.get("owasp", ""),
            "nist": kwargs.get("nist", ""),
            "cwe": kwargs.get("cwe", []),
            "cvss_score": kwargs.get("cvss_score"),
            "cvss_vector": kwargs.get("cvss_vector", ""),
            "confidence": kwargs.get("confidence", "Certain"),
            "remediation_effort": kwargs.get("remediation_effort", ""),
            "remediation_component": kwargs.get("remediation_component", "Configuration"),
            "remediation_category": kwargs.get("remediation_category", ""),
            "mitre_attack": kwargs.get("mitre_attack", []),
            "nist_800_53": kwargs.get("nist_800_53", []),
            "nist_csf2": kwargs.get("nist_csf2", []),
            "pci_dss_4": kwargs.get("pci_dss_4", []),
        }
        self.findings.append(finding)

    def _get_section(self, key, default=None):
        return self.data.get(key, default)

    def _was_collected(self, section_name):
        """Did the collector actually gather this section?

        Absence of a hardening value only implies the insecure Windows
        default when the section was collected (the key is genuinely unset).
        If the section was never collected we have no evidence, so a detector
        that treats "absent" as "insecure default" must honest-skip instead of
        asserting — otherwise Dredge over-reports on hosts where a collection
        phase failed or was deliberately skipped. Detectors that already guard
        on ``is not None`` need not call this.
        """
        collected = self.data.get("sections_collected")
        if isinstance(collected, (list, tuple, set)) and section_name in collected:
            return True
        for manifest_key in ("sections_failed", "sections_skipped"):
            missing = self.data.get(manifest_key)
            if isinstance(missing, (list, tuple, set)) and section_name in missing:
                return False
        # No manifest entry for this section (e.g. an older collection that
        # predates the manifest) → infer from the payload so we never suppress
        # a genuine finding.
        section = self.data.get(section_name)
        if isinstance(section, dict):
            return len(section) > 0 and "error" not in section
        if isinstance(section, (list, tuple)):
            return len(section) > 0
        return section is not None

    def _skip_if_not_collected(self, section_name, catalogue_id, control):
        """Guard for a detector that treats an absent value as the insecure
        default. Returns False if ``section_name`` was collected (the caller
        proceeds, and an absent key then genuinely implies the default). If the
        section was not collected, records an INFO "not assessed" finding under
        the control's own catalogue id and returns True, so the caller
        honest-skips instead of asserting a finding from missing evidence.
        """
        if self._was_collected(section_name):
            return False
        self._add_finding(
            catalogue_id, f"{control} — Not Assessed", "INFO",
            f"{control} could not be assessed: the '{section_name}' collection "
            f"section was not gathered for this host, so the relevant values "
            f"are unknown.",
            "Absence of the data is not evidence of a misconfiguration — the "
            "result is unknown rather than compliant or non-compliant.",
            f"Re-run collection with the '{section_name}' phase enabled to "
            f"assess {control.lower()}.",
            remediation_effort="Easy",
        )
        return True

    def _is_server(self):
        product = self.os_info.get("product_type", "")
        if isinstance(product, str):
            return "server" in product.lower()
        if isinstance(product, int):
            return product in (2, 3)
        return False

    def _is_domain_controller(self):
        product = self.os_info.get("product_type", "")
        if isinstance(product, int):
            return product == 2
        if isinstance(product, str):
            return "domain controller" in product.lower()
        return False
