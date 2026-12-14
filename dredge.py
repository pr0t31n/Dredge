#!/usr/bin/env python3
"""Dredge — Windows & Linux Endpoint Security Auditor (Analysis Engine).

Analyzes a collection JSON from a target endpoint. Windows collections come
from dredge_collect.ps1; Linux-family collections come from a per-family
collector (e.g. dredge_collect_debian.sh) that normalizes each family's
package/service/network/firewall managers into one common Linux schema. The
analyzer auto-detects the platform and runs the matching analyzer registry.
"""
import argparse
import csv
import json
import os
import sys
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

VERSION = Path(__file__).resolve().parent.joinpath("VERSION").read_text().strip()

MANAGED = os.environ.get("DREDGE_MANAGED") == "1" or os.environ.get("CRUCIBLE_MANAGED") == "1"
_CP_FINDING = "__CRUCIBLE_FINDING__:"

try:
    import sys as _sys_ie
    if "/opt/pr0t31n/shared" not in _sys_ie.path:
        _sys_ie.path.insert(0, "/opt/pr0t31n/shared")
    import pr0t31n_intel_emitter as _ie
except ImportError:
    _ie = None

try:
    _sp = "/opt/pr0t31n/shared"
    if _sp not in sys.path:
        sys.path.insert(0, _sp)
    import pr0t31n_schema as _us
    import pr0t31n_event_log as _el
    import pr0t31n_pause as _pp
except ImportError:
    _us = None
    _el = None
    _pp = None

_pause: "_pp.PauseManager | None" = None  # type: ignore[name-defined]


def _check_pause():
    if _pause is not None and _pause.check_and_pause():
        sys.exit(_pp.EXIT_PAUSED)


class _ProgressManager:
    """Thread-safe checkpoint for scan recovery."""
    def __init__(self, checkpoint_file):
        self._file = Path(checkpoint_file)
        self._lock = threading.Lock()
        self._state = self._load()
    def _load(self):
        if self._file.exists():
            try:
                data = json.loads(self._file.read_text(encoding="utf-8"))
                data.setdefault("version", 1)
                data.setdefault("completed_phases", [])
                data.setdefault("phase_status", {})
                return data
            except Exception:
                pass
        return {"version": 1, "started": datetime.now(timezone.utc).isoformat(),
                "completed_phases": [], "phase_status": {}}
    def _save(self):
        self._file.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(self._file.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self._state, f, indent=2)
            os.replace(tmp, str(self._file))
        except Exception:
            try: os.unlink(tmp)
            except Exception: pass
    def is_phase_complete(self, phase):
        with self._lock:
            return phase in self._state.get("completed_phases", [])
    def set_phase_status(self, phase, status, label="", detail=""):
        with self._lock:
            self._state.setdefault("phase_status", {})[phase] = {
                "status": status, "label": label or phase,
                "detail": detail, "updated_at": datetime.now(timezone.utc).isoformat(),
            }
            if status == "complete":
                lst = self._state.setdefault("completed_phases", [])
                if phase not in lst:
                    lst.append(phase)
            self._save()
    def save_scan_state(self, state):
        with self._lock:
            self._state["scan_state"] = state
            self._state["version"] = 2
            self._state["checkpoint_ts"] = datetime.now(timezone.utc).isoformat()
            self._save()
    def load_scan_state(self):
        with self._lock:
            return self._state.get("scan_state", {})
    def has_resumable_state(self):
        with self._lock:
            return (self._state.get("version", 1) >= 2
                    and bool(self._state.get("scan_state")))
    def prepare_resume(self):
        with self._lock:
            ps = self._state.get("phase_status", {})
            for k, v in ps.items():
                if v.get("status") in ("running", "error"):
                    v["status"] = "pending"
                    v["updated_at"] = datetime.now(timezone.utc).isoformat()
            self._save()
            return dict(self._state)

_PM: "_ProgressManager | None" = None


from analyzers.system import SystemAnalyzer
from analyzers.hardening import HardeningAnalyzer
from analyzers.network import NetworkAnalyzer
from analyzers.users import UserAnalyzer
from analyzers.active_directory import ActiveDirectoryAnalyzer as ADAnalyzer
from analyzers.processes import ProcessAnalyzer
from analyzers.browsers import BrowserAnalyzer
from analyzers.remote_mgmt import RemoteManagementAnalyzer
from analyzers.server_software import ServerSoftwareAnalyzer
from analyzers.event_logs import EventLogAnalyzer
from analyzers.software import SoftwareAnalyzer
from analyzers.certificates import CertificateAnalyzer
from analyzers.compliance import ComplianceAnalyzer
from analyzers.credential_exposure import CredentialExposureAnalyzer
from analyzers.privilege_escalation import PrivilegeEscalationAnalyzer
from analyzers.persistence import PersistenceAnalyzer
from analyzers.adcs import ADCSAnalyzer
from analyzers.disk_storage import DiskStorageAnalyzer
from analyzers.hardware import HardwareInventoryAnalyzer

# Linux-family analyzers (consume the common Linux schema emitted by the
# family-specific collectors, e.g. dredge_collect_debian.sh).
from analyzers.linux_system import LinuxSystemAnalyzer
from analyzers.linux_accounts import LinuxAccountAnalyzer
from analyzers.linux_ssh import LinuxSSHAnalyzer
from analyzers.linux_network import LinuxNetworkAnalyzer
from analyzers.linux_kernel import LinuxKernelAnalyzer
from analyzers.linux_filesystem import LinuxFilesystemAnalyzer

from threat_intel.static_lists import ThreatIntelChecker

try:
    from intel_writer import write_intel_files as _write_intel
except ImportError:
    _write_intel = None
from threat_intel.api_enrichment import enrich_findings

try:
    from cmd_assembler import assemble as _cmd_assemble
except ImportError:
    _cmd_assemble = None


_FLUSH_DIR: Path | None = None
_FLUSH_FINDINGS: list = []

_fdb = None
_db_path = os.environ.get("PR0T31N_FINDINGS_DB") or os.path.join(os.getcwd(), "findings.db")
try:
    import sys as _s
    if "/opt/pr0t31n/shared" not in _s.path:
        _s.path.insert(0, "/opt/pr0t31n/shared")
    import pr0t31n_findings_db
    _fdb = pr0t31n_findings_db.FindingsDB(_db_path)
except Exception:
    _fdb = None
if _fdb and _ie:
    _ie.init_db(_fdb)


def _emit_collection_intel(data):
    """Emit all collection-derived intel immediately after data is loaded."""
    if not _ie or not isinstance(data, dict):
        return
    try:
        _sw = data.get("installed_software", [])
        if isinstance(_sw, list) and _sw:
            _sw_rows = [{"software": s.get("name", ""), "version": s.get("version", ""),
                         "publisher": s.get("publisher", ""), "install_date": s.get("install_date", ""),
                         "ip": "", "port": 0}
                        for s in _sw if isinstance(s, dict)]
            if _sw_rows:
                _ie.emit_intel("software", _sw_rows, bulk=True)
    except Exception:
        pass
    try:
        _svcs = data.get("services", [])
        if isinstance(_svcs, list) and _svcs:
            _svc_rows = [{"name": sv.get("name", ""), "display_name": sv.get("display_name", ""),
                          "state": sv.get("status", ""), "start_type": sv.get("start_type", ""),
                          "account": sv.get("start_account", "")}
                         for sv in _svcs if isinstance(sv, dict)]
            if _svc_rows:
                _ie.emit_intel("service", _svc_rows, bulk=True)
    except Exception:
        pass
    try:
        _ua = data.get("user_accounts", {})
        if isinstance(_ua, dict):
            _user_rows = [{"name": u.get("name", ""), "enabled": u.get("enabled", False),
                           "password_never_expires": u.get("password_never_expires", False),
                           "description": u.get("description", "")}
                          for u in _ua.get("local_users", []) if isinstance(u, dict)]
            if _user_rows:
                _ie.emit_intel("user", _user_rows, bulk=True)
            _admins = _ua.get("administrators_group", [])
            if isinstance(_admins, list) and _admins:
                _adm_rows = [{"name": (a if isinstance(a, str) else (a.get("name", "") if isinstance(a, dict) else "")),
                              "group": "Administrators"}
                             for a in _admins
                             if (a if isinstance(a, str) else (a.get("name", "") if isinstance(a, dict) else ""))]
                if _adm_rows:
                    _ie.emit_intel("admin_group_member", _adm_rows, bulk=True)
    except Exception:
        pass
    try:
        _op = data.get("open_ports", [])
        if isinstance(_op, list) and _op:
            _port_rows = [{"port": p.get("port", 0), "protocol": p.get("protocol", ""),
                           "state": p.get("state", ""), "process": p.get("process", "")}
                          for p in _op if isinstance(p, dict)]
            if _port_rows:
                _ie.emit_intel("open_port", _port_rows, bulk=True)
    except Exception:
        pass
    try:
        _nc = data.get("network_config", {})
        if isinstance(_nc, dict):
            _adap_rows = [{"description": a.get("description", ""), "ip_address": a.get("ip_address", ""),
                           "subnet": a.get("subnet", ""), "gateway": a.get("gateway", ""),
                           "mac_address": a.get("mac_address", ""), "dhcp_enabled": a.get("dhcp_enabled", False)}
                          for a in _nc.get("adapters", []) if isinstance(a, dict)]
            if _adap_rows:
                _ie.emit_intel("network_adapter", _adap_rows, bulk=True)
    except Exception:
        pass


def _flush_findings_to_disk():
    if _FLUSH_DIR is None:
        return
    try:
        (_FLUSH_DIR / "findings.json").write_text(
            json.dumps(_FLUSH_FINDINGS, indent=2, ensure_ascii=False),
            encoding="utf-8")
    except Exception:
        pass


def _log(msg, level="INFO"):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    line = f"[{ts}] {level} {msg}"
    print(line, file=sys.stderr)
    if MANAGED:
        payload = json.dumps({"ts": ts, "msg": msg, "level": level})
        print(f"__CRUCIBLE_LOG__:{payload}", flush=True)


def _status(phase, progress=0, detail="", status="running"):
    if MANAGED:
        payload = json.dumps({
            "phase": phase,
            "label": detail or phase,
            "status": status,
            "progress": progress,
            "ts": datetime.now(timezone.utc).isoformat(),
        })
        print(f"__CRUCIBLE_STATUS__:{payload}", flush=True)


def load_collection(path):
    p = Path(path)
    if not p.exists():
        print(f"ERROR: Collection file not found: {path}", file=sys.stderr)
        sys.exit(1)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        print(f"ERROR: Failed to parse collection file: {e}", file=sys.stderr)
        sys.exit(1)
    return data


def extract_os_info(data):
    si = data.get("system_info", {})
    return {
        "os_name": si.get("os_name", ""),
        "os_version": si.get("os_version", ""),
        "os_build": si.get("os_build", 0),
        "product_type": si.get("os_product_type", ""),
        "domain_role": si.get("domain_role", ""),
        "is_domain_joined": si.get("is_domain_joined", False),
    }


WINDOWS_ANALYZERS = [
    ("system", SystemAnalyzer),
    ("hardening", HardeningAnalyzer),
    ("network", NetworkAnalyzer),
    ("users", UserAnalyzer),
    ("active_directory", ADAnalyzer),
    ("processes", ProcessAnalyzer),
    ("browsers", BrowserAnalyzer),
    ("remote_mgmt", RemoteManagementAnalyzer),
    ("server_software", ServerSoftwareAnalyzer),
    ("event_logs", EventLogAnalyzer),
    ("software", SoftwareAnalyzer),
    ("certificates", CertificateAnalyzer),
    ("compliance", ComplianceAnalyzer),
    ("credential_exposure", CredentialExposureAnalyzer),
    ("privilege_escalation", PrivilegeEscalationAnalyzer),
    ("persistence", PersistenceAnalyzer),
    ("adcs", ADCSAnalyzer),
    ("disk_storage", DiskStorageAnalyzer),
    ("hardware", HardwareInventoryAnalyzer),
]

# Linux-family registry. The collector normalizes each family's package /
# network / firewall managers into one common schema, so these analyzers are
# family-agnostic and are reused by every Linux-family collector.
LINUX_ANALYZERS = [
    ("linux_system", LinuxSystemAnalyzer),
    ("linux_accounts", LinuxAccountAnalyzer),
    ("linux_ssh", LinuxSSHAnalyzer),
    ("linux_network", LinuxNetworkAnalyzer),
    ("linux_kernel", LinuxKernelAnalyzer),
    ("linux_filesystem", LinuxFilesystemAnalyzer),
]

_LINUX_FAMILIES = {"debian", "ubuntu", "rhel", "fedora", "centos", "arch",
                   "suse", "opensuse", "alpine", "linux"}


def _is_linux_collection(data):
    """True when the collection came from a Linux-family collector.

    Windows collections (dredge_collect.ps1) carry no ``platform`` key, so the
    default is Windows and existing collections are unaffected.
    """
    if not isinstance(data, dict):
        return False
    plat = str(data.get("platform", "")).strip().lower()
    fam = str(data.get("os_family", "")).strip().lower()
    return plat == "linux" or fam in _LINUX_FAMILIES


def run_analyzers(data, hostname, ip, os_info, threat_intel, skip=None):
    skip = set(skip or [])

    if _is_linux_collection(data):
        analyzer_classes = LINUX_ANALYZERS
        _log(f"Linux-family collection detected (os_family="
             f"{data.get('os_family', '?')}) — running Linux analyzers")
    else:
        analyzer_classes = WINDOWS_ANALYZERS

    all_findings = []
    analyzers_run = []
    analyzers_failed = []

    for name, cls in analyzer_classes:
        if name in skip:
            _log(f"Skipping analyzer: {name}")
            continue

        _ck_key = f"analyzer_{name}"
        if _PM is not None and _PM.is_phase_complete(_ck_key):
            _log(f"[✓] Analyzer {name} already complete — skipping")
            analyzers_run.append(name)
            continue

        _status("Analyzing", int(len(analyzers_run) / len(analyzer_classes) * 100), name)
        _log(f"Running analyzer: {name}")

        try:
            analyzer = cls(data, hostname, ip, os_info=os_info, threat_intel=threat_intel)
            findings = analyzer.analyze()
            all_findings.extend(findings)
            _FLUSH_FINDINGS.extend(findings)
            for _f in findings:
                if _fdb:
                    try:
                        _fdb.insert_finding(_f)
                    except Exception:
                        pass
            _flush_findings_to_disk()
            for _f in findings:
                if MANAGED:
                    try:
                        print(_CP_FINDING + json.dumps({
                            "title": _f.get("title", ""),
                            "ip": _f.get("ip", ""),
                            "port": _f.get("port", 0),
                            "hostname": _f.get("hostname", ""),
                            "risk": (_f.get("risk") or "INFO").upper(),
                            "description": _f.get("description", ""),
                            "sources": _f.get("sources", "dredge"),
                            "service": _f.get("service", ""),
                            "affected": _f.get("affected", ""),
                            "cves": _f.get("cves", ""),
                            "output_file": _f.get("output_file", ""),
                            "remediation": _f.get("remediation", ""),
                        }, ensure_ascii=False), flush=True)
                    except Exception:
                        pass
            analyzers_run.append(name)
            _log(f"  {name}: {len(findings)} findings")
            if _PM is not None:
                _PM.set_phase_status(_ck_key, "complete", f"Analyzer: {name}")
        except Exception as e:
            _log(f"Analyzer {name} failed: {e}", level="ERROR")
            analyzers_failed.append({"analyzer": name, "error": str(e)})

    return all_findings, analyzers_run, analyzers_failed


def build_summary(findings, hostname, ip, os_info, analyzers_run, analyzers_failed,
                  collection_ts, duration):
    risk_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        r = f.get("risk", "INFO").upper()
        if r in risk_counts:
            risk_counts[r] += 1

    return {
        "tool": "dredge",
        "version": VERSION,
        "hostname": hostname,
        "ip": ip,
        "os_name": os_info.get("os_name", ""),
        "os_version": os_info.get("os_version", ""),
        "is_domain_joined": os_info.get("is_domain_joined", False),
        "collection_timestamp": collection_ts,
        "analysis_timestamp": datetime.now(timezone.utc).isoformat(),
        "analysis_duration_seconds": round(duration, 2),
        "total_findings": len(findings),
        "risk_breakdown": risk_counts,
        "analyzers_run": analyzers_run,
        "analyzers_failed": analyzers_failed,
    }


def write_findings_json(findings, path):
    Path(path).write_text(json.dumps(findings, indent=2), encoding="utf-8")


def write_findings_csv(findings, path):
    if not findings:
        Path(path).write_text("", encoding="utf-8")
        return
    fields = [
        "id", "catalogue_id", "title", "risk", "ip", "port", "hostname",
        "description", "impact", "remediation", "cves", "service",
        "confidence", "remediation_effort", "datetime",
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for finding in findings:
            row = {}
            for k in fields:
                v = finding.get(k, "")
                if isinstance(v, (list, dict)):
                    v = json.dumps(v)
                row[k] = v
            writer.writerow(row)


def write_output(findings, summary, output_dir, client_short=None, data=None):
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    findings_json = out / "findings.json"
    findings_csv = out / "findings.csv"
    summary_json = out / "summary.json"

    if _ie and data:
        try:
            _sw = data.get("installed_software", [])
            if isinstance(_sw, list) and _sw:
                _sw_rows = []
                for _s in _sw:
                    if isinstance(_s, dict):
                        _sw_rows.append({
                            "software": _s.get("name", ""),
                            "version": _s.get("version", ""),
                            "publisher": _s.get("publisher", ""),
                            "install_date": _s.get("install_date", ""),
                            "ip": "",
                            "port": 0,
                        })
                if _sw_rows:
                    _ie.emit_intel("software", _sw_rows, bulk=True)
        except Exception:
            pass
        try:
            _svcs = data.get("services", [])
            if isinstance(_svcs, list) and _svcs:
                _svc_rows = []
                for _sv in _svcs:
                    if isinstance(_sv, dict):
                        _svc_rows.append({
                            "name": _sv.get("name", ""),
                            "display_name": _sv.get("display_name", ""),
                            "state": _sv.get("status", ""),
                            "start_type": _sv.get("start_type", ""),
                            "account": _sv.get("start_account", ""),
                        })
                if _svc_rows:
                    _ie.emit_intel("service", _svc_rows, bulk=True)
        except Exception:
            pass
        try:
            _ua = data.get("user_accounts", {})
            if isinstance(_ua, dict):
                _user_rows = []
                for _u in _ua.get("local_users", []):
                    if isinstance(_u, dict):
                        _user_rows.append({
                            "name": _u.get("name", ""),
                            "enabled": _u.get("enabled", False),
                            "password_never_expires": _u.get("password_never_expires", False),
                            "description": _u.get("description", ""),
                        })
                if _user_rows:
                    _ie.emit_intel("user", _user_rows, bulk=True)
                _admins = _ua.get("administrators_group", [])
                if isinstance(_admins, list) and _admins:
                    _adm_rows = []
                    for _a in _admins:
                        _name = _a if isinstance(_a, str) else (_a.get("name", "") if isinstance(_a, dict) else "")
                        if _name:
                            _adm_rows.append({"name": _name, "group": "Administrators"})
                    if _adm_rows:
                        _ie.emit_intel("admin_group_member", _adm_rows, bulk=True)
        except Exception:
            pass
        try:
            _op = data.get("open_ports", [])
            if isinstance(_op, list) and _op:
                _port_rows = []
                for _p in _op:
                    if isinstance(_p, dict):
                        _port_rows.append({
                            "port": _p.get("port", 0),
                            "protocol": _p.get("protocol", ""),
                            "state": _p.get("state", ""),
                            "process": _p.get("process", ""),
                        })
                if _port_rows:
                    _ie.emit_intel("open_port", _port_rows, bulk=True)
        except Exception:
            pass
        try:
            _nc = data.get("network_config", {})
            if isinstance(_nc, dict):
                _adap_rows = []
                for _a in _nc.get("adapters", []):
                    if isinstance(_a, dict):
                        _adap_rows.append({
                            "description": _a.get("description", ""),
                            "ip_address": _a.get("ip_address", ""),
                            "subnet": _a.get("subnet", ""),
                            "gateway": _a.get("gateway", ""),
                            "mac_address": _a.get("mac_address", ""),
                            "dhcp_enabled": _a.get("dhcp_enabled", False),
                        })
                if _adap_rows:
                    _ie.emit_intel("network_adapter", _adap_rows, bulk=True)
        except Exception:
            pass

    write_findings_json(findings, findings_json)
    write_findings_csv(findings, findings_csv)
    summary_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    if _us:
        try:
            meta = _us.make_meta(
                tool="dredge",
                version=VERSION,
                client_short=client_short or "unknown",
            )
            _us.write_meta(meta, out / "meta.json")
        except Exception:
            pass

    if _write_intel is not None:
        try:
            written = _write_intel(data, out)
            for fn in written:
                _log(f"  {fn}: written")
        except Exception:
            pass

    _log(f"Output written to {out}")
    _log(f"  findings.json: {len(findings)} findings")
    _log(f"  findings.csv: {len(findings)} rows")
    _log(f"  summary.json: written")

    return str(findings_json)


def main():
    parser = argparse.ArgumentParser(
        description=f"Dredge v{VERSION} — Windows & Linux Endpoint Security Auditor")
    parser.add_argument("--collection", "-c",
                        help="Path to collection JSON or CMD collection directory")
    parser.add_argument("--winrm-host",
                        help="Target hostname/IP for WinRM remote collection")
    parser.add_argument("--winrm-user",
                        help="WinRM username")
    parser.add_argument("--winrm-pass",
                        help="WinRM password")
    parser.add_argument("--winrm-port", type=int, default=5985,
                        help="WinRM port (default: 5985)")
    parser.add_argument("--winrm-ssl", action="store_true",
                        help="Use HTTPS for WinRM")
    parser.add_argument("--ip", default="",
                        help="Target IP address (overrides collection data)")
    parser.add_argument("--hostname", default="",
                        help="Target hostname (overrides collection data)")
    parser.add_argument("--output-dir", "-o", default=".",
                        help="Output directory for results")
    parser.add_argument("--client", default="",
                        help="Client short name for universal output structure")
    parser.add_argument("--skip-analyzers", nargs="*", default=[],
                        help="Analyzer modules to skip")
    parser.add_argument("--skip-enrichment", action="store_true",
                        help="Skip threat intel API enrichment")
    parser.add_argument("--vt-api-key", default="",
                        help="VirusTotal API key for enrichment")
    parser.add_argument("--abuseipdb-key", default="",
                        help="AbuseIPDB API key for enrichment")
    parser.add_argument("--no-hash", action="store_true",
                        help="Skip process hash checking (passed to remote collection)")
    parser.add_argument("--json", action="store_true",
                        help="Output findings as JSON to stdout")
    parser.add_argument("--parse-seatbelt",
                        help="Path to Seatbelt JSON output to ingest")
    parser.add_argument("--parse-winpeas",
                        help="Path to WinPEAS output to ingest")
    parser.add_argument("--parse-hardeningkitty",
                        help="Path to HardeningKitty CSV output to ingest")
    parser.add_argument("--parse-bloodhound",
                        help="Path to SharpHound JSON export directory to ingest")
    parser.add_argument("--parse-pingcastle",
                        help="Path to PingCastle XML report to ingest")
    parser.add_argument("--parse-privesccheck",
                        help="Path to PrivescCheck JSON output to ingest")
    parser.add_argument("--version", "-V", action="version",
                        version=f"Dredge v{VERSION}")

    args = parser.parse_args()

    _log(f"Dredge v{VERSION} starting")
    _status("Starting", 0, f"Dredge v{VERSION}")
    start_time = datetime.now(timezone.utc)

    global _pause, _PM
    _out_dir = Path(args.output_dir).resolve()
    _out_dir.mkdir(parents=True, exist_ok=True)
    global _FLUSH_DIR
    _FLUSH_DIR = _out_dir

    _PM = _ProgressManager(_out_dir / "checkpoint.json")
    _PM.prepare_resume()

    if _pp is not None:
        _pause = _pp.PauseManager(_out_dir, "dredge")
        _pause.start_watcher(grace_period=60)
        _pause.log_run_type(False)

    # Load collection data
    if args.collection:
        coll_path = Path(args.collection)
        if coll_path.is_dir():
            if _cmd_assemble is None:
                print("ERROR: cmd_assembler.py not found — cannot parse CMD collection directory",
                      file=sys.stderr)
                sys.exit(1)
            _log(f"Assembling CMD collection from {args.collection}")
            _status("Assembling", 0, "Parsing CMD collection directory")
            data = _cmd_assemble(str(coll_path))
            assembled_json = coll_path / "collection.json"
            assembled_json.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
            _log(f"CMD collection assembled: {len(data.get('sections_collected', []))} sections")
        else:
            _log(f"Loading collection from {args.collection}")
            data = load_collection(args.collection)
    elif args.winrm_host:
        _log(f"Running remote collection against {args.winrm_host}")
        _status("Collecting", 0, f"WinRM to {args.winrm_host}")
        if not args.winrm_user or not args.winrm_pass:
            print("ERROR: --winrm-user and --winrm-pass required for remote mode",
                  file=sys.stderr)
            sys.exit(1)
        from remote import run_remote_collection
        data = run_remote_collection(
            args.winrm_host, args.winrm_user, args.winrm_pass,
            port=args.winrm_port, use_ssl=args.winrm_ssl,
            no_hash=args.no_hash, output_dir=args.output_dir,
        )
        if not data:
            sys.exit(1)
    else:
        print("ERROR: Specify --collection <path> or --winrm-host <host>",
              file=sys.stderr)
        sys.exit(1)

    hostname = args.hostname or data.get("hostname", "unknown")
    if args.ip:
        ip = args.ip
    else:
        addrs = data.get("system_info", {}).get("ip_addresses", [])
        ip = addrs[0].get("ip_address", "") if addrs and isinstance(addrs[0], dict) else ""
    if not ip:
        ip = hostname

    os_info = extract_os_info(data)
    collection_ts = data.get("collection_timestamp", start_time.isoformat())

    _log(f"Target: {hostname} ({ip})")
    _log(f"OS: {os_info.get('os_name', 'Unknown')}")
    _log(f"Domain joined: {os_info.get('is_domain_joined', False)}")

    if _ie:
        try:
            _si = data.get("system_info", {})
            if isinstance(_si, dict):
                _ie.emit_intel("endpoint_status", {
                    "hostname": hostname,
                    "ip": ip,
                    "os_name": os_info.get("os_name", ""),
                    "os_version": os_info.get("os_version", ""),
                    "os_build": os_info.get("os_build", 0),
                    "domain_joined": os_info.get("is_domain_joined", False),
                    "domain_name": _si.get("domain", ""),
                    "domain_role": os_info.get("domain_role", ""),
                    "uptime_days": _si.get("uptime_days", 0),
                    "secure_boot": _si.get("secure_boot", False),
                    "collector_method": data.get("collector_method", ""),
                })
        except Exception:
            pass

    _emit_collection_intel(data)

    # Initialize threat intelligence
    _status("Analyzing", 5, "Loading threat intelligence")
    ti = ThreatIntelChecker()
    _log(f"Threat intel loaded: {ti.stats()}")

    _check_pause()

    # Run analyzers
    if _PM is not None and _PM.is_phase_complete("analyzers"):
        _log("[✓] Analyzers already complete — loading prior findings from disk")
        _prior_findings_path = _out_dir / "findings.json"
        if _prior_findings_path.exists():
            try:
                findings = json.loads(_prior_findings_path.read_text(encoding="utf-8"))
            except Exception:
                findings = []
        else:
            findings = []
        analyzers_run = []
        analyzers_failed = []
    else:
        _status("Analyzing", 10, "Running security analyzers")
        findings, analyzers_run, analyzers_failed = run_analyzers(
            data, hostname, ip, os_info, ti, skip=args.skip_analyzers)
        if _PM is not None:
            _PM.set_phase_status("analyzers", "complete", "Security Analyzers")

    _check_pause()

    # External tool parser ingestion
    if _PM is not None and _PM.is_phase_complete("ext_parsers"):
        _log("[✓] External parser ingestion already complete — skipping")
        _ext_parsers = {}
    else:
        _ext_parsers = {
            "seatbelt": ("parsers.seatbelt", "SeatbeltParser", args.parse_seatbelt),
            "winpeas": ("parsers.winpeas", "WinPEASParser", args.parse_winpeas),
            "hardeningkitty": ("parsers.hardeningkitty", "HardeningKittyParser", args.parse_hardeningkitty),
            "bloodhound": ("parsers.bloodhound", "BloodHoundParser", args.parse_bloodhound),
            "pingcastle": ("parsers.pingcastle", "PingCastleParser", args.parse_pingcastle),
            "privesccheck": ("parsers.privesccheck", "PrivescCheckParser", args.parse_privesccheck),
        }
    for pname, (mod_path, cls_name, fpath) in _ext_parsers.items():
        if not fpath:
            continue
        if not Path(fpath).exists():
            _log(f"  {pname}: file not found: {fpath}", level="ERROR")
            continue
        _log(f"Ingesting {pname} output from {fpath}")
        _status("Parsing", 75, f"Ingesting {pname}")
        try:
            import importlib
            mod = importlib.import_module(mod_path)
            parser_cls = getattr(mod, cls_name)
            p = parser_cls(fpath, hostname=hostname, ip=ip)
            ext_findings = p.parse()
            findings.extend(ext_findings)
            _FLUSH_FINDINGS.extend(ext_findings)
            if _fdb:
                for _ef in ext_findings:
                    try:
                        _fdb.insert_finding(_ef)
                    except Exception:
                        pass
            _flush_findings_to_disk()
            _log(f"  {pname}: {len(ext_findings)} findings ingested")
        except Exception as e:
            _log(f"  {pname} parser failed: {e}", level="ERROR")
    if _ext_parsers and _PM is not None:
        _PM.set_phase_status("ext_parsers", "complete", "External Parser Ingestion")

    # API enrichment
    if not args.skip_enrichment and (args.vt_api_key or args.abuseipdb_key):
        _status("Enriching", 80, "API threat intel enrichment")
        _log("Running API enrichment...")
        findings = enrich_findings(
            findings,
            vt_api_key=args.vt_api_key,
            abuseipdb_key=args.abuseipdb_key,
        )

    end_time = datetime.now(timezone.utc)
    duration = (end_time - start_time).total_seconds()

    summary = build_summary(
        findings, hostname, ip, os_info,
        analyzers_run, analyzers_failed,
        collection_ts, duration,
    )

    # Output
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        findings_path = write_output(
            findings, summary, args.output_dir, client_short=args.client, data=data)

    if _pause is not None:
        _pause.write_stop_reason("completed", "all_phases_done")

    _status("Complete", 100, f"{len(findings)} findings", status="complete")
    _log(f"Analysis complete: {len(findings)} findings in {duration:.1f}s")

    # Summary to stderr
    rc = summary["risk_breakdown"]
    print(f"\nDredge v{VERSION} — Analysis Complete", file=sys.stderr)
    print(f"  Target   : {hostname} ({ip})", file=sys.stderr)
    print(f"  OS       : {os_info.get('os_name', 'Unknown')}", file=sys.stderr)
    print(f"  Duration : {duration:.1f}s", file=sys.stderr)
    print(f"  Findings : {len(findings)} total", file=sys.stderr)
    print(f"    CRITICAL : {rc['CRITICAL']}", file=sys.stderr)
    print(f"    HIGH     : {rc['HIGH']}", file=sys.stderr)
    print(f"    MEDIUM   : {rc['MEDIUM']}", file=sys.stderr)
    print(f"    LOW      : {rc['LOW']}", file=sys.stderr)
    print(f"    INFO     : {rc['INFO']}", file=sys.stderr)
    if analyzers_failed:
        print(f"  Failed   : {len(analyzers_failed)} analyzer(s)", file=sys.stderr)

    if MANAGED:
        payload = json.dumps({
            "findings_path": str(Path(args.output_dir) / "findings.json"),
            "summary_path": str(Path(args.output_dir) / "summary.json"),
            "total_findings": len(findings),
            "risk_breakdown": rc,
        })
        print(f"__CRUCIBLE_RESULT__:{payload}", flush=True)


if __name__ == "__main__":
    main()
