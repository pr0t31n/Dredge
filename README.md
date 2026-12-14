<details>
<summary><strong>FULL DISCLOSURE</strong> — AI Development & Legal Notice</summary>

---

### AI Development Disclosure

This tool is part of the **pr0t31n toolkit**, a collection of security testing and penetration testing automation tools. The toolkit was created through AI-assisted development, guided by the professional experience and domain expertise of a cybersecurity consultant and penetration tester. Ya, I named it after myself - but to be fair, AI is horrible at naming things.

**The pr0t31n toolkit exists to serve two purposes:**

1. **Automate repetitive penetration testing workflow steps.** Security assessments involve significant amounts of repetitive, procedural work — running sequential tool chains, parsing outputs, correlating findings across tools, and managing engagement data. Automating these steps frees testers to focus on the work that requires human judgment: manual testing, creative attack paths, analysis, and reporting.

2. **Demonstrate the benefits and failures of AI-assisted development.** This toolkit is a real-world case study in building production security tooling with AI assistance. It demonstrates both what AI-assisted development can accomplish and where it falls short. The quality of AI-generated code varies significantly — between context refreshes, the output can range from senior/principal-level software engineering to the work of a still-in-school intern. This inconsistency is itself part of the demonstration.

In the interest of transparency, every tool in the pr0t31n toolkit carries this disclosure. The creator believes that AI-assisted development should be acknowledged openly, not concealed. Users, reviewers, and anyone examining this code should know how it was built so they can evaluate it accordingly.

---

### Legal & Authorization Notice

> **⚠ WARNING: AUTHORIZED USE ONLY**

This tool is designed and intended **exclusively** for use in **authorized security testing engagements**. "Authorized" means **all** of the following conditions are met:

- **Explicit Written Permission.** You possess explicit, documented, written authorization from the owner or authorized representative of the target system(s), network(s), or application(s) to conduct security testing. Verbal agreements are not sufficient.
- **Defined Scope.** The authorization clearly defines the scope of testing, including which systems, networks, IP ranges, applications, and/or endpoints are included. You must not exceed the boundaries of this defined scope under any circumstances.
- **Defined Timeframe.** The authorization specifies the dates and times during which testing is permitted. Testing outside the authorized window is unauthorized testing.
- **Rules of Engagement.** You are operating under a set of rules of engagement (RoE) or equivalent governing document that establishes acceptable testing methods, escalation procedures, emergency contacts, and any restrictions or exclusions.
- **Legal Compliance.** Your testing complies with all applicable local, state, national, and international laws and regulations, including but not limited to the Computer Fraud and Abuse Act (CFAA), the General Data Protection Regulation (GDPR), and equivalent legislation in your jurisdiction.

**Prohibited uses** include but are not limited to: unauthorized access to or testing of any system; testing against systems without explicit written authorization; any activity that violates applicable laws; use for malicious purposes including data theft, extortion, sabotage, or disruption of services; distribution intended to facilitate unauthorized access; and use without a clear legal basis.

**THIS TOOL IS PROVIDED "AS IS," WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, AND NONINFRINGEMENT.**

The creator(s) and contributor(s) accept no responsibility or liability for any damage, loss, legal consequence, or other harm resulting from the use or misuse of this tool — including damage to systems or data, legal penalties or prosecution, loss of data or revenue, and any direct, indirect, incidental, special, consequential, or punitive damages.

**By using this tool, you acknowledge that you are solely responsible for ensuring that your use is authorized, lawful, and within the defined scope of your engagement. You assume all risk associated with the use of this tool.**

Security testing is a professional discipline with significant ethical and legal obligations. Users operating in a professional capacity are expected to adhere to the standards and codes of conduct established by recognized industry bodies, including PTES, OWASP, NIST, and any certifying body under which they hold credentials.

---

</details>

# Dredge — Windows & Linux Endpoint Security Auditor

Collector + analyzer tool for auditing endpoint security posture across
**Windows** and **Debian-family Linux** (Debian, Ubuntu, and other apt/dpkg +
systemd distributions):

1. **Collectors** — run on the target host and write a single JSON file:
   - **Windows:** `dredge_collect.ps1` (PowerShell) — 26 data categories.
   - **Debian/Ubuntu:** `dredge_collect_debian.sh` (bash, stdlib-only) — 17
     data sections. Read-only (no config change).
2. **Python Analyzer** (`dredge.py`) — parses the collection JSON, auto-detects
   the platform (via the collection's `platform`/`os_family` marker; Windows is
   the default for markerless collections), and runs the matching analyzer
   registry: **19 Windows analyzers → 150+ findings** or **6 Linux analyzers →
   37 findings**, mapped to CIS Benchmarks, DISA STIGs and NIST frameworks.

**Family-based Linux collectors.** Linux distributions differ in package
managers (apt/dnf/pacman/zypper), service and network managers, and firewalls,
so collection is split *by family*. Each family collector normalizes its host
into one **common Linux schema**; the Linux analyzers read that schema and are
therefore family-agnostic and shared across every future Linux collector
(`dredge_collect_debian.sh` is the first). To add a family, add a collector that
emits the common schema — no analyzer changes are needed for checks the schema
already covers.

> **[View full documentation on the Codex Wiki](https://wiki.pr0t31n.com/tools/dredge)** — detailed features, CLI reference, findings catalogue, and integration guides.

## Requirements

- **Windows collector**: PowerShell 5.1+ (Windows 7 SP1 through Windows Server 2025)
- **Debian collector**: bash + coreutils on the target (Debian/Ubuntu and
  derivatives); uses `dpkg-query`, `systemctl`, `ss`, `ip`, `sysctl`, `find`,
  `getent`, `stat`. Optional tools (`ufw`/`nft`/`iptables`, `aa-status`,
  `mokutil`, `auditd`) enrich specific sections and degrade to honest-skip when
  absent. Runs as any user; run as **root** for the fullest data
  (shadow/sudoers, `sshd -T`, auditd state).
- **Analyzer**: Python 3.10+, Linux/macOS/Windows
- **Remote mode**: pywinrm (installed via `requirements.txt`) — Windows only

## Installation

```bash
cd /opt/pr0t31n/Dredge
python3 install.py
```

## Quick Start

### Option 1: Import Mode (recommended)

1. Copy `dredge_collect.ps1` and `dredge_collect.bat` to the target Windows machine.
2. Run the collector (as Administrator for full data):
   ```cmd
   dredge_collect.bat
   ```
3. Transfer the output JSON (`dredge_collection_<hostname>_<timestamp>.json`) to the analysis machine.
4. Run the analyzer:
   ```bash
   python3 dredge.py --collection /path/to/dredge_collection_HOST_20261008.json \
                      --output-dir /path/to/output \
                      --client ACME
   ```

### Option 1b: Debian/Ubuntu Import Mode

1. Copy `dredge_collect_debian.sh` to the target Linux host.
2. Run the collector (as root for the fullest data — shadow/sudoers/`sshd -T`):
   ```bash
   sudo bash ./dredge_collect_debian.sh -o /tmp
   ```
   It writes `dredge_collection_<hostname>_<timestamp>.json` and prints the path.
   It is **read-only**: it changes no configuration (`apt-get -s` is
   simulate-only); the only write is its own output JSON.
3. Transfer the JSON to the analysis machine and run the analyzer exactly as for
   Windows — the platform is auto-detected:
   ```bash
   python3 dredge.py --collection /path/to/dredge_collection_HOST_20261214.json \
                      --output-dir /path/to/output --client ACME
   ```

### Option 2: Remote Mode (WinRM)

```bash
python3 dredge.py --winrm-host 10.0.0.50 \
                   --winrm-user Administrator \
                   --winrm-pass 'P@ssw0rd' \
                   --output-dir /path/to/output \
                   --client ACME
```

### Option 3: Crucible v2 Managed

Add Dredge to a Crucible project with "Endpoint Security" scope. Configure collection file path or WinRM credentials in the tool settings panel.

## CLI Reference

All flags accepted by `dredge.py`:

| Flag | Short | Type / Default | Description |
|------|-------|----------------|-------------|
| `--collection` | `-c` | string | Path to collection JSON or CMD collection directory |
| `--winrm-host` | | string | Target hostname/IP for WinRM remote collection |
| `--winrm-user` | | string | WinRM username |
| `--winrm-pass` | | string | WinRM password |
| `--winrm-port` | | int / `5985` | WinRM port |
| `--winrm-ssl` | | flag | Use HTTPS for WinRM |
| `--ip` | | string / `""` | Target IP address (overrides collection data) |
| `--hostname` | | string / `""` | Target hostname (overrides collection data) |
| `--output-dir` | `-o` | string / `.` | Output directory for results |
| `--client` | | string / `""` | Client short name for universal output structure |
| `--skip-analyzers` | | list / `[]` | Analyzer modules to skip (space-separated names) |
| `--skip-enrichment` | | flag | Skip threat intel API enrichment |
| `--vt-api-key` | | string / `""` | VirusTotal API key for enrichment |
| `--abuseipdb-key` | | string / `""` | AbuseIPDB API key for enrichment |
| `--no-hash` | | flag | Skip process hash checking (passed to remote collection) |
| `--json` | | flag | Output findings as JSON to stdout |
| `--parse-seatbelt` | | string | Path to Seatbelt JSON output to ingest |
| `--parse-winpeas` | | string | Path to WinPEAS output to ingest |
| `--parse-hardeningkitty` | | string | Path to HardeningKitty CSV output to ingest |
| `--parse-bloodhound` | | string | Path to SharpHound JSON export directory to ingest |
| `--parse-pingcastle` | | string | Path to PingCastle XML report to ingest |
| `--parse-privesccheck` | | string | Path to PrivescCheck JSON output to ingest |
| `--version` | `-V` | flag | Print version and exit |

**Notes:**
- Either `--collection` or `--winrm-host` is required. When `--winrm-host` is given, `--winrm-user` and `--winrm-pass` are also required.
- The `--parse-*` flags can be combined with `--collection` or `--winrm-host` to merge third-party tool output into the analysis.
- `--ip` and `--hostname` override the values detected in the collection data; useful when the collector ran on a host with a different internal name.
- `--skip-analyzers` accepts module names: `system`, `hardening`, `network`, `users`, `active_directory`, `processes`, `browsers`, `remote_mgmt`, `server_software`, `event_logs`, `software`, `certificates`, `compliance`, `credential_exposure`, `privilege_escalation`, `persistence`, `adcs`, `disk_storage`, `hardware`.

## PowerShell Collector Modules (26)

| Module | Data Collected |
|--------|---------------|
| SystemInfo | OS version, build, edition, architecture, domain, hardware, TPM |
| WindowsUpdate | Update history, pending updates, WSUS config, service status |
| InstalledSoftware | Registry enumeration (HKLM + HKCU + Wow6432Node) |
| NetworkConfig | Adapters, IPs, DNS, routes, ARP, proxy |
| OpenPorts | TCP/UDP listeners mapped to processes |
| ActiveConnections | Established connections with remote IP, process, user |
| Firewall | Profile status, all rules, log config |
| Processes | Running processes with path, cmdline, hash, owner |
| Services | All services with startup type, account, binary path |
| ScheduledTasks | Tasks with actions, triggers, principal, run history |
| UserAccounts | Local users, groups, memberships, password policy |
| SecurityPolicy | Audit policy, user rights, security options |
| RegistryHardening | 40+ security registry keys (UAC, SMB, NTLM, WDigest, etc.) |
| ActiveDirectory | Domain, forest, DCs, trusts, SPNs, delegation, LDAP config |
| Certificates | Machine + user stores: expired, weak, self-signed |
| Shares | Network shares and permissions |
| BrowserChrome | Extensions, proxy, security settings, bookmarks |
| BrowserEdge | Same as Chrome (Chromium-based) |
| BrowserFirefox | Extensions, proxy, bookmarks |
| ServerSoftware | IIS, SQL Server, Exchange, DHCP/DNS, Hyper-V |
| RemoteManagement | RDP, WinRM, SSH, TeamViewer, AnyDesk, etc. |
| CloudSoftware | OneDrive, Azure AD Connect, AWS SSM, GCP agent |
| EventLogs | Security, System, PowerShell (last 7 days) |
| StartupItems | Registry Run keys, startup folders |
| BitLocker | Encryption status per drive |
| WindowsBackup | Backup config and schedule |

## Analyzer Modules (19)

| Module | Prefix | Findings | Key Checks |
|--------|--------|----------|------------|
| System | DR-SYS | 10 | EOL OS, missing updates, no backup, BitLocker |
| Hardening | DR-HDN | 25 | UAC, SMBv1, NTLM, WDigest, LSA, Defender |
| Network | DR-NET | 4 | Firewall disabled, high-risk ports, malicious IPs |
| Users | DR-USR | 6 | Weak password policy, excessive admins, guest account |
| Active Directory | DR-AD | 20 | Kerberoastable, delegation, stale accounts, GPP creds |
| Processes | DR-PRC | 8 | Malicious processes, unquoted paths, suspicious tasks |
| Browsers | DR-BRW | 8 | Malicious extensions, outdated browser, proxy |
| Remote Mgmt | DR-RMT | 5 | Unauthorized RMT, RDP without NLA |
| Server Software | DR-SRV | 4 | IIS default config, SQL weak auth |
| Event Logs | DR-EVT | 6 | Log cleared, brute force, suspicious PowerShell |
| Software | DR-SFT | 4 | EOL software, known vulnerable versions |
| Certificates | DR-CRT | 4 | Expired, weak, self-signed in trusted |
| Compliance | DR-CMP | 5 | CIS/STIG aggregate scores |
| Credential Exposure | DR-CRED | 10 | WiFi passwords, saved sessions, GPP cpassword, cloud creds, SSH keys |
| Privilege Escalation | DR-PRIV | 6 | AlwaysInstallElevated, modifiable service binaries, DLL hijacking, token privileges |
| Persistence | DR-PERS | 8 | WMI subscriptions, COM hijacking, AppInit DLLs, print monitors |
| ADCS | DR-ADCS | 6 | ESC1-ESC6 certificate template misconfigurations |
| Disk & Storage | DR-DISK | 12 | Disk health, unencrypted volumes, recovery partitions, storage capacity |
| Hardware | DR-HW | 3 | GPU issues, firmware status, hardware inventory |

## Linux Analyzer Modules (6) — Debian-family collections

Selected automatically for collections carrying `platform: linux`. All findings
use the `DR-LNX-*` prefix.

| Module | Skip name | Key Checks |
|--------|-----------|------------|
| Linux System | `linux_system` | Unsupported release (EOL), pending security updates, unattended-upgrades, time sync, persistent logging, auditd |
| Linux Accounts | `linux_accounts` | Multiple UID 0, empty passwords, passwordless sudo (NOPASSWD), system accounts with login shells, password policy, sudo membership |
| Linux SSH | `linux_ssh` | PermitRootLogin, PasswordAuthentication, PermitEmptyPasswords, X11Forwarding, MaxAuthTries, LoginGraceTime |
| Linux Network | `linux_network` | No/weak host firewall, IP forwarding, cleartext/legacy listeners (Telnet/FTP/rsh/NFS), insecure packages |
| Linux Kernel | `linux_kernel` | sysctl hardening (ASLR, kptr/dmesg restrict, redirects, suid_dumpable…), unneeded modules, AppArmor/MAC |
| Linux Filesystem | `linux_filesystem` | /etc/shadow perms, /tmp separation & mount options, world-writable dirs, unexpected SUID, world-writable cron, GRUB password |

### Debian Collector Sections (17)

`system_info`, `installed_software`, `updates`, `services`, `open_ports`,
`network_config`, `firewall`, `users`, `ssh_config`, `kernel_hardening`,
`filesystem`, `cron`, `logging`, `modules`, `insecure_packages`, `apparmor`,
`boot`. Each is independently skippable via `--skip "s1 s2"`, and the output
JSON records `sections_collected` / `sections_skipped` / `sections_failed` so
the analyzer honest-skips checks whose evidence was not gathered.

## Output Files

| File | Description |
|------|-------------|
| `meta.json` | Tool identity and engagement metadata |
| `findings.json` | All findings (pr0t31n universal schema v1.1) |
| `findings.csv` | CSV mirror of findings |
| `summary.json` | Aggregated statistics |
| `scan.log` | Human-readable timestamped log |
| `scan.log.json` | Machine-readable JSON log |
| `errors.log` | Error-level entries only |
| `endpoint_status.json` | System overview for Intelligence tab |
| `software_inventory.json` | Full software list |
| `ad_assessment.json` | Active Directory assessment data |
| `browser_audit.json` | Browser security details |
| `network_posture.json` | Network/firewall/connection summary |

## Threat Intelligence

- **Static lists**: Bundled known-bad processes, IPs, and browser extensions (offline-capable)
- **API enrichment** (optional): VirusTotal hash lookups, AbuseIPDB IP reputation
  ```bash
  python3 dredge.py --collection data.json --vt-api-key YOUR_VT_KEY --abuseipdb-key YOUR_AIPDB_KEY
  ```

## Compliance Frameworks

Findings are mapped to:
- CIS Benchmarks (Windows Desktop + Server)
- DISA STIGs (Windows general + Server)
- Microsoft Security Baselines
- NIST 800-53, 800-171, CSF 2.0
- PCI DSS 4.0
- ISO 27001/27002
- MITRE ATT&CK

## Crucible v2 Integration

- Scope type: `endpoint`
- Tool key: `DG`
- Intelligence tabs: Status, System Overview, Hardening Assessment, Software Inventory, Active Directory, Network Posture, Browser Security
- Protocol tokens: `__CRUCIBLE_STATUS__`, `__CRUCIBLE_LOG__`, `__CRUCIBLE_RESULT__`
