#!/usr/bin/env python3
"""Scaffold findings_catalogue.json entries for any catalogue_id that an analyzer
emits via self._add_finding(...) but that is not yet documented in the catalogue.

The catalogue is a CURATED reference library (hand-enriched compliance mappings),
NOT generated from code, so this script only ADDS missing ids — it never rewrites
or removes an existing, curated entry. Fields the _add_finding call carries
(title, risk, description, impact, remediation, cwe, cvss, mitre_attack, nist…)
are copied in; everything the code does not carry is left empty for later curation.

  python3 scripts/gen_missing_catalogue.py          # add missing entries
  python3 scripts/gen_missing_catalogue.py --check   # exit 1 if any id is missing
"""
import ast, json, sys, glob, os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAT = os.path.join(REPO, "findings_catalogue.json")

# positional order of _add_finding(self, catalogue_id, title, risk, description, impact, remediation, **kw)
POS = ["catalogue_id", "title", "risk", "description", "impact", "remediation"]
# full 33-key schema every catalogue entry must carry
SCHEMA_KEYS = ["id", "title", "aliases", "source_tools", "risk", "description", "impact",
    "cwe", "cve_examples", "cvss_v3_base", "cvss_vector", "nessus_plugin_ids", "qualys_qids",
    "owasp_web", "owasp_api", "nist_csf2", "nist_800_53", "nist_800_171", "pci_dss_4",
    "iso_27001", "iso_27002", "soc2", "hitrust", "gdpr", "mitre_attack", "searchsploit_terms",
    "metasploit_modules", "kev", "remediation_brief", "remediation_component",
    "remediation_category", "remediation_effort", "validation_tools"]


def _lit(node):
    """Best-effort literal from an AST node; f-strings become readable templates."""
    if node is None:
        return None
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.JoinedStr):  # f-string
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                parts.append(str(v.value))
            else:
                parts.append("{…}")
        return "".join(parts)
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_lit(e) for e in node.elts]
    if isinstance(node, ast.Dict):
        return {_lit(k): _lit(v) for k, v in zip(node.keys, node.values)}
    return None


def extract_calls():
    out = {}
    for f in glob.glob(os.path.join(REPO, "analyzers", "**", "*.py"), recursive=True):
        tree = ast.parse(open(f, encoding="utf-8").read(), filename=f)
        for n in ast.walk(tree):
            if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and n.func.attr == "_add_finding"):
                continue
            d = {}
            for i, a in enumerate(n.args):
                if i < len(POS):
                    d[POS[i]] = _lit(a)
            for kw in n.keywords:
                if kw.arg:
                    d[kw.arg] = _lit(kw.value)
            cid = d.get("catalogue_id")
            if isinstance(cid, str) and cid:
                out.setdefault(cid, d)  # first occurrence wins
    return out


def build_entry(d):
    return {
        "id": d["catalogue_id"],
        "title": d.get("title") or d["catalogue_id"],
        "aliases": [],
        "source_tools": ["dredge"],
        "risk": d.get("risk") or "MEDIUM",
        "description": d.get("description") or (d.get("title") or ""),
        "impact": d.get("impact") or (d.get("description") or d.get("title") or ""),
        "cwe": d.get("cwe") or [],
        "cve_examples": [],
        "cvss_v3_base": d.get("cvss_score"),
        "cvss_vector": d.get("cvss_vector") or "",
        "nessus_plugin_ids": [],
        "qualys_qids": [],
        "owasp_web": d.get("owasp") or "",
        "owasp_api": "",
        "nist_csf2": d.get("nist_csf2") or [],
        "nist_800_53": d.get("nist_800_53") or [],
        "nist_800_171": [],
        "pci_dss_4": d.get("pci_dss_4") or [],
        "iso_27001": [],
        "iso_27002": [],
        "soc2": [],
        "hitrust": [],
        "gdpr": [],
        "mitre_attack": d.get("mitre_attack") or [],
        "searchsploit_terms": [],
        "metasploit_modules": [],
        "kev": False,
        "remediation_brief": d.get("remediation") or "",
        "remediation_component": d.get("remediation_component") or "Configuration",
        "remediation_category": d.get("remediation_category") or "",
        "remediation_effort": d.get("remediation_effort") or "",
        "validation_tools": ["dredge"],
    }


def main():
    check = "--check" in sys.argv
    cat = json.load(open(CAT))
    have = {e["id"] for e in cat}
    calls = extract_calls()
    missing = sorted(set(calls) - have)
    if check:
        if missing:
            print("MISSING catalogue entries for emitted ids:", missing)
            sys.exit(1)
        print(f"OK — all {len(calls)} emitted catalogue_ids present in the catalogue")
        return
    if not missing:
        print("nothing to add; catalogue already covers every emitted id")
        return
    for cid in missing:
        cat.append(build_entry(calls[cid]))
    cat.sort(key=lambda e: e["id"])
    # every entry must carry the full schema key set
    bad = [e["id"] for e in cat if set(e) != set(SCHEMA_KEYS)]
    if bad:
        print("WARNING entries with non-standard key set:", bad[:10])
    json.dump(cat, open(CAT, "w"), indent=2)
    open(CAT, "a").write("\n")
    print(f"added {len(missing)} entries: {missing}")
    print(f"catalogue now {len(cat)} entries")


if __name__ == "__main__":
    main()
