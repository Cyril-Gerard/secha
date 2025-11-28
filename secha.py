
#!/usr/bin/env python3
"""
SECHA: Secrets & Credential Hygiene Auditor (offline, read-only)
- Regex-only scanner per policy.yml
- Uses app_config.yml for paths, exclusions, output, and optional Ollama model
- Uses allowlist.yml to ignore known-safe matches
- Optional local LLM enrichment via http://localhost:11434/api/generate (env OLLAMA_MODEL or app_config)
Outputs:
  - output/findings_report.md
  - output/rotation_plan.yml
  - output/evidence/findings.csv
Guardrails: read-only; actions require human approval.
"""
import os
import re
import sys
import json
import csv
import datetime
import urllib.request
import urllib.error
from typing import List, Dict, Any, Optional

try:
    import yaml  # pyyaml
except Exception:
    print("[ERROR] pyyaml is required. Install with: pip install pyyaml", file=sys.stderr)
    sys.exit(2)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, 'data')
POLICY_PATH = os.path.join(DATA_DIR, 'policy.yml')
APP_CONFIG_PATH = os.path.join(DATA_DIR, 'app_config.yml')
ALLOWLIST_PATH = os.path.join(DATA_DIR, 'allowlist.yml')

# Defaults if app_config.yml is absent
DEFAULT_SCAN_PATHS = [os.path.join(DATA_DIR, 'configs'), os.path.join(DATA_DIR, 'scripts')]
DEFAULT_EXCLUDE_DIRS = ['.git', 'node_modules', '__pycache__']
DEFAULT_MAX_FILE_KB = 1024
DEFAULT_OUTPUT_DIR = os.path.join(BASE_DIR, 'output')

def load_yaml(path: str, default: Any) -> Any:
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return yaml.safe_load(f) or default
    except FileNotFoundError:
        return default
    except Exception as e:
        print(f"[WARN] Failed to load YAML {path}: {e}")
        return default

def ensure_dirs(out_dir: str) -> Dict[str, str]:
    evidence_dir = os.path.join(out_dir, 'evidence')
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(evidence_dir, exist_ok=True)
    return {
        'output_dir': out_dir,
        'evidence_dir': evidence_dir,
        'csv_path': os.path.join(evidence_dir, 'findings.csv'),
        'md_path': os.path.join(out_dir, 'findings_report.md'),
        'plan_path': os.path.join(out_dir, 'rotation_plan.yml'),
    }

FLAG_MAP = {'IGNORECASE': re.IGNORECASE, 'MULTILINE': re.MULTILINE, 'DOTALL': re.DOTALL}

class Pattern:
    def __init__(self, key: str, severity: str, regex: str, flags: List[str]):
        self.key = key
        self.severity = severity
        flag_value = 0
        for fl in flags or []:
            flag_value |= FLAG_MAP.get(fl, 0)
        self.regex = re.compile(regex, flag_value)

    def finditer(self, text: str):
        return self.regex.finditer(text)

def read_lines_safe(path: str) -> List[str]:
    with open(path, 'rb') as f:
        data = f.read()
    return data.decode('utf-8', errors='replace').splitlines()

def extract_token_from_kv(match_text: str) -> str:
    kv_re = re.compile(r"[:=]\s*(?:\"([^\"]{8,})\"|'([^']{8,})'|([^\s\"'#]{8,}))")
    m = kv_re.search(match_text)
    if not m:
        return match_text
    for i in range(1, 3+1):
        if m.group(i):
            return m.group(i)
    return match_text

def redact(token: str) -> str:
    if token is None:
        return ''
    s = token.strip()
    if len(s) <= 8:
        left = s[:min(4, max(0, len(s)//2))]
        right = s[-min(4, max(0, len(s) - len(left))):] if len(s) > len(left) else ''
        mid = '...' if len(s) > 0 else ''
        return f"{left}{mid}{right}"
    return f"{s[:4]}...{s[-4:]}"

def collect_targets(paths: List[str], exclude_dirs: List[str],
                    include_exts: Optional[List[str]],
                    max_kb: int) -> List[str]:
    targets = []
    include_exts = [e.lower() for e in (include_exts or [])]
    for base in paths:
        if not os.path.isdir(base):
            continue
        for r, dirs, files in os.walk(base):
            # prune excluded dirs
            dirs[:] = [d for d in dirs if d not in exclude_dirs]
            for fn in files:
                fp = os.path.join(r, fn)
                try:
                    size_kb = os.path.getsize(fp) / 1024.0
                except Exception:
                    continue
                if size_kb > max_kb:
                    continue
                if include_exts:
                    ext = os.path.splitext(fn)[1].lower()
                    if ext not in include_exts:
                        continue
                targets.append(fp)
    return targets

def scan_file(path: str, patterns: List[Pattern]) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    dedup = set()
    lines = read_lines_safe(path)
    for idx, line in enumerate(lines, start=1):
        for p in patterns:
            try:
                for m in p.finditer(line):
                    full = m.group(0)
                    try:
                        secret_val = m.group('secret') if 'secret' in m.groupdict() else None
                    except IndexError:
                        secret_val = None
                    if not secret_val:
                        if p.key in ('generic_password_kv', 'aws_secret_access_key'):
                            secret_val = extract_token_from_kv(full)
                        else:
                            secret_val = full
                    red = redact(secret_val)
                    dedup_key = (path, idx, p.key, full)
                    if dedup_key in dedup:
                        continue
                    dedup.add(dedup_key)
                    results.append({
                        'file': os.path.relpath(path, BASE_DIR),
                        'line': idx,
                        'pattern_key': p.key,
                        'severity': p.severity,
                        'evidence_redacted': red,
                        'raw_match': full,
                    })
            except re.error:
                continue
    return results

def build_patterns(policy_cfg: Dict[str, Any]) -> List[Pattern]:
    patterns = []
    for p in (policy_cfg.get('patterns') or []):
        patterns.append(Pattern(p.get('key'), p.get('severity'),
                               p.get('regex'), p.get('flags') or []))
    return patterns

def build_allowlist(allow_cfg: Dict[str, Any]):
    exact = set((allow_cfg.get('allowlist', {}).get('exact') or []))
    regex_list = (allow_cfg.get('allowlist', {}).get('regex') or [])
    compiled = []
    for rx in regex_list:
        try:
            compiled.append(re.compile(rx))
        except re.error as e:
            print(f"[WARN] invalid allowlist regex '{rx}': {e}")
    ignore_files = set((allow_cfg.get('allowlist', {}).get('files') or []))
    return {'exact': exact, 'regex': compiled, 'files': ignore_files}

def is_allowed(finding: Dict[str, Any], allow) -> bool:
    file_rel = finding.get('file') or ''
    if file_rel in allow['files']:
        return True
    raw = finding.get('raw_match') or ''
    red = finding.get('evidence_redacted') or ''
    if raw in allow['exact'] or red in allow['exact']:
        return True
    for rx in allow['regex']:
        if rx.search(raw) or rx.search(red):
            return True
    return False

def filter_allowlist(findings: List[Dict[str, Any]], allow) -> List[Dict[str, Any]]:
    return [f for f in findings if not is_allowed(f, allow)]

def resolve_ollama_model(app_cfg: Dict[str, Any]) -> Optional[str]:
    env_model = os.environ.get('OLLAMA_MODEL')
    if env_model:
        return env_model
    # fallback to app_config.yml
    o_cfg = (app_cfg.get('ollama') or {})
    if o_cfg.get('enabled') and o_cfg.get('model'):
        return o_cfg.get('model')
    return None

def ollama_enrich(findings: List[Dict[str, Any]], model: Optional[str]) -> None:
    if not model:
        print('[INFO] OLLAMA_MODEL not set/enabled; skipping local LLM enrichment.')
        return
    url = 'http://localhost:11434/api/generate'
    for item in findings:
        system_instruction = (
            "Return ONLY a JSON object with keys: "
            "priority (one of: low, medium, high, critical) and remediation_hints (array of 1-3 short strings). "
            "Base strictly on severity and minimal context provided. No extra fields, no prose."
        )
        finding_context = {
            'file': item['file'],
            'line': item['line'],
            'pattern_key': item['pattern_key'],
            'severity': item['severity'],
            'evidence_redacted': item['evidence_redacted'],
        }
        payload = {
            'model': model,
            'prompt': json.dumps({'system': system_instruction, 'finding': finding_context}, ensure_ascii=False),
            'stream': False,
            'options': {'temperature': 0.0},
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode('utf-8'),
            headers={'Content-Type': 'application/json'}
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                body = resp.read().decode('utf-8', errors='replace')
                data = json.loads(body)
                raw_resp = data.get('response', '').strip()
                try:
                    parsed = json.loads(raw_resp)
                    prio = parsed.get('priority')
                    hints = parsed.get('remediation_hints')
                    if isinstance(prio, str):
                        item['priority'] = prio.lower()
                    if isinstance(hints, list):
                        item['remediation_hints'] = [str(h)[:200] for h in hints][:3]
                except json.JSONDecodeError:
                    item.setdefault('priority', None)
        except Exception as e:
            print(f"[WARN] Ollama enrich failed for {item['file']}:{item['line']} — {e}")
            item.setdefault('priority', None)

def write_csv(findings: List[Dict[str, Any]], path: str) -> None:
    fieldnames = ['file', 'line', 'pattern_key', 'severity', 'evidence_redacted']
    has_prio = any('priority' in f and f['priority'] for f in findings)
    if has_prio:
        fieldnames.append('priority')
    with open(path, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in findings:
            row = {k: r.get(k, '') for k in fieldnames}
            w.writerow(row)

def write_report_md(findings: List[Dict[str, Any]], path: str) -> None:
    by_sev = {}
    for r in findings:
        by_sev[r['severity']] = by_sev.get(r['severity'], 0) + 1
    ts = datetime.datetime.now().isoformat(timespec='seconds')
    has_prio = any('priority' in f and f['priority'] for f in findings)
    with open(path, 'w', encoding='utf-8') as f:
        f.write("# SECHA Findings Report\n\n")
        f.write(f"Generated: {ts}\n\n")
        f.write("## Summary by severity\n\n")
        for sev in sorted(by_sev.keys()):
            f.write(f"- **{sev}**: {by_sev[sev]}\n")
        f.write("\nGuardrails: Read-only analysis. Rotation/remediation requires human approval.\n\n")
        f.write("## Findings\n\n")
        headers = ["File", "Line", "Pattern", "Severity", "Evidence (redacted)"]
        if has_prio:
            headers += ["Priority", "Remediation hints"]
        f.write("| " + " | ".join(headers) + " |\n")
        f.write("|" + "---|" * len(headers) + "\n")
        for r in findings:
            row = [r['file'], str(r['line']), r['pattern_key'], r['severity'], r['evidence_redacted']]
            if has_prio:
                row.append(r.get('priority', '') or '')
                rh = "; ".join(r.get('remediation_hints', []) or [])
                row.append(rh)
            f.write("| " + " | ".join(row) + " |\n")

def write_rotation_plan(findings: List[Dict[str, Any]], path: str) -> None:
    plan = {
        'metadata': {
            'generated': datetime.datetime.now().isoformat(timespec='seconds'),
            'guardrails': 'Read-only; actions require human approval.'
        },
        'findings': []
    }
    for r in findings:
        plan['findings'].append({
            'file': r['file'],
            'line': r['line'],
            'pattern_key': r['pattern_key'],
            'severity': r['severity'],
            'priority': r.get('priority') or 'tbd',
            'proposed_actions': ['Rotate', 'Revoke'],
            'status': 'pending_approval'
        })
    with open(path, 'w', encoding='utf-8') as f:
        yaml.safe_dump(plan, f, sort_keys=False)

def main():
    app_cfg = load_yaml(APP_CONFIG_PATH, default={})
    policy_cfg = load_yaml(POLICY_PATH, default={'patterns': []})
    allow_cfg = load_yaml(ALLOWLIST_PATH, default={'allowlist': {'exact': [], 'regex': [], 'files': []}})

    out_dir = app_cfg.get('output_dir') or DEFAULT_OUTPUT_DIR
    paths = app_cfg.get('scan', {}).get('paths') or DEFAULT_SCAN_PATHS
    exclude_dirs = app_cfg.get('scan', {}).get('exclude_dirs') or DEFAULT_EXCLUDE_DIRS
    include_exts = app_cfg.get('scan', {}).get('include_extensions')  # optional
    max_kb = int(app_cfg.get('scan', {}).get('max_file_size_kb') or DEFAULT_MAX_FILE_KB)

    paths = [p if os.path.isabs(p) else os.path.join(BASE_DIR, p) for p in paths]

    locs = ensure_dirs(out_dir)
    patterns = build_patterns(policy_cfg)
    allow = build_allowlist(allow_cfg)

    targets = collect_targets(paths, exclude_dirs, include_exts, max_kb)
    all_findings: List[Dict[str, Any]] = []
    for fp in targets:
        rel = os.path.relpath(fp, BASE_DIR)
        if rel in allow['files']:
            continue
        try:
            all_findings.extend(scan_file(fp, patterns))
        except Exception as e:
            print(f"[WARN] Failed to scan {rel}: {e}")

    # Apply allowlist filter
    filtered = filter_allowlist(all_findings, allow)

    # Optional local LLM enrichment
    model = resolve_ollama_model(app_cfg)
    ollama_enrich(filtered, model)

    # Write outputs
    write_csv(filtered, locs['csv_path'])
    write_report_md(filtered, locs['md_path'])
    write_rotation_plan(filtered, locs['plan_path'])

    # CLI summary
    sev_counts = {}
    for r in filtered:
        sev_counts[r['severity']] = sev_counts.get(r['severity'], 0) + 1
    total = len(filtered)
    print(f"[SECHA] Scanned {len(targets)} files. Findings (after allowlist): {total}")
    for k in sorted(sev_counts.keys()):
        print(f"  - {k}: {sev_counts[k]}")
    if model:
        print("[SECHA] Ollama enrichment attempted (local only).")
    else:
        print("[SECHA] Ollama enrichment skipped.")

if __name__ == '__main__':
    main()
