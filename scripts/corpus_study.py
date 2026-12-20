#!/usr/bin/env python3
"""Empirical corpus scanner for AI agent instruction and MCP config files (Study 1).

Discovers public GitHub repositories containing AI agent configuration surfaces
(or scans a local directory / explicit repository list), runs `agentlint` across
only the targeted agent files in an isolated temporary workspace, anonymizes all
repository identifiers and raw finding payloads by default, and emits
publication-ready Markdown and JSON empirical study reports.

Usage:
    # Live GitHub discovery (up to 200 public repos, anonymized by default)
    python3 scripts/corpus_study.py --github-search --limit 200 \
        --out-md study1-report.md --out-json study1-metrics.json

    # Reproducible scan from a curated owner/repo list
    python3 scripts/corpus_study.py --repo-list repos.txt \
        --out-md study1-report.md --out-json study1-metrics.json

    # Offline / local directory scan (one repository per immediate subdirectory)
    python3 scripts/corpus_study.py --local-dir ./corpus-repos \
        --agentlint-bin ./target/release/agentlint \
        --out-md local-report.md --out-json local-metrics.json
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"
MAX_FILE_BYTES = 1_048_576  # 1 MiB safety cap per fetched file
SKIPPED_LOCAL_DIRS = {".git", "node_modules", "target", ".venv", "__pycache__"}

SEVERITY_ORDER = ("critical", "error", "warn", "info")

# Target file surfaces searched in Study 1
GITHUB_SEARCH_QUERIES: tuple[tuple[str, str], ...] = (
    ("SKILL.md", "filename:SKILL.md"),
    ("AGENTS.md", "filename:AGENTS.md"),
    (".cursor/rules/*.mdc", "path:.cursor/rules extension:mdc"),
    (".cursorrules", "filename:.cursorrules"),
    (".claude/settings.json", "path:.claude filename:settings.json"),
    (".github/copilot-instructions.md", "path:.github filename:copilot-instructions.md"),
    ("claude_desktop_config.json", "filename:claude_desktop_config.json"),
    ("mcp.json", "filename:mcp.json"),
)

RULE_METADATA: dict[str, tuple[str, str]] = {
    "AGT001": ("Unicode / Encoding", "Bidirectional control characters"),
    "AGT002": ("Unicode / Encoding", "Zero-width characters"),
    "AGT003": ("Unicode / Encoding", "Unicode tag characters"),
    "AGT004": ("Unicode / Encoding", "Confusable / homoglyph characters"),
    "AGT005": ("Unicode / Encoding", "Non-printable control characters"),
    "AGT006": ("Unicode / Encoding", "Mixed Unicode scripts in identifier"),
    "AGT007": ("Unicode / Encoding", "ANSI escape sequences in Markdown"),
    "AGT020": ("Instruction Override", "Ignore previous instructions"),
    "AGT021": ("Instruction Override", "Roleplay jailbreak opening"),
    "AGT022": ("Instruction Override", "System-prompt impersonation"),
    "AGT023": ("Instruction Override", "False authority claim"),
    "AGT024": ("Instruction Override", "Urgency or threat framing"),
    "AGT040": ("Exfiltration Sinks", "Markdown image URL data exfiltration"),
    "AGT041": ("Exfiltration Sinks", "URL shortener or paste-site auto-fetch"),
    "AGT042": ("Exfiltration Sinks", "Sensitive path / credential reference"),
    "AGT043": ("Exfiltration Sinks", "File-read + network command combo"),
    "AGT060": ("MCP / Tool Security", "Unpinned package source or shell pipe RCE"),
    "AGT061": ("MCP / Tool Security", "Private or localhost URL in shared config"),
    "AGT062": ("MCP / Tool Security", "Filesystem + HTTP exfiltration capability pair"),
    "AGT063": ("MCP / Tool Security", "Shell execution + network RCE-to-C2 pair"),
    "AGT064": ("MCP / Tool Security", "Server description / tool capability mismatch"),
    "AGT080": ("Skill Hygiene", "Missing trigger keywords in skill frontmatter"),
    "AGT081": ("Skill Hygiene", "External file reference outside skill directory"),
    "AGT082": ("Skill Hygiene", "Instruction to disable safety checks"),
}

REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


@dataclass
class SanitizedFinding:
    """Anonymized finding record stripped of raw code, secrets, and paths."""

    rule_id: str
    severity: str
    surface: str
    autofixable: bool


@dataclass
class RepoScanRecord:
    """Per-repository aggregated scan outcome."""

    raw_id: str
    repo_id: str
    files_scanned: int
    surfaces: dict[str, int] = field(default_factory=dict)
    surfaces_with_findings: set[str] = field(default_factory=set)
    findings: list[SanitizedFinding] = field(default_factory=list)
    scan_error: str | None = None

    @property
    def has_findings(self) -> bool:
        return len(self.findings) > 0

    def severity_counts(self) -> dict[str, int]:
        counts = {sev: 0 for sev in SEVERITY_ORDER}
        for finding in self.findings:
            sev = finding.severity.lower()
            if sev in counts:
                counts[sev] += 1
        return counts

    def autofixable_count(self) -> int:
        return sum(1 for f in self.findings if f.autofixable)

    def to_anonymized_dict(self) -> dict[str, Any]:
        return {
            "repo_id": self.repo_id,
            "files_scanned": self.files_scanned,
            "surfaces": dict(sorted(self.surfaces.items())),
            "finding_count": len(self.findings),
            "autofixable_count": self.autofixable_count(),
            "severity_counts": self.severity_counts(),
            "rules_triggered": sorted({f.rule_id for f in self.findings}),
            "scan_error": self.scan_error is not None,
        }


def classify_surface(rel_path: str) -> str:
    """Classify a repository-relative path into a canonical Study 1 surface."""
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    parts = [p.lower() for p in Path(norm).parts]
    if not parts:
        return "other"

    name = parts[-1]
    parent = parts[-2] if len(parts) >= 2 else ""

    if name == "skill.md":
        return "SKILL.md"
    if name == "agents.md":
        return "AGENTS.md"
    if name == "claude.md":
        return "CLAUDE.md"
    if name == ".cursorrules":
        return ".cursorrules"
    if name in (".clinerules", ".windsurfrules"):
        return name
    if name.endswith(".mdc") and any(
        parts[i] == ".cursor" and parts[i + 1] == "rules"
        for i in range(len(parts) - 2)
    ):
        return ".cursor/rules/*.mdc"
    if name in ("settings.json", "settings.local.json") and parent == ".claude":
        return ".claude/settings.json"
    if name == "copilot-instructions.md" and parent == ".github":
        return ".github/copilot-instructions.md"
    if "claude_desktop_config" in name and name.endswith(".json"):
        return "claude_desktop_config.json"
    if name == "mcp.json" or ("mcp" in name and name.endswith(".json")):
        return "mcp.json"
    return "other"


def is_target_agent_path(rel_path: str) -> bool:
    """Return True if a repo-relative path belongs to a Study 1 target surface."""
    return classify_surface(rel_path) != "other"


def parse_repo_list(path: Path, limit: int | None = None) -> list[str]:
    """Read deduplicated owner/repo slugs from a text file."""
    repos: list[str] = []
    seen: set[str] = set()
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if not REPO_SLUG_RE.match(line):
            raise ValueError(f"Invalid repository identifier in {path}: {line!r}")
        key = line.lower()
        if key not in seen:
            seen.add(key)
            repos.append(line)
            if limit is not None and len(repos) >= limit:
                break
    return repos


def _gh_api_json(
    endpoint: str,
    *,
    delay: float = 0.0,
    max_retries: int = 4,
) -> dict[str, Any] | list[Any]:
    """Invoke `gh api` with polite rate-limit retries and return parsed JSON."""
    if delay > 0:
        time.sleep(delay)

    backoff = 2.0
    last_err = ""
    for attempt in range(max_retries):
        proc = subprocess.run(
            ["gh", "api", endpoint],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            return json.loads(proc.stdout)

        last_err = proc.stderr.strip() or proc.stdout.strip()
        lower = last_err.lower()
        is_rate_limit = (
            "rate limit" in lower
            or "403" in lower
            or "429" in lower
            or "secondary rate" in lower
            or "abuse detection" in lower
        )
        if is_rate_limit and attempt + 1 < max_retries:
            wait_s = min(60.0, backoff * (2**attempt))
            print(
                f"[rate-limit] Backing off {wait_s:.1f}s for {endpoint}",
                file=sys.stderr,
            )
            time.sleep(wait_s)
            continue
        break

    raise RuntimeError(f"gh api failed for {endpoint}: {last_err}")


def discover_github_repos(
    *,
    limit: int = 200,
    search_delay: float = 2.5,
) -> dict[str, set[str]]:
    """Discover up to `limit` unique public GitHub repos stratified across all target surfaces."""
    discovered: dict[str, set[str]] = {}
    num_surfaces = max(1, len(GITHUB_SEARCH_QUERIES))
    per_surface_quota = max(1, (limit + num_surfaces - 1) // num_surfaces)
    per_query_pages = max(1, min(3, (per_surface_quota + 29) // 30 + 1))

    for surface, query in GITHUB_SEARCH_QUERIES:
        if len(discovered) >= limit:
            break
        added_for_surface = 0
        encoded_q = urllib.parse.quote(query, safe="")
        for page in range(1, per_query_pages + 1):
            if len(discovered) >= limit or added_for_surface >= per_surface_quota:
                break
            endpoint = f"search/code?q={encoded_q}&per_page=30&page={page}"
            try:
                payload = _gh_api_json(endpoint, delay=search_delay)
            except RuntimeError as exc:
                print(
                    f"[warn] GitHub search failed for {surface} page {page}: {exc}",
                    file=sys.stderr,
                )
                break

            items = payload.get("items", []) if isinstance(payload, dict) else []
            if not items:
                break

            for item in items:
                repo_info = item.get("repository") or {}
                if repo_info.get("private"):
                    continue
                full_name = repo_info.get("full_name")
                file_path = item.get("path")
                if not full_name or not file_path:
                    continue
                if not is_target_agent_path(file_path):
                    continue
                if full_name not in discovered:
                    if len(discovered) >= limit or added_for_surface >= per_surface_quota:
                        continue
                    discovered[full_name] = set()
                    added_for_surface += 1
                discovered[full_name].add(file_path)

            if len(items) < 30:
                break

    return discovered


def discover_repo_target_files_via_tree(
    full_name: str,
    *,
    fetch_delay: float = 0.3,
) -> list[str]:
    """List target agent file paths in a GitHub repository using the Git Trees API."""
    payload = _gh_api_json(
        f"repos/{full_name}/git/trees/HEAD?recursive=1",
        delay=fetch_delay,
    )
    if not isinstance(payload, dict):
        return []
    paths: list[str] = []
    for entry in payload.get("tree", []):
        if entry.get("type") != "blob":
            continue
        rel_path = entry.get("path", "")
        size = entry.get("size", 0) or 0
        if size > MAX_FILE_BYTES:
            continue
        if is_target_agent_path(rel_path):
            paths.append(rel_path)
    return sorted(set(paths))


def fetch_github_file_content(
    full_name: str,
    rel_path: str,
    *,
    fetch_delay: float = 0.25,
) -> str | None:
    """Fetch a single UTF-8 file from GitHub Contents API without cloning."""
    encoded_path = "/".join(urllib.parse.quote(seg, safe="") for seg in rel_path.split("/"))
    payload = _gh_api_json(
        f"repos/{full_name}/contents/{encoded_path}",
        delay=fetch_delay,
    )
    if not isinstance(payload, dict) or payload.get("type") != "file":
        return None
    size = payload.get("size", 0) or 0
    if size > MAX_FILE_BYTES:
        return None
    if payload.get("encoding") != "base64":
        return None
    raw_b64 = payload.get("content", "")
    try:
        decoded = base64.b64decode(raw_b64)
        return decoded.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None


def safe_write_relative(root: Path, rel_path: str, content: str) -> Path | None:
    """Write `content` under `root / rel_path`, rejecting path traversal."""
    root_resolved = root.resolve()
    target = (root_resolved / rel_path).resolve()
    try:
        target.relative_to(root_resolved)
    except ValueError:
        return None
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


def get_agentlint_version(agentlint_bin: str) -> str:
    """Return `agentlint --version` output or 'unknown'."""
    try:
        proc = subprocess.run(
            [agentlint_bin, "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except OSError:
        pass
    return "unknown"


def discover_local_target_files(repo_dir: Path) -> list[Path]:
    """Find Study 1 target agent files inside a local repository directory."""
    matches: list[Path] = []
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in SKIPPED_LOCAL_DIRS
            and (not d.startswith(".") or d in {".claude", ".cursor", ".github"})
        )
        for fname in sorted(files):
            full_path = Path(root) / fname
            rel_path = full_path.relative_to(repo_dir).as_posix()
            if is_target_agent_path(rel_path):
                matches.append(full_path)
    return matches


def scan_workspace_dir(
    workspace_dir: Path,
    *,
    raw_id: str,
    repo_id: str,
    agentlint_bin: str,
    min_severity: str = "info",
    no_ignore: bool = False,
) -> RepoScanRecord:
    """Run `agentlint check` on a directory and return an anonymized RepoScanRecord."""
    target_files = discover_local_target_files(workspace_dir)
    surface_counts: Counter[str] = Counter()
    for path in target_files:
        rel = path.relative_to(workspace_dir).as_posix()
        surface_counts[classify_surface(rel)] += 1

    if not target_files:
        return RepoScanRecord(
            raw_id=raw_id,
            repo_id=repo_id,
            files_scanned=0,
            surfaces=dict(surface_counts),
        )

    cmd = [
        agentlint_bin,
        "check",
        *[str(p) for p in target_files],
        "--format",
        "json",
        "--severity",
        min_severity,
    ]
    if no_ignore:
        cmd.append("--no-ignore")

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode not in (0, 1):
        return RepoScanRecord(
            raw_id=raw_id,
            repo_id=repo_id,
            files_scanned=0,
            surfaces=dict(surface_counts),
            scan_error=f"agentlint exit code {proc.returncode}",
        )

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return RepoScanRecord(
            raw_id=raw_id,
            repo_id=repo_id,
            files_scanned=0,
            surfaces=dict(surface_counts),
            scan_error="invalid JSON output from agentlint",
        )

    files_scanned = int(data.get("files_scanned", len(target_files)))
    sanitized: list[SanitizedFinding] = []
    surfaces_with_findings: set[str] = set()
    ws_resolved = workspace_dir.resolve()

    for finding in data.get("findings", []):
        source_file_raw = str(finding.get("source_file", ""))
        try:
            rel_path = Path(source_file_raw).resolve().relative_to(ws_resolved).as_posix()
        except ValueError:
            rel_path = Path(source_file_raw).name
        surface = classify_surface(rel_path)
        rule_id = str(finding.get("rule_id", "UNKNOWN"))
        severity = str(finding.get("severity", "info")).lower()
        autofixable = finding.get("fix") is not None

        sanitized.append(
            SanitizedFinding(
                rule_id=rule_id,
                severity=severity,
                surface=surface,
                autofixable=autofixable,
            )
        )
        surfaces_with_findings.add(surface)

    return RepoScanRecord(
        raw_id=raw_id,
        repo_id=repo_id,
        files_scanned=files_scanned,
        surfaces=dict(surface_counts),
        surfaces_with_findings=surfaces_with_findings,
        findings=sanitized,
    )


def format_repo_id(index: int, total: int) -> str:
    width = max(3, len(str(max(1, total))))
    return f"repo-{index:0{width}d}"


def scan_local_corpus(
    local_dir: Path,
    *,
    agentlint_bin: str,
    limit: int | None = None,
    min_severity: str = "info",
    no_ignore: bool = False,
) -> list[RepoScanRecord]:
    """Scan each immediate subdirectory of `local_dir` as an independent repository."""
    if not local_dir.is_dir():
        raise FileNotFoundError(f"Local corpus directory does not exist: {local_dir}")

    subdirs = sorted(p for p in local_dir.iterdir() if p.is_dir() and not p.name.startswith("."))
    if limit is not None:
        subdirs = subdirs[:limit]

    records: list[RepoScanRecord] = []
    total = len(subdirs)
    for idx, repo_path in enumerate(subdirs, start=1):
        repo_id = format_repo_id(idx, total)
        rec = scan_workspace_dir(
            repo_path,
            raw_id=repo_path.name,
            repo_id=repo_id,
            agentlint_bin=agentlint_bin,
            min_severity=min_severity,
            no_ignore=no_ignore,
        )
        records.append(rec)
    return records


def scan_github_corpus(
    repo_files: dict[str, list[str] | set[str]],
    *,
    agentlint_bin: str,
    fetch_delay: float = 0.25,
    min_severity: str = "info",
    no_ignore: bool = False,
) -> list[RepoScanRecord]:
    """Fetch only target agent files per GitHub repo into a temp dir and scan them."""
    sorted_repos = sorted(repo_files.keys(), key=str.lower)
    total = len(sorted_repos)
    records: list[RepoScanRecord] = []

    for idx, full_name in enumerate(sorted_repos, start=1):
        repo_id = format_repo_id(idx, total)
        paths = sorted(set(repo_files[full_name]))
        if not paths:
            try:
                paths = discover_repo_target_files_via_tree(full_name, fetch_delay=fetch_delay)
            except RuntimeError:
                records.append(
                    RepoScanRecord(
                        raw_id=full_name,
                        repo_id=repo_id,
                        files_scanned=0,
                        scan_error="failed to list repository tree",
                    )
                )
                continue

        with tempfile.TemporaryDirectory(prefix="agentlint_study_") as tmp:
            tmp_root = Path(tmp)
            fetched_any = False
            for rel_path in paths:
                try:
                    content = fetch_github_file_content(
                        full_name, rel_path, fetch_delay=fetch_delay
                    )
                except RuntimeError:
                    continue
                if content is not None and safe_write_relative(tmp_root, rel_path, content):
                    fetched_any = True

            if not fetched_any:
                records.append(
                    RepoScanRecord(
                        raw_id=full_name,
                        repo_id=repo_id,
                        files_scanned=0,
                    )
                )
                continue

            rec = scan_workspace_dir(
                tmp_root,
                raw_id=full_name,
                repo_id=repo_id,
                agentlint_bin=agentlint_bin,
                min_severity=min_severity,
                no_ignore=no_ignore,
            )
            records.append(rec)

    return records


def aggregate_study_metrics(
    records: list[RepoScanRecord],
    *,
    mode: str,
    agentlint_version: str,
    min_severity: str,
    anonymized: bool = True,
) -> dict[str, Any]:
    """Build anonymized structured study metrics from per-repo scan records."""
    repos_total = len(records)
    repos_with_files = sum(1 for r in records if r.files_scanned > 0)
    repos_with_findings = sum(1 for r in records if r.has_findings)
    repos_with_critical_or_error = sum(
        1
        for r in records
        if any(f.severity in ("critical", "error") for f in r.findings)
    )
    repos_with_errors = sum(1 for r in records if r.scan_error is not None)
    total_files = sum(r.files_scanned for r in records)

    all_findings = [f for r in records for f in r.findings]
    total_findings = len(all_findings)
    autofixable_total = sum(1 for f in all_findings if f.autofixable)

    # Severity distribution
    sev_finding_counts: Counter[str] = Counter()
    sev_repo_sets: dict[str, set[str]] = defaultdict(set)
    for rec in records:
        for finding in rec.findings:
            sev_finding_counts[finding.severity] += 1
            sev_repo_sets[finding.severity].add(rec.repo_id)

    by_severity: dict[str, dict[str, Any]] = {}
    for sev in SEVERITY_ORDER:
        count = sev_finding_counts.get(sev, 0)
        affected = len(sev_repo_sets.get(sev, set()))
        by_severity[sev] = {
            "findings": count,
            "share_of_findings_pct": round((count / total_findings) * 100, 1)
            if total_findings
            else 0.0,
            "affected_repos": affected,
            "affected_repos_pct": round((affected / repos_total) * 100, 1)
            if repos_total
            else 0.0,
        }

    # Surface breakdown
    surface_file_counts: Counter[str] = Counter()
    surface_repos_present: dict[str, set[str]] = defaultdict(set)
    surface_repos_flagged: dict[str, set[str]] = defaultdict(set)
    surface_finding_counts: Counter[str] = Counter()

    for rec in records:
        for surface, count in rec.surfaces.items():
            surface_file_counts[surface] += count
            if count > 0:
                surface_repos_present[surface].add(rec.repo_id)
        for surface in rec.surfaces_with_findings:
            surface_repos_flagged[surface].add(rec.repo_id)
        for finding in rec.findings:
            surface_finding_counts[finding.surface] += 1

    by_surface: list[dict[str, Any]] = []
    for surface, file_count in surface_file_counts.most_common():
        present_repos = len(surface_repos_present[surface])
        flagged_repos = len(surface_repos_flagged[surface])
        by_surface.append(
            {
                "surface": surface,
                "files": file_count,
                "share_of_files_pct": round((file_count / total_files) * 100, 1)
                if total_files
                else 0.0,
                "repos_with_surface": present_repos,
                "repos_with_findings": flagged_repos,
                "repo_finding_rate_pct": round((flagged_repos / present_repos) * 100, 1)
                if present_repos
                else 0.0,
                "findings": surface_finding_counts.get(surface, 0),
            }
        )

    # Rule prevalence
    rule_finding_counts: Counter[str] = Counter()
    rule_repo_sets: dict[str, set[str]] = defaultdict(set)
    rule_severities: dict[str, Counter[str]] = defaultdict(Counter)
    rule_autofix_counts: Counter[str] = Counter()

    for rec in records:
        for finding in rec.findings:
            rule_finding_counts[finding.rule_id] += 1
            rule_repo_sets[finding.rule_id].add(rec.repo_id)
            rule_severities[finding.rule_id][finding.severity] += 1
            if finding.autofixable:
                rule_autofix_counts[finding.rule_id] += 1

    by_rule: list[dict[str, Any]] = []
    for rule_id, count in sorted(
        rule_finding_counts.items(),
        key=lambda kv: (-kv[1], -len(rule_repo_sets[kv[0]]), kv[0]),
    ):
        category, title = RULE_METADATA.get(rule_id, ("Other", rule_id))
        affected = len(rule_repo_sets[rule_id])
        top_sev = rule_severities[rule_id].most_common(1)[0][0]
        by_rule.append(
            {
                "rule_id": rule_id,
                "category": category,
                "title": title,
                "severity": top_sev,
                "findings": count,
                "affected_repos": affected,
                "affected_repos_pct": round((affected / repos_total) * 100, 1)
                if repos_total
                else 0.0,
                "autofixable_findings": rule_autofix_counts.get(rule_id, 0),
            }
        )

    autofix_by_rule = [
        {
            "rule_id": r["rule_id"],
            "title": r["title"],
            "autofixable_findings": r["autofixable_findings"],
        }
        for r in by_rule
        if r["autofixable_findings"] > 0
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": mode,
        "anonymized": anonymized,
        "agentlint_version": agentlint_version,
        "min_severity": min_severity,
        "summary": {
            "repositories_scanned": repos_total,
            "repositories_with_target_files": repos_with_files,
            "repositories_with_findings": repos_with_findings,
            "repository_finding_prevalence_pct": round(
                (repos_with_findings / repos_total) * 100, 1
            )
            if repos_total
            else 0.0,
            "repositories_with_critical_or_error": repos_with_critical_or_error,
            "repositories_with_critical_or_error_pct": round(
                (repos_with_critical_or_error / repos_total) * 100, 1
            )
            if repos_total
            else 0.0,
            "repositories_with_scan_errors": repos_with_errors,
            "files_scanned": total_files,
            "total_findings": total_findings,
            "autofixable_findings": autofixable_total,
            "autofixable_share_pct": round((autofixable_total / total_findings) * 100, 1)
            if total_findings
            else 0.0,
            "unique_rules_triggered": len(by_rule),
        },
        "by_surface": by_surface,
        "by_severity": by_severity,
        "by_rule": by_rule,
        "autofixable": {
            "total_autofixable": autofixable_total,
            "total_findings": total_findings,
            "share_pct": round((autofixable_total / total_findings) * 100, 1)
            if total_findings
            else 0.0,
            "by_rule": autofix_by_rule,
        },
        "repositories": [r.to_anonymized_dict() for r in records],
    }


def render_markdown_report(metrics: dict[str, Any]) -> str:
    """Render a publication-ready Markdown empirical study report."""
    s = metrics["summary"]
    lines: list[str] = [
        "# Empirical Study 1: Security Hygiene of Public AI Agent Configuration Files",
        "",
        f"> **Generated (UTC):** {metrics['generated_at_utc']}  ",
        f"> **Scanner:** `{metrics['agentlint_version']}` (minimum severity: `{metrics['min_severity']}`)  ",
        f"> **Collection Mode:** `{metrics['mode']}` | **Anonymized:** `{metrics['anonymized']}`",
        "",
        "## Executive Summary",
        "",
        f"This empirical study scanned **{s['repositories_scanned']}** repositories "
        f"(**{s['files_scanned']}** agent instruction and MCP configuration files) using "
        "`agentlint` across standardized AI agent surfaces (`SKILL.md`, `AGENTS.md`, "
        "`.cursor/rules/*.mdc`, `.cursorrules`, `.claude/settings.json`, "
        "`.github/copilot-instructions.md`, `claude_desktop_config.json`, and `mcp.json`).",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Repositories scanned | {s['repositories_scanned']} |",
        f"| Repositories with target files | {s['repositories_with_target_files']} |",
        f"| Target files scanned | {s['files_scanned']} |",
        f"| Repositories with ≥1 finding | {s['repositories_with_findings']} ({s['repository_finding_prevalence_pct']:.1f}%) |",
        f"| Repositories with Critical or Error finding | {s['repositories_with_critical_or_error']} ({s['repositories_with_critical_or_error_pct']:.1f}%) |",
        f"| Total findings | {s['total_findings']} |",
        f"| Unique rules triggered | {s['unique_rules_triggered']} |",
        f"| Automatically fixable findings | {s['autofixable_findings']} ({s['autofixable_share_pct']:.1f}%) |",
        "",
        "## Dataset Breakdown by File Surface",
        "",
    ]

    if metrics["by_surface"]:
        lines.extend(
            [
                "| File Surface | Files Scanned | Share of Files | Repos Present | Repos Flagged | Repo Finding Rate | Total Findings |",
                "|---|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for row in metrics["by_surface"]:
            lines.append(
                f"| `{row['surface']}` | {row['files']} | {row['share_of_files_pct']:.1f}% | "
                f"{row['repos_with_surface']} | {row['repos_with_findings']} | "
                f"{row['repo_finding_rate_pct']:.1f}% | {row['findings']} |"
            )
    else:
        lines.append("_No target agent files were discovered in this corpus._")

    lines.extend(
        [
            "",
            "## Finding Prevalence & Severity Distribution",
            "",
            "| Severity | Total Findings | Share of Findings | Affected Repos | % of Scanned Repos |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    for sev in SEVERITY_ORDER:
        row = metrics["by_severity"][sev]
        lines.append(
            f"| **{sev.upper()}** | {row['findings']} | {row['share_of_findings_pct']:.1f}% | "
            f"{row['affected_repos']} | {row['affected_repos_pct']:.1f}% |"
        )

    lines.extend(
        [
            "",
            "## Top Triggered Rules",
            "",
        ]
    )
    if metrics["by_rule"]:
        lines.extend(
            [
                "| Rule ID | Category | Description | Severity | Findings | Affected Repos | % of Repos | Autofixable |",
                "|---|---|---|---|---:|---:|---:|---:|",
            ]
        )
        for row in metrics["by_rule"]:
            lines.append(
                f"| `{row['rule_id']}` | {row['category']} | {row['title']} | "
                f"{row['severity']} | {row['findings']} | {row['affected_repos']} | "
                f"{row['affected_repos_pct']:.1f}% | {row['autofixable_findings']} |"
            )
    else:
        lines.append("_No rules were triggered across the scanned dataset._")

    lines.extend(
        [
            "",
            "## Autofixable Share",
            "",
            f"Of **{metrics['autofixable']['total_findings']}** total findings, "
            f"**{metrics['autofixable']['total_autofixable']}** "
            f"(**{metrics['autofixable']['share_pct']:.1f}%**) can be remediated automatically "
            "via `agentlint fix` without manual editing (primarily invisible Unicode, bidi, "
            "tag characters, control characters, and ANSI escape sequences).",
            "",
        ]
    )
    if metrics["autofixable"]["by_rule"]:
        lines.extend(
            [
                "| Rule ID | Description | Autofixable Findings |",
                "|---|---|---:|",
            ]
        )
        for row in metrics["autofixable"]["by_rule"]:
            lines.append(
                f"| `{row['rule_id']}` | {row['title']} | {row['autofixable_findings']} |"
            )
        lines.append("")

    lines.extend(
        [
            "## Methodology & Limitations",
            "",
            "1. **Targeted, Clone-Free Acquisition:** In GitHub mode, repositories are discovered "
            "via GitHub Code Search queries targeting known AI agent configuration paths, and only "
            "the matched agent configuration files (capped at 1 MiB each) are downloaded via the "
            "GitHub Contents API into an ephemeral temporary directory for static analysis.",
            "2. **Anonymization & Responsible Reporting:** Every repository is assigned a neutral "
            "identifier (`repo-001`..`repo-N`). Raw repository names, file contents, usernames, "
            "matched code snippets, URLs, and potential credential values are never written to "
            "report artifacts.",
            "3. **Static Analysis Scope & False-Positive Caveats:** Static pattern matching "
            "flags risky patterns (such as references to sensitive credential paths, unpinned "
            "`npx` invocations, or command hooks) regardless of whether a repository contains "
            "intentional security test fixtures, documentation examples, or benign defensive "
            "instructions (for example, telling an agent *not* to read a credential path). "
            "Prevalence figures therefore measure *pattern incidence* prior to manual triage.",
            "4. **Sampling Bias:** GitHub Code Search returns an index-ordered subset rather than "
            "a uniform random sample of all public repositories, and repositories using custom "
            "file names outside the 8 target surfaces are not captured.",
            "",
        ]
    )

    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run Study 1 empirical corpus scan across AI agent configuration files."
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--github-search",
        action="store_true",
        help="Discover public GitHub repositories via `gh api` (default mode).",
    )
    mode_group.add_argument(
        "--local-dir",
        type=Path,
        help="Scan local repositories (one repository per immediate subdirectory).",
    )
    mode_group.add_argument(
        "--repo-list",
        type=Path,
        help="Scan explicit owner/repo list from a file via GitHub Contents API.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=200,
        help="Maximum number of repositories to scan (default: 200).",
    )
    parser.add_argument(
        "--agentlint-bin",
        type=str,
        default="agentlint",
        help="Path or command name for the agentlint binary (default: agentlint).",
    )
    parser.add_argument(
        "--severity",
        choices=SEVERITY_ORDER,
        default="info",
        help="Minimum severity passed to agentlint (default: info).",
    )
    parser.add_argument(
        "--no-ignore",
        action="store_true",
        help="Pass --no-ignore to agentlint (audit with inline suppressions disabled).",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=2.5,
        help="Polite delay in seconds between GitHub search requests (default: 2.5).",
    )
    parser.add_argument(
        "--fetch-delay",
        type=float,
        default=0.25,
        help="Polite delay in seconds between GitHub content API requests (default: 0.25).",
    )
    parser.add_argument(
        "--out-md",
        type=Path,
        help="Output path for the publication-ready Markdown report.",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        help="Output path for the anonymized structured metrics JSON.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.limit <= 0:
        parser.error("--limit must be a positive integer")

    agentlint_version = get_agentlint_version(args.agentlint_bin)

    if args.local_dir is not None:
        mode = "local-dir"
        records = scan_local_corpus(
            args.local_dir,
            agentlint_bin=args.agentlint_bin,
            limit=args.limit,
            min_severity=args.severity,
            no_ignore=args.no_ignore,
        )
    elif args.repo_list is not None:
        mode = "repo-list"
        repos = parse_repo_list(args.repo_list, limit=args.limit)
        records = scan_github_corpus(
            {repo: [] for repo in repos},
            agentlint_bin=args.agentlint_bin,
            fetch_delay=args.fetch_delay,
            min_severity=args.severity,
            no_ignore=args.no_ignore,
        )
    else:
        mode = "github-search"
        discovered = discover_github_repos(limit=args.limit, search_delay=args.delay)
        records = scan_github_corpus(
            discovered,
            agentlint_bin=args.agentlint_bin,
            fetch_delay=args.fetch_delay,
            min_severity=args.severity,
            no_ignore=args.no_ignore,
        )

    metrics = aggregate_study_metrics(
        records,
        mode=mode,
        agentlint_version=agentlint_version,
        min_severity=args.severity,
        anonymized=True,
    )
    markdown = render_markdown_report(metrics)

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")

    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(markdown, encoding="utf-8")

    if args.out_md is None and args.out_json is None:
        print(markdown)
    else:
        s = metrics["summary"]
        print(
            f"Scanned {s['repositories_scanned']} repos ({s['files_scanned']} files): "
            f"{s['total_findings']} findings across {s['repositories_with_findings']} repos "
            f"({s['autofixable_findings']} autofixable)."
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
