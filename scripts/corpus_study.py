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


_RESOURCE_RESET_UNTIL: dict[str, float] = {}


def _parse_http_headers_and_body(raw_output: str) -> tuple[dict[str, str], str]:
    """Split `gh api -i` output into lowercased HTTP headers and body text."""
    if not raw_output.startswith("HTTP/"):
        return {}, raw_output

    for sep in ("\r\n\r\n", "\n\n"):
        if sep in raw_output:
            header_block, body = raw_output.split(sep, 1)
            headers: dict[str, str] = {}
            for line in header_block.splitlines()[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            return headers, body
    return {}, raw_output


def _compute_rate_limit_wait(
    headers: dict[str, str],
    *,
    now: float | None = None,
    default_wait: float = 10.0,
    max_wait: float = 95.0,
) -> float:
    """Compute polite backoff seconds from GitHub rate-limit HTTP headers."""
    current = time.time() if now is None else now

    retry_after = headers.get("retry-after")
    if retry_after:
        try:
            wait = float(retry_after)
            if wait > 0:
                return min(max_wait, wait + 1.0)
        except ValueError:
            pass

    reset_raw = headers.get("x-ratelimit-reset")
    if reset_raw:
        try:
            reset_ts = float(reset_raw)
            delta = reset_ts - current + 2.0
            if delta > 0:
                return min(max_wait, delta)
        except ValueError:
            pass

    return min(max_wait, default_wait)


def _endpoint_resource(endpoint: str) -> str:
    if endpoint.startswith("search/code"):
        return "code_search"
    if endpoint.startswith("search/"):
        return "search"
    return "core"


def _gh_api_json(
    endpoint: str,
    *,
    delay: float = 0.0,
    max_retries: int = 5,
) -> dict[str, Any] | list[Any]:
    """Invoke `gh api -i` with header-aware rate-limit handling and return parsed JSON."""
    resource = _endpoint_resource(endpoint)
    reset_until = _RESOURCE_RESET_UNTIL.get(resource, 0.0)
    now = time.time()
    if reset_until > now:
        wait_s = min(95.0, reset_until - now)
        print(
            f"[rate-limit] Waiting {wait_s:.1f}s for {resource} quota reset before {endpoint}",
            file=sys.stderr,
        )
        time.sleep(wait_s)
    elif delay > 0:
        time.sleep(delay)

    backoff = 5.0
    last_err = ""
    for attempt in range(max_retries):
        proc = subprocess.run(
            ["gh", "api", "-i", endpoint],
            capture_output=True,
            text=True,
            check=False,
        )
        headers, body = _parse_http_headers_and_body(proc.stdout)
        hdr_resource = headers.get("x-ratelimit-resource", resource)

        if proc.returncode == 0:
            remaining_raw = headers.get("x-ratelimit-remaining")
            if remaining_raw is not None:
                try:
                    remaining = int(remaining_raw)
                except ValueError:
                    remaining = 1
                if remaining <= 0:
                    wait_s = _compute_rate_limit_wait(headers, default_wait=15.0)
                    _RESOURCE_RESET_UNTIL[hdr_resource] = time.time() + wait_s
            return json.loads(body)

        last_err = proc.stderr.strip() or body.strip() or proc.stdout.strip()
        lower = last_err.lower()
        is_rate_limit = (
            "rate limit" in lower
            or "403" in lower
            or "429" in lower
            or "secondary rate" in lower
            or "abuse detection" in lower
            or headers.get("x-ratelimit-remaining") == "0"
            or "retry-after" in headers
        )
        if is_rate_limit and attempt + 1 < max_retries:
            default_wait = min(90.0, backoff * (2**attempt))
            wait_s = _compute_rate_limit_wait(headers, default_wait=default_wait)
            print(
                f"[rate-limit] Backing off {wait_s:.1f}s for {endpoint} (attempt {attempt + 1}/{max_retries})",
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
    per_page = 100
    per_query_pages = max(1, min(4, (per_surface_quota + per_page - 1) // per_page + 1))

    # Cache overflow candidates from already-fetched search pages so smaller surfaces
    # can spill over into richer surfaces without extra GitHub Search API requests.
    overflow_by_surface: dict[str, list[tuple[str, str]]] = defaultdict(list)

    for surface, query in GITHUB_SEARCH_QUERIES:
        if len(discovered) >= limit:
            break
        added_for_surface = 0
        encoded_q = urllib.parse.quote(query, safe="")
        for page in range(1, per_query_pages + 1):
            if len(discovered) >= limit or added_for_surface >= per_surface_quota:
                break
            endpoint = f"search/code?q={encoded_q}&per_page={per_page}&page={page}"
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
                if full_name in discovered:
                    discovered[full_name].add(file_path)
                    continue
                if len(discovered) < limit and added_for_surface < per_surface_quota:
                    discovered[full_name] = {file_path}
                    added_for_surface += 1
                else:
                    overflow_by_surface[surface].append((full_name, file_path))

            if len(items) < per_page:
                break

    # Round-robin spillover from cached candidates if sparse surfaces left room under `limit`.
    if len(discovered) < limit and overflow_by_surface:
        surface_queues = {
            surface: list(pairs) for surface, pairs in overflow_by_surface.items() if pairs
        }
        while len(discovered) < limit and surface_queues:
            empty_surfaces: list[str] = []
            for surface, queue in list(surface_queues.items()):
                if len(discovered) >= limit:
                    break
                added = False
                while queue:
                    full_name, file_path = queue.pop(0)
                    if full_name in discovered:
                        discovered[full_name].add(file_path)
                        continue
                    discovered[full_name] = {file_path}
                    added = True
                    break
                if not queue and not added:
                    empty_surfaces.append(surface)
                elif not queue:
                    empty_surfaces.append(surface)
            for surface in empty_surfaces:
                surface_queues.pop(surface, None)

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


def _xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def build_history_entry(metrics: dict[str, Any]) -> dict[str, Any]:
    """Build a compact longitudinal summary row for docs/empirical-history.json."""
    s = metrics["summary"]
    by_sev = metrics["by_severity"]
    security_findings = (
        by_sev["critical"]["findings"]
        + by_sev["error"]["findings"]
        + by_sev["warn"]["findings"]
    )
    info_findings = by_sev["info"]["findings"]
    generated_at = str(metrics.get("generated_at_utc", ""))
    month = generated_at[:7] if len(generated_at) >= 7 else datetime.now(UTC).strftime("%Y-%m")

    return {
        "generated_at_utc": generated_at,
        "month": month,
        "mode": metrics.get("mode", "github-search"),
        "agentlint_version": metrics.get("agentlint_version", "unknown"),
        "min_severity": metrics.get("min_severity", "info"),
        "repositories_scanned": s["repositories_scanned"],
        "repositories_with_target_files": s["repositories_with_target_files"],
        "files_scanned": s["files_scanned"],
        "repositories_with_findings": s["repositories_with_findings"],
        "repository_finding_prevalence_pct": s["repository_finding_prevalence_pct"],
        "repositories_with_critical_or_error": s["repositories_with_critical_or_error"],
        "repositories_with_critical_or_error_pct": s["repositories_with_critical_or_error_pct"],
        "total_findings": s["total_findings"],
        "security_findings": security_findings,
        "info_findings": info_findings,
        "autofixable_findings": s["autofixable_findings"],
        "autofixable_share_pct": s["autofixable_share_pct"],
        "unique_rules_triggered": s["unique_rules_triggered"],
        "by_surface": {
            row["surface"]: {
                "files": row["files"],
                "repos_with_surface": row["repos_with_surface"],
                "repos_with_findings": row["repos_with_findings"],
                "repo_finding_rate_pct": row["repo_finding_rate_pct"],
            }
            for row in metrics.get("by_surface", [])
        },
        "top_rules": [
            {
                "rule_id": row["rule_id"],
                "severity": row["severity"],
                "findings": row["findings"],
                "affected_repos": row["affected_repos"],
                "affected_repos_pct": row["affected_repos_pct"],
            }
            for row in metrics.get("by_rule", [])[:10]
        ],
    }


def append_empirical_history(history_path: Path, metrics: dict[str, Any]) -> dict[str, Any]:
    """Append a summary entry to a longitudinal empirical-history.json file."""
    existing_entries: list[dict[str, Any]] = []
    if history_path.is_file():
        loaded = json.loads(history_path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict) and isinstance(loaded.get("entries"), list):
            existing_entries = list(loaded["entries"])
        elif isinstance(loaded, list):
            existing_entries = list(loaded)

    entry = build_history_entry(metrics)
    existing_entries = [
        row
        for row in existing_entries
        if row.get("generated_at_utc") != entry["generated_at_utc"]
    ]
    existing_entries.append(entry)
    existing_entries.sort(key=lambda row: str(row.get("generated_at_utc", "")))

    payload = {
        "schema_version": SCHEMA_VERSION,
        "entries": existing_entries,
    }
    history_path.parent.mkdir(parents=True, exist_ok=True)
    history_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def render_svg_chart(metrics: dict[str, Any]) -> str:
    """Render an anonymized SVG bar chart of finding rates by agent surface."""
    s = metrics["summary"]
    by_sev = metrics["by_severity"]
    security_findings = (
        by_sev["critical"]["findings"]
        + by_sev["error"]["findings"]
        + by_sev["warn"]["findings"]
    )
    info_findings = by_sev["info"]["findings"]

    generated_at = str(metrics.get("generated_at_utc", ""))
    month_label = generated_at[:7] if len(generated_at) >= 7 else "2026-12"
    try:
        dt = datetime.strptime(month_label, "%Y-%m")
        month_pretty = dt.strftime("%b %Y").upper()
    except ValueError:
        month_pretty = month_label.upper()

    rows = sorted(
        [r for r in metrics.get("by_surface", []) if r.get("repos_with_surface", 0) > 0],
        key=lambda r: (-r["repo_finding_rate_pct"], -r["repos_with_surface"], r["surface"]),
    )
    row_height = 34
    base_y = 203
    height = max(320, base_y + len(rows) * row_height + 28)

    version_text = _xml_escape(str(metrics.get("agentlint_version", "agentlint")).upper())
    repos_n = s["repositories_scanned"]
    flagged_n = s["repositories_with_findings"]
    flagged_pct = s["repository_finding_prevalence_pct"]
    crit_err_n = s["repositories_with_critical_or_error"]
    crit_err_pct = s["repositories_with_critical_or_error_pct"]

    svg_lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 {height}" width="920" height="{height}" role="img" aria-label="Empirical Study 1: Public AI Agent Config Finding Rates across {repos_n} Repositories">',
        "  <defs>",
        '    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">',
        '      <stop offset="0%" stop-color="#0b1120"/>',
        '      <stop offset="100%" stop-color="#111827"/>',
        "    </linearGradient>",
        '    <linearGradient id="barHi" x1="0" y1="0" x2="1" y2="0">',
        '      <stop offset="0%" stop-color="#f43f5e"/>',
        '      <stop offset="100%" stop-color="#fb7185"/>',
        "    </linearGradient>",
        '    <linearGradient id="barMed" x1="0" y1="0" x2="1" y2="0">',
        '      <stop offset="0%" stop-color="#38bdf8"/>',
        '      <stop offset="100%" stop-color="#818cf8"/>',
        "    </linearGradient>",
        "  </defs>",
        "",
        f'  <rect width="920" height="{height}" rx="14" fill="url(#bg)" stroke="#1e293b" stroke-width="1.5"/>',
        "",
        "  <!-- Header -->",
        f'  <text x="36" y="42" fill="#38bdf8" font-family="ui-sans-serif, system-ui, -apple-system, sans-serif" font-size="12" font-weight="700" letter-spacing="1.4">{version_text} · EMPIRICAL STUDY 1 ({_xml_escape(month_pretty)})</text>',
        f'  <text x="36" y="72" fill="#f8fafc" font-family="ui-sans-serif, system-ui, -apple-system, sans-serif" font-size="23" font-weight="800">Finding Rate by AI Agent Configuration Surface (n = {repos_n} public repos)</text>',
        f'  <text x="36" y="96" fill="#94a3b8" font-family="ui-sans-serif, system-ui, -apple-system, sans-serif" font-size="13.5">Stratified scan across {len(rows)} surfaces · {flagged_pct:.1f}% flagged (≥1 finding) · {crit_err_pct:.1f}% had Critical or Error findings · Anonymized</text>',
        "",
        "  <!-- KPI strip -->",
        '  <g font-family="ui-sans-serif, system-ui, -apple-system, sans-serif">',
        '    <rect x="36" y="114" width="196" height="62" rx="10" fill="#0f172a" stroke="#1e293b"/>',
        '    <text x="52" y="138" fill="#94a3b8" font-size="11.5" font-weight="600">REPOS SCANNED</text>',
        f'    <text x="52" y="164" fill="#f8fafc" font-size="22" font-weight="800">{repos_n}</text>',
        "",
        '    <rect x="248" y="114" width="206" height="62" rx="10" fill="#0f172a" stroke="#1e293b"/>',
        '    <text x="264" y="138" fill="#94a3b8" font-size="11.5" font-weight="600">REPOS WITH ≥1 FINDING</text>',
        f'    <text x="264" y="164" fill="#38bdf8" font-size="22" font-weight="800">{flagged_n} ({flagged_pct:.1f}%)</text>',
        "",
        '    <rect x="470" y="114" width="206" height="62" rx="10" fill="#0f172a" stroke="#1e293b"/>',
        '    <text x="486" y="138" fill="#94a3b8" font-size="11.5" font-weight="600">CRITICAL / ERROR REPOS</text>',
        f'    <text x="486" y="164" fill="#f43f5e" font-size="22" font-weight="800">{crit_err_n} ({crit_err_pct:.1f}%)</text>',
        "",
        '    <rect x="692" y="114" width="192" height="62" rx="10" fill="#0f172a" stroke="#1e293b"/>',
        '    <text x="708" y="138" fill="#94a3b8" font-size="11.5" font-weight="600">SECURITY FINDINGS</text>',
        f'    <text x="708" y="164" fill="#f59e0b" font-size="22" font-weight="800">{security_findings} <tspan font-size="12" fill="#94a3b8" font-weight="500">(+{info_findings} info)</tspan></text>',
        "  </g>",
        "",
        "  <!-- Horizontal bars (max width 470px = 100%) -->",
        '  <g font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="13">',
    ]

    for idx, row in enumerate(rows):
        y = base_y + idx * row_height
        rate = float(row["repo_finding_rate_pct"])
        bar_w = max(0, min(470, round((rate / 100.0) * 470)))
        is_hi = rate >= 40.0
        label_fill = "#f8fafc" if is_hi else "#e2e8f0"
        val_fill = "#fda4af" if is_hi else "#cbd5e1"
        bar_fill = "url(#barHi)" if is_hi else "url(#barMed)"
        weight = ' font-weight="600"' if is_hi else ""
        val_weight = ' font-weight="700"' if is_hi else ""
        surface_esc = _xml_escape(str(row["surface"]))
        flagged_r = row["repos_with_findings"]
        present_r = row["repos_with_surface"]
        svg_lines.extend(
            [
                f'    <text x="36" y="{y + 15}" fill="{label_fill}"{weight}>{surface_esc}</text>',
                f'    <rect x="300" y="{y}" width="470" height="22" rx="5" fill="#1e293b"/>',
                f'    <rect x="300" y="{y}" width="{bar_w}" height="22" rx="5" fill="{bar_fill}"/>',
                f'    <text x="782" y="{y + 16}" fill="{val_fill}"{val_weight}>{rate:.1f}% ({flagged_r}/{present_r})</text>',
            ]
        )

    svg_lines.extend(["  </g>", "</svg>", ""])
    return "\n".join(svg_lines)


def render_markdown_report(
    metrics: dict[str, Any],
    *,
    svg_rel_path: str | None = None,
) -> str:
    """Render a publication-ready Markdown empirical study report."""
    s = metrics["summary"]
    by_sev = metrics["by_severity"]
    security_findings = (
        by_sev["critical"]["findings"]
        + by_sev["error"]["findings"]
        + by_sev["warn"]["findings"]
    )
    info_findings = by_sev["info"]["findings"]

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
    ]

    if svg_rel_path:
        lines.extend(
            [
                f"![Empirical Study 1 Finding Rate by Surface]({svg_rel_path})",
                "",
            ]
        )

    if metrics["by_surface"] and s["repositories_scanned"] > 0:
        ranked_surfaces = sorted(
            [r for r in metrics["by_surface"] if r["repos_with_surface"] > 0],
            key=lambda r: (-r["repo_finding_rate_pct"], -r["repos_with_surface"]),
        )
        top_surface = ranked_surfaces[0]
        lines.extend(
            [
                "### Key Findings & Signal-vs-Noise Interpretation",
                "",
                f"1. **Highest-flagged surface (`{top_surface['surface']}` at {top_surface['repo_finding_rate_pct']:.1f}%):** "
                f"**{top_surface['repos_with_findings']} of {top_surface['repos_with_surface']}** repositories with "
                f"`{top_surface['surface']}` triggered at least one rule ({top_surface['findings']} total findings).",
                f"2. **{s['repositories_with_critical_or_error_pct']:.1f}% of repositories triggered Critical or Error security rules:** "
                f"Separating security-impacting signals (`critical`, `error`, `warn` — **{security_findings} findings**) "
                f"from informational hygiene (`info` — **{info_findings} findings**), "
                f"**{s['repositories_with_critical_or_error']} of {s['repositories_scanned']} repositories "
                f"({s['repositories_with_critical_or_error_pct']:.1f}%)** contained high-severity patterns.",
            ]
        )
        agt006 = next((r for r in metrics["by_rule"] if r["rule_id"] == "AGT006"), None)
        if agt006 and s["total_findings"] > 0:
            agt006_share = round((agt006["findings"] / s["total_findings"]) * 100, 1)
            lines.append(
                f"3. **Honest noise calibration (`AGT006`):** `AGT006` (*Mixed Unicode scripts in identifier*, `info`) "
                f"accounted for **{agt006_share:.1f}% of raw findings ({agt006['findings']}/{s['total_findings']})**, "
                "largely driven by multilingual documentation mixing Latin identifiers with non-Latin prose. "
                "Teams adopting `agentlint` in CI should gate PRs on `--severity warn` or `--severity error` "
                "while treating `info` rules as advisory hygiene."
            )
        lines.append("")

    lines.extend(
        [
            "## Dataset Breakdown by File Surface",
            "",
        ]
    )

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
    parser.add_argument(
        "--out-svg",
        type=Path,
        help="Optional output path for the SVG summary chart.",
    )
    parser.add_argument(
        "--history-json",
        type=Path,
        help="Optional path to docs/empirical-history.json to append a longitudinal summary row.",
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

    svg_rel_path: str | None = None
    if args.out_svg is not None:
        args.out_svg.parent.mkdir(parents=True, exist_ok=True)
        args.out_svg.write_text(render_svg_chart(metrics), encoding="utf-8")
        if args.out_md is not None:
            try:
                svg_rel_path = os.path.relpath(
                    args.out_svg.resolve(), args.out_md.resolve().parent
                ).replace("\\", "/")
            except ValueError:
                svg_rel_path = args.out_svg.as_posix()

    markdown = render_markdown_report(metrics, svg_rel_path=svg_rel_path)

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")

    if args.out_md is not None:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(markdown, encoding="utf-8")

    if args.history_json is not None:
        append_empirical_history(args.history_json, metrics)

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
