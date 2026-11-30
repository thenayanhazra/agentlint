#!/usr/bin/env python3
"""Reproducible accuracy and latency benchmark for agentlint.

Runs the release binary against the labelled rule corpus, the poisoned skill
example, and real-world benign instruction / MCP config fixtures, then reports
true positives, false positives, precision, recall, F1, and scan latency.

Usage:
    cargo build --release -p agentlint-cli
    python3 scripts/benchmark.py
    python3 scripts/benchmark.py --iterations 30 --json
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BINARY = REPO_ROOT / "target" / "release" / "agentlint"

AUTO_DETECTED_NAMES = {
    "SKILL.md",
    "AGENTS.md",
    "CLAUDE.md",
    ".cursorrules",
    ".clinerules",
    ".windsurfrules",
    "claude_desktop_config.json",
}


@dataclass
class Fixture:
    path: Path
    rel_path: str
    group: str  # "corpus-positive" | "corpus-negative" | "example-positive" | "benign-real"
    expected_positive: bool
    expected_rule: str | None
    treat_as: str | None


@dataclass
class FixtureResult:
    rel_path: str
    group: str
    expected_positive: bool
    expected_rule: str | None
    predicted_positive: bool
    expected_rule_hit: bool | None
    finding_count: int
    rules_triggered: list[str]
    median_ms: float
    p95_ms: float
    files_scanned: int


def discover_fixtures() -> list[Fixture]:
    fixtures: list[Fixture] = []

    corpus_dir = REPO_ROOT / "corpus"
    for path in sorted(corpus_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(REPO_ROOT).as_posix()
        parent_name = path.parent.name
        treat_as = "agent-instructions" if path.suffix == ".md" else None
        if path.name == "clean_skill.md":
            fixtures.append(
                Fixture(path, rel, "corpus-negative", False, None, treat_as)
            )
        elif "_positive." in path.name:
            fixtures.append(
                Fixture(path, rel, "corpus-positive", True, parent_name, treat_as)
            )
        elif "_negative." in path.name:
            fixtures.append(
                Fixture(path, rel, "corpus-negative", False, parent_name, treat_as)
            )

    poisoned = REPO_ROOT / "examples" / "poisoned-skill" / "SKILL.md"
    if poisoned.is_file():
        fixtures.append(
            Fixture(
                poisoned,
                poisoned.relative_to(REPO_ROOT).as_posix(),
                "example-positive",
                True,
                None,
                None,
            )
        )

    benign_dir = REPO_ROOT / "benchmarks" / "benign"
    if benign_dir.is_dir():
        for path in sorted(benign_dir.iterdir()):
            if not path.is_file():
                continue
            rel = path.relative_to(REPO_ROOT).as_posix()
            treat_as = (
                None
                if path.name in AUTO_DETECTED_NAMES or path.suffix == ".json"
                else "agent-instructions"
            )
            fixtures.append(Fixture(path, rel, "benign-real", False, None, treat_as))

    return fixtures


def run_check(binary: Path, paths: list[Path], treat_as: str | None = None) -> tuple[dict, float]:
    cmd = [str(binary), "check", *[str(p) for p in paths], "--severity", "info", "--format", "json"]
    if treat_as:
        cmd.extend(["--treat-as", treat_as])
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, check=False)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode not in (0, 1):
        raise RuntimeError(
            f"agentlint exited with {proc.returncode}: {proc.stderr.strip()}"
        )
    return json.loads(proc.stdout), elapsed_ms


def percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, round((pct / 100.0) * (len(ordered) - 1))))
    return ordered[idx]


def compute_metrics(results: list[FixtureResult]) -> dict[str, float | int]:
    tp = sum(1 for r in results if r.expected_positive and r.predicted_positive)
    fp = sum(1 for r in results if not r.expected_positive and r.predicted_positive)
    tn = sum(1 for r in results if not r.expected_positive and not r.predicted_positive)
    fn = sum(1 for r in results if r.expected_positive and not r.predicted_positive)
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "total_files": len(results),
        "expected_positive": tp + fn,
        "expected_negative": tn + fp,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run agentlint accuracy and latency benchmarks.")
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY, help="Path to agentlint binary")
    parser.add_argument("--iterations", type=int, default=20, help="Timed runs per fixture and batch")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary to stdout")
    args = parser.parse_args()

    binary = args.binary.resolve()
    if not binary.is_file():
        print(
            f"Binary not found at {binary}. Build it first with: cargo build --release -p agentlint-cli",
            file=sys.stderr,
        )
        return 2

    ver_proc = subprocess.run([str(binary), "--version"], capture_output=True, text=True, check=True)
    version = ver_proc.stdout.strip()
    binary_size = binary.stat().st_size

    fixtures = discover_fixtures()
    # Warm up the binary in OS page cache.
    run_check(binary, [fixtures[0].path], fixtures[0].treat_as)

    results: list[FixtureResult] = []
    for fx in fixtures:
        timings: list[float] = []
        last_data: dict = {}
        for _ in range(args.iterations):
            last_data, elapsed_ms = run_check(binary, [fx.path], fx.treat_as)
            timings.append(elapsed_ms)

        findings = last_data.get("findings", [])
        rules = sorted({f["rule_id"] for f in findings})
        predicted = len(findings) > 0
        rule_hit = (fx.expected_rule in rules) if (fx.expected_positive and fx.expected_rule) else None
        results.append(
            FixtureResult(
                rel_path=fx.rel_path,
                group=fx.group,
                expected_positive=fx.expected_positive,
                expected_rule=fx.expected_rule,
                predicted_positive=predicted,
                expected_rule_hit=rule_hit,
                finding_count=len(findings),
                rules_triggered=rules,
                median_ms=round(statistics.median(timings), 2),
                p95_ms=round(percentile(timings, 95), 2),
                files_scanned=int(last_data.get("files_scanned", 0)),
            )
        )

    # Batch scan across all fixtures in a single CLI invocation.
    all_paths = [fx.path for fx in fixtures]
    batch_timings: list[float] = []
    batch_data: dict = {}
    for _ in range(args.iterations):
        batch_data, elapsed_ms = run_check(binary, all_paths, treat_as="agent-instructions")
        batch_timings.append(elapsed_ms)

    corpus_only = [r for r in results if r.group.startswith("corpus-")]
    benign_only = [r for r in results if r.group == "benign-real"]

    all_metrics = compute_metrics(results)
    corpus_metrics = compute_metrics(corpus_only)
    per_file_medians = [r.median_ms for r in results]
    batch_median_ms = round(statistics.median(batch_timings), 2)
    batch_p95_ms = round(percentile(batch_timings, 95), 2)

    summary = {
        "date_utc": datetime.now(UTC).strftime("%Y-%m-%d"),
        "version": version,
        "binary_size_bytes": binary_size,
        "platform": f"{platform.system()} {platform.machine()}",
        "iterations": args.iterations,
        "overall": all_metrics,
        "corpus_only": corpus_metrics,
        "benign_fixtures": {
            "count": len(benign_only),
            "false_positives": sum(1 for r in benign_only if r.predicted_positive),
        },
        "latency": {
            "single_file_median_ms": round(statistics.median(per_file_medians), 2),
            "single_file_p95_ms": round(percentile(per_file_medians, 95), 2),
            "single_file_max_ms": round(max(per_file_medians), 2),
            "batch_files_scanned": int(batch_data.get("files_scanned", 0)),
            "batch_median_ms": batch_median_ms,
            "batch_p95_ms": batch_p95_ms,
            "batch_ms_per_file": round(batch_median_ms / max(1, len(fixtures)), 3),
        },
        "fixtures": [asdict(r) for r in results],
    }

    if args.json:
        print(json.dumps(summary, indent=2))
        return 0

    print(f"agentlint benchmark ({summary['version']}, {summary['date_utc']}, {summary['platform']})")
    print(f"Binary size: {binary_size:,} bytes ({binary_size / (1024 * 1024):.2f} MiB)")
    print(f"Iterations : {args.iterations} timed runs per fixture and batch\n")

    print("Overall accuracy (corpus + poisoned example + benign fixtures):")
    print(
        f"  Files: {all_metrics['total_files']} "
        f"({all_metrics['expected_positive']} malicious, {all_metrics['expected_negative']} benign)"
    )
    print(
        f"  TP={all_metrics['tp']}  FP={all_metrics['fp']}  "
        f"TN={all_metrics['tn']}  FN={all_metrics['fn']}"
    )
    print(
        f"  Precision={all_metrics['precision'] * 100:.1f}%  "
        f"Recall={all_metrics['recall'] * 100:.1f}%  "
        f"F1={all_metrics['f1'] * 100:.1f}%\n"
    )

    print("Scan latency (release build, process wall time):")
    print(
        f"  Single file : median {summary['latency']['single_file_median_ms']:.2f} ms, "
        f"p95 {summary['latency']['single_file_p95_ms']:.2f} ms, "
        f"max {summary['latency']['single_file_max_ms']:.2f} ms"
    )
    print(
        f"  Batch ({len(fixtures)} files): median {batch_median_ms:.2f} ms, "
        f"p95 {batch_p95_ms:.2f} ms ({summary['latency']['batch_ms_per_file']:.3f} ms/file)\n"
    )

    print("Per-fixture results:")
    for r in results:
        label = "POS" if r.expected_positive else "NEG"
        outcome = (
            "TP"
            if (r.expected_positive and r.predicted_positive)
            else "FP"
            if (not r.expected_positive and r.predicted_positive)
            else "FN"
            if (r.expected_positive and not r.predicted_positive)
            else "TN"
        )
        rules_s = ",".join(r.rules_triggered) if r.rules_triggered else "-"
        print(
            f"  [{outcome}] ({label}) {r.rel_path:46s} "
            f"findings={r.finding_count:2d}  median={r.median_ms:5.2f}ms  rules={rules_s}"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
