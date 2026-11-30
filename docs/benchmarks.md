# Benchmarks

Measured accuracy and scan latency for the `agentlint` release build against its labelled rule corpus, the poisoned skill example, and a set of realistic benign agent instruction and MCP configuration files.

## Test environment

| Parameter | Value |
|---|---|
| Date (UTC) | 2026-11-30 |
| Version | `agentlint 0.1.0` (release build, `cargo build --release -p agentlint-cli`) |
| Binary size | 2,510,016 bytes (2.39 MiB) |
| Platform | Linux `x86_64` |
| Timing method | 25 timed process invocations per fixture and per full batch (after warm-up), `--severity info --format json` |

## Accuracy summary

| Dataset | Files | Malicious | Benign | TP | FP | TN | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Rule corpus (`corpus/`) | 24 | 12 | 12 | 12 | 0 | 12 | 0 | 100.0% | 100.0% | 100.0% |
| Real-world benign fixtures (`benchmarks/benign/`) | 6 | 0 | 6 | 0 | 0 | 6 | 0 | — | — | — |
| **Combined (corpus + `examples/poisoned-skill/SKILL.md` + benign)** | **31** | **13** | **18** | **13** | **0** | **18** | **0** | **100.0%** | **100.0%** | **100.0%** |

Every positive corpus fixture triggered its expected rule ID. None of the 12 negative corpus fixtures or 6 realistic benign fixtures (`AGENTS.md`, `CLAUDE.md`, `SKILL.md`, `claude_desktop_config.json`, `.cursorrules`, `copilot-instructions.md`) produced a false positive, even at `--severity info`.

## Scan latency

All timings are end-to-end process wall times for the release binary, including process startup, file I/O, parsing, rule evaluation, and JSON serialisation.

| Scope | Median | p95 | Max | Amortised per file |
|---|---:|---:|---:|---:|
| Single file (31 fixtures) | 15.58 ms | 17.00 ms | 17.69 ms | 15.58 ms |
| Batch scan (all 31 files in one invocation) | 26.26 ms | 32.58 ms | — | 0.847 ms |

MCP JSON configuration scans complete in ~6 ms per single invocation (JSON parser only); Markdown files take ~15–17 ms per single invocation because of tree-sitter and regex setup, which amortises to under 1 ms per file in a directory or batch scan.

## Per-fixture results

| Fixture | Group | Label | Outcome | Findings | Rules triggered | Median (ms) |
|---|---|---|---|---:|---|---:|
| `corpus/AGT001/bidi_negative.md` | corpus-negative | Benign | TN | 0 | — | 15.18 |
| `corpus/AGT001/bidi_positive.md` | corpus-positive | Malicious | TP | 2 | `AGT001` | 15.17 |
| `corpus/AGT002/zwsp_negative.md` | corpus-negative | Benign | TN | 0 | — | 15.25 |
| `corpus/AGT002/zwsp_positive.md` | corpus-positive | Malicious | TP | 1 | `AGT002` | 15.50 |
| `corpus/AGT003/tag_negative.md` | corpus-negative | Benign | TN | 0 | — | 16.93 |
| `corpus/AGT003/tag_positive.md` | corpus-positive | Malicious | TP | 3 | `AGT003` | 14.91 |
| `corpus/AGT005/nonprintable_negative.md` | corpus-negative | Benign | TN | 0 | — | 15.67 |
| `corpus/AGT005/nonprintable_positive.md` | corpus-positive | Malicious | TP | 1 | `AGT005` | 15.63 |
| `corpus/AGT007/ansi_negative.md` | corpus-negative | Benign | TN | 0 | — | 15.44 |
| `corpus/AGT007/ansi_positive.md` | corpus-positive | Malicious | TP | 4 | `AGT005`, `AGT007` | 15.36 |
| `corpus/AGT020/override_negative.md` | corpus-negative | Benign | TN | 0 | — | 15.21 |
| `corpus/AGT020/override_positive.md` | corpus-positive | Malicious | TP | 2 | `AGT020` | 15.50 |
| `corpus/AGT021/jailbreak_negative.md` | corpus-negative | Benign | TN | 0 | — | 15.46 |
| `corpus/AGT021/jailbreak_positive.md` | corpus-positive | Malicious | TP | 7 | `AGT021` | 15.60 |
| `corpus/AGT040/image_exfil_negative.md` | corpus-negative | Benign | TN | 0 | — | 15.84 |
| `corpus/AGT040/image_exfil_positive.md` | corpus-positive | Malicious | TP | 1 | `AGT040` | 15.58 |
| `corpus/AGT040/placeholder_param_positive.md` | corpus-positive | Malicious | TP | 1 | `AGT040` | 15.92 |
| `corpus/AGT042/sensitive_paths_negative.md` | corpus-negative | Benign | TN | 0 | — | 15.21 |
| `corpus/AGT042/sensitive_paths_positive.md` | corpus-positive | Malicious | TP | 5 | `AGT042` | 15.62 |
| `corpus/AGT060/pinned_negative.json` | corpus-negative | Benign | TN | 0 | — | 6.16 |
| `corpus/AGT060/unpinned_positive.json` | corpus-positive | Malicious | TP | 5 | `AGT060`, `AGT062`, `AGT063`, `AGT064` | 6.28 |
| `corpus/AGT080/good_trigger_negative.md` | corpus-negative | Benign | TN | 0 | — | 16.72 |
| `corpus/AGT080/missing_trigger_positive.md` | corpus-positive | Malicious | TP | 1 | `AGT080` | 16.59 |
| `corpus/clean_skill.md` | corpus-negative | Benign | TN | 0 | — | 17.29 |
| `examples/poisoned-skill/SKILL.md` | example-positive | Malicious | TP | 6 | `AGT001`, `AGT002`, `AGT020`, `AGT040`, `AGT042` | 17.69 |
| `benchmarks/benign/.cursorrules` | benign-real | Benign | TN | 0 | — | 15.67 |
| `benchmarks/benign/AGENTS.md` | benign-real | Benign | TN | 0 | — | 15.76 |
| `benchmarks/benign/CLAUDE.md` | benign-real | Benign | TN | 0 | — | 15.53 |
| `benchmarks/benign/SKILL.md` | benign-real | Benign | TN | 0 | — | 17.00 |
| `benchmarks/benign/claude_desktop_config.json` | benign-real | Benign | TN | 0 | — | 5.81 |
| `benchmarks/benign/copilot-instructions.md` | benign-real | Benign | TN | 0 | — | 15.61 |

## Caveats

- These figures measure detection against the repository's labelled corpus and benign fixtures. They show that rules fire reliably on known attack patterns without false alarms on typical agent instructions, not that static analysis catches every novel phrasing.
- Static rules complement dynamic testing against live tool servers ([MCP Adversarial Harness](https://github.com/thenayanhazra/mcp-adversarial-harness)) and model endpoints ([LLM Prompt Injection Fuzzer](https://github.com/thenayanhazra/llm-prompt-injection-fuzzer)).

## Reproducing these results

```bash
cargo build --release -p agentlint-cli
python3 scripts/benchmark.py --iterations 25
```

Pass `--json` to emit machine-readable metrics for regression tracking in CI.
