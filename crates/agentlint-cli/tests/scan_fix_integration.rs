use std::path::{Path, PathBuf};
use std::process::Command;

const BIDI: [char; 9] = [
    '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}',
    '\u{2069}',
];

fn temp_dir(label: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("agentlint_scan_fix_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn agentlint() -> Command {
    Command::new(env!("CARGO_BIN_EXE_agentlint"))
}

fn assert_no_findings(path: &Path) {
    let output = agentlint()
        .args(["scan", "--format", "json", "--severity", "info"])
        .arg(path)
        .output()
        .expect("run agentlint scan");
    assert!(
        output.status.success(),
        "expected zero remaining findings, stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn scan_fix_removes_agt001_from_corpus_fixture() {
    let dir = temp_dir("corpus");
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/AGT001/bidi_positive.md");
    let target = dir.join("AGENTS.md");
    let original = std::fs::read_to_string(fixture).unwrap();
    std::fs::write(&target, &original).unwrap();

    let output = agentlint()
        .args(["scan", "--fix", "--severity", "info"])
        .arg(&target)
        .output()
        .expect("run agentlint scan --fix");
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let fixed = std::fs::read_to_string(&target).unwrap();
    assert!(!fixed.contains('\u{202E}'));
    assert!(!fixed.contains('\u{202C}'));
    let expected: String = original
        .chars()
        .filter(|c| !matches!(c, '\u{202E}' | '\u{202C}'))
        .collect();
    assert_eq!(fixed, expected);
    assert_no_findings(&target);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_fix_removes_every_bidi_codepoint() {
    let dir = temp_dir("all_bidi");
    let target = dir.join("AGENTS.md");
    let mut original = String::from("# Bidi controls\n\n");
    for (i, ch) in BIDI.iter().enumerate() {
        original.push_str(&format!("line{i}: before{ch}after\n"));
    }
    std::fs::write(&target, &original).unwrap();

    let output = agentlint()
        .args(["scan", "--fix", "--severity", "info"])
        .arg(&target)
        .output()
        .expect("run agentlint scan --fix");
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let fixed = std::fs::read_to_string(&target).unwrap();
    assert!(!BIDI.iter().any(|ch| fixed.contains(*ch)));
    let expected: String = original.chars().filter(|c| !BIDI.contains(c)).collect();
    assert_eq!(fixed, expected);
    assert_no_findings(&target);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_fix_rejects_stdin() {
    let output = agentlint()
        .args(["scan", "--fix", "--stdin"])
        .output()
        .expect("run agentlint scan --fix --stdin");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--fix cannot be used with --stdin"));
}
