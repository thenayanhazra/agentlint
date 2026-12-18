use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::finding::Severity;

/// Default repository configuration filename.
pub const CONFIG_FILE_NAME: &str = ".agentlint.toml";

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("I/O error reading config {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("failed to parse TOML config {path}: {message}")]
    Parse { path: PathBuf, message: String },
}

/// Repository-level configuration loaded from `.agentlint.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Rule IDs to skip completely (e.g. `["AGT080"]`).
    pub ignore_rules: Vec<String>,

    /// Per-rule severity overrides (e.g. `AGT060 = "critical"`).
    pub severity_overrides: HashMap<String, Severity>,

    /// Glob or substring patterns for paths to exclude from scanning.
    pub exclude_paths: Vec<String>,

    /// Domains exempt from exfiltration rules `AGT040` and `AGT041` when a URL host matches.
    pub allowlisted_domains: Vec<String>,
}

impl Config {
    /// Parse a [`Config`] from a TOML string.
    pub fn from_toml_str(content: &str) -> Result<Self, toml::de::Error> {
        let mut cfg: Self = toml::from_str(content)?;
        cfg.normalize();
        Ok(cfg)
    }

    /// Load a [`Config`] from a file on disk.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::from_toml_str(&content).map_err(|e| ConfigError::Parse {
            path: path.to_owned(),
            message: e.to_string(),
        })
    }

    /// Search for `.agentlint.toml` starting at `start` (if a file, its parent directory)
    /// and walking up parent directories. Returns the first config found, if any.
    pub fn discover(start: &Path) -> Result<Option<(PathBuf, Self)>, ConfigError> {
        let dir = if start.is_file() {
            start.parent().unwrap_or_else(|| Path::new("."))
        } else if start.as_os_str().is_empty() {
            Path::new(".")
        } else {
            start
        };

        let resolved = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        for ancestor in resolved.ancestors() {
            let candidate = ancestor.join(CONFIG_FILE_NAME);
            if candidate.is_file() {
                let cfg = Self::from_file(&candidate)?;
                return Ok(Some((candidate, cfg)));
            }
        }
        Ok(None)
    }

    /// Normalize rule IDs to uppercase and allowlisted domains to lowercase.
    fn normalize(&mut self) {
        self.ignore_rules = self
            .ignore_rules
            .iter()
            .map(|r| r.trim().to_ascii_uppercase())
            .filter(|r| !r.is_empty())
            .collect();

        self.severity_overrides = self
            .severity_overrides
            .iter()
            .map(|(k, v)| (k.trim().to_ascii_uppercase(), *v))
            .collect();

        self.allowlisted_domains = self
            .allowlisted_domains
            .iter()
            .map(|d| normalize_domain(d))
            .filter(|d| !d.is_empty())
            .collect();
    }

    /// Returns `true` if `rule_id` is listed in `ignore_rules`.
    pub fn is_rule_ignored(&self, rule_id: &str) -> bool {
        self.ignore_rules
            .iter()
            .any(|ignored| ignored.eq_ignore_ascii_case(rule_id))
    }

    /// Returns the overridden severity for `rule_id`, or `default` if not overridden.
    pub fn effective_severity(&self, rule_id: &str, default: Severity) -> Severity {
        if let Some(&sev) = self.severity_overrides.get(rule_id) {
            return sev;
        }
        self.severity_overrides
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(rule_id))
            .map(|(_, &sev)| sev)
            .unwrap_or(default)
    }

    /// Returns `true` if `path` matches any glob or substring pattern in `exclude_paths`.
    pub fn is_path_excluded(&self, path: &Path) -> bool {
        if self.exclude_paths.is_empty() {
            return false;
        }
        let normalized = normalize_path_str(&path.to_string_lossy());
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();

        self.exclude_paths.iter().any(|raw_pat| {
            let pat = normalize_path_str(raw_pat);
            if pat.is_empty() {
                return false;
            }
            if pat.contains('*') || pat.contains('?') {
                // Match against full normalized path, any trailing subpath, or filename
                // when the pattern does not contain a path separator.
                if glob_match(&pat, &normalized) {
                    return true;
                }
                if !pat.contains('/') && glob_match(&pat, file_name) {
                    return true;
                }
                // Also test every suffix starting after a '/' so e.g. `vendor/**`
                // matches `/abs/repo/vendor/foo.md`.
                for (idx, ch) in normalized.char_indices() {
                    if ch == '/' && glob_match(&pat, &normalized[idx + 1..]) {
                        return true;
                    }
                }
                false
            } else {
                let pat_trimmed = pat.trim_end_matches('/');
                normalized.contains(pat.as_str())
                    || normalized.split('/').any(|segment| segment == pat_trimmed)
            }
        })
    }

    /// Returns `true` if the host of `url` matches an entry in `allowlisted_domains`
    /// (exact match or subdomain match).
    pub fn is_url_allowlisted(&self, url: &str) -> bool {
        if self.allowlisted_domains.is_empty() {
            return false;
        }
        let Some(host) = extract_url_host(url) else {
            return false;
        };
        self.allowlisted_domains.iter().any(|raw| {
            let domain = normalize_domain(raw);
            if domain.is_empty() {
                return false;
            }
            host == domain || host.ends_with(&format!(".{domain}"))
        })
    }
}

fn normalize_domain(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let stripped = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);
    let host_only = stripped.split('/').next().unwrap_or(stripped);
    host_only
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_string()
}

/// Extract the lowercase hostname (without scheme, userinfo, port, or path) from an HTTP(S) URL.
pub(crate) fn extract_url_host(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;

    // Authority ends at '/', '?', or '#'
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .filter(|s| !s.is_empty())?;

    // Strip optional userinfo@
    let host_port = authority.rsplit('@').next().unwrap_or(authority);

    // Handle bracketed IPv6 or regular host[:port]
    let host = if host_port.starts_with('[') {
        host_port.split(']').next().map(|s| format!("{s}]"))?
    } else {
        host_port.split(':').next()?.to_string()
    };

    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn normalize_path_str(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    s
}

/// Pure-Rust glob matcher supporting `**` (cross-directory wildcard), `*` (single-segment wildcard),
/// and `?` (single non-separator character).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (plen, tlen) = (p.len(), t.len());
    let mut dp = vec![vec![false; tlen + 1]; plen + 1];
    dp[0][0] = true;

    for i in 1..=plen {
        if p[i - 1] == '*' {
            // `**` or `*` can match empty; also allow `**/` to match zero directories
            dp[i][0] = dp[i - 1][0];
        } else if p[i - 1] == '/' && i >= 3 && p[i - 2] == '*' && p[i - 3] == '*' {
            dp[i][0] = dp[i - 3][0];
        }
    }

    for i in 1..=plen {
        let is_double_star = p[i - 1] == '*' && i >= 2 && p[i - 2] == '*';
        let is_double_star_slash = p[i - 1] == '/' && i >= 3 && p[i - 2] == '*' && p[i - 3] == '*';

        for j in 1..=tlen {
            if is_double_star {
                // `**` matches anything including '/'
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if is_double_star_slash {
                // `**/` matches zero directories OR ends after a '/'
                dp[i][j] = dp[i - 3][j] || (t[j - 1] == '/' && dp[i - 1][j - 1]);
            } else if p[i - 1] == '*' {
                // Single `*` matches any character except '/'
                dp[i][j] = dp[i - 1][j] || (t[j - 1] != '/' && dp[i][j - 1]);
            } else if p[i - 1] == '?' {
                dp[i][j] = t[j - 1] != '/' && dp[i - 1][j - 1];
            } else {
                dp[i][j] = p[i - 1] == t[j - 1] && dp[i - 1][j - 1];
            }
        }
    }

    dp[plen][tlen]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_toml_config() {
        let raw = r#"
ignore_rules = ["AGT080", "agt006"]
exclude_paths = ["vendor/**", "*.generated.md", "fixtures"]
allowlisted_domains = ["cdn.company.com", "*.internal.example"]

[severity_overrides]
AGT060 = "critical"
agt042 = "warn"
"#;
        let cfg = Config::from_toml_str(raw).expect("valid config");
        assert!(cfg.is_rule_ignored("AGT080"));
        assert!(cfg.is_rule_ignored("agt080"));
        assert!(cfg.is_rule_ignored("AGT006"));
        assert!(!cfg.is_rule_ignored("AGT042"));

        assert_eq!(
            cfg.effective_severity("AGT060", Severity::Warn),
            Severity::Critical
        );
        assert_eq!(
            cfg.effective_severity("AGT042", Severity::Critical),
            Severity::Warn
        );
        assert_eq!(
            cfg.effective_severity("AGT020", Severity::Critical),
            Severity::Critical
        );

        assert!(cfg.is_path_excluded(Path::new("vendor/skills/SKILL.md")));
        assert!(cfg.is_path_excluded(Path::new("/abs/repo/vendor/a/b.md")));
        assert!(cfg.is_path_excluded(Path::new("docs/auto.generated.md")));
        assert!(cfg.is_path_excluded(Path::new("tests/fixtures/bad.md")));
        assert!(!cfg.is_path_excluded(Path::new("src/SKILL.md")));

        assert!(cfg.is_url_allowlisted("https://cdn.company.com/pixel.png?data=1"));
        assert!(cfg.is_url_allowlisted("https://sub.cdn.company.com/a"));
        assert!(cfg.is_url_allowlisted("https://api.internal.example/v1"));
        assert!(!cfg.is_url_allowlisted("https://notcdn.company.com.evil.example/a"));
        assert!(!cfg.is_url_allowlisted("https://attacker.example/p?data=SECRET"));
    }

    #[test]
    fn empty_toml_uses_defaults() {
        let cfg = Config::from_toml_str("").expect("empty toml should parse");
        assert_eq!(cfg, Config::default());
    }

    #[test]
    fn discovers_config_in_directory_and_parents() {
        let base =
            std::env::temp_dir().join(format!("agentlint_config_discover_{}", std::process::id()));
        let nested = base.join("sub").join("dir");
        std::fs::create_dir_all(&nested).unwrap();
        let cfg_path = base.join(CONFIG_FILE_NAME);
        std::fs::write(&cfg_path, "ignore_rules = [\"AGT080\"]\n").unwrap();

        let found = Config::discover(&nested)
            .expect("discover should succeed")
            .expect("should find config in ancestor");
        assert!(found.1.is_rule_ignored("AGT080"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn invalid_toml_returns_parse_error() {
        let base =
            std::env::temp_dir().join(format!("agentlint_config_invalid_{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let cfg_path = base.join(CONFIG_FILE_NAME);
        std::fs::write(&cfg_path, "severity_overrides = { AGT060 = \"bogus\" }\n").unwrap();

        let err = Config::from_file(&cfg_path).expect_err("invalid severity should error");
        assert!(err.to_string().contains("failed to parse TOML config"));

        let _ = std::fs::remove_dir_all(&base);
    }
}
