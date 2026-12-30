//! Native Rust port of `tools/check_lab_parity.py` (`lab.shared-code-lock/v1`).

use crate::json::parse_json;
use crate::sha256::sha256_file;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct ParityResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Resolve the repository name from `.git/config` (supporting worktree gitfiles) without
/// spawning a subprocess in the common case, falling back to `git remote get-url origin`.
pub fn repo_name(root: &Path) -> Option<String> {
    if let Some(url) = read_origin_url_from_git_config(root) {
        if let Some(name) = parse_repo_name_from_url(&url) {
            return Some(name);
        }
    }

    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["remote", "get-url", "origin"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let url = String::from_utf8_lossy(&output.stdout);
    parse_repo_name_from_url(url.trim())
}

fn parse_repo_name_from_url(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let last = trimmed.rsplit(['/', ':']).next()?;
    if last.is_empty() {
        return None;
    }
    let name = last.strip_suffix(".git").unwrap_or(last);
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn read_origin_url_from_git_config(root: &Path) -> Option<String> {
    let dot_git = root.join(".git");
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else if dot_git.is_file() {
        let content = fs::read_to_string(&dot_git).ok()?;
        let rel = content.trim().strip_prefix("gitdir:")?.trim();
        let gd = PathBuf::from(rel);
        let resolved = if gd.is_absolute() { gd } else { root.join(gd) };
        let commondir_file = resolved.join("commondir");
        if commondir_file.is_file() {
            let common_rel = fs::read_to_string(&commondir_file).ok()?;
            let cp = PathBuf::from(common_rel.trim());
            if cp.is_absolute() {
                cp
            } else {
                resolved.join(cp)
            }
        } else {
            resolved
        }
    } else {
        return None;
    };

    let cfg = fs::read_to_string(git_dir.join("config")).ok()?;
    let mut in_origin = false;
    for raw_line in cfg.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_origin = line == "[remote \"origin\"]";
            continue;
        }
        if in_origin {
            if let Some(rest) = line.strip_prefix("url") {
                let rest = rest.trim_start();
                if let Some(val) = rest.strip_prefix('=') {
                    let v = val.trim().trim_matches('"');
                    if !v.is_empty() {
                        return Some(v.to_string());
                    }
                }
            }
        }
    }
    None
}

pub fn check_lab_parity(
    root: &Path,
    repo_override: Option<&str>,
    siblings: bool,
    lock_override: Option<&Path>,
) -> ParityResult {
    let resolved_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let name = match repo_override
        .map(|s| s.to_string())
        .or_else(|| repo_name(&resolved_root))
    {
        Some(n) if !n.is_empty() => n,
        _ => {
            return ParityResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: "lab-parity: cannot determine the repository name\n".to_string(),
            };
        }
    };

    let lock_path = match lock_override {
        Some(p) => p.to_path_buf(),
        None => resolved_root.join("docs").join("shared-code.lock.json"),
    };
    let raw_lock = match fs::read_to_string(&lock_path) {
        Ok(s) => s,
        Err(e) => {
            return ParityResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("lab-parity: cannot read {}: {e}\n", lock_path.display()),
            };
        }
    };
    let lock = match parse_json(&raw_lock) {
        Ok(v) => v,
        Err(e) => {
            return ParityResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("lab-parity: invalid JSON in {}: {e}\n", lock_path.display()),
            };
        }
    };

    let schema = lock.get_str("schema");
    if schema != Some("lab.shared-code-lock/v1") {
        let disp = match schema {
            Some(s) => format!("'{s}'"),
            None => "None".to_string(),
        };
        return ParityResult {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("lab-parity: unknown lock schema {disp}\n"),
        };
    }

    let files = match lock.get("files").and_then(|v| v.as_array()) {
        Some(a) => a,
        None => {
            return ParityResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: "lab-parity: missing files array in lock\n".to_string(),
            };
        }
    };

    let mut errors: Vec<String> = Vec::new();
    let mut checked: usize = 0;

    for entry in files {
        let Some(rel_path) = entry.get_str("path") else {
            continue;
        };
        let Some(repos) = entry.get("repos").and_then(|r| r.as_array()) else {
            continue;
        };
        let in_repos = repos.iter().any(|r| r.as_str() == Some(name.as_str()));
        if !in_repos {
            continue;
        }
        let local = resolved_root.join(rel_path);
        if !local.is_file() {
            errors.push(format!("{rel_path}: missing in this checkout"));
            continue;
        }
        checked += 1;
        let actual = match sha256_file(&local) {
            Ok(d) => d,
            Err(e) => {
                errors.push(format!("{rel_path}: read error ({e})"));
                continue;
            }
        };
        let expected = entry.get_str("sha256").unwrap_or("");
        if actual != expected {
            let owner = entry.get_str("owner").unwrap_or("unknown");
            let act_short = &actual[..actual.len().min(12)];
            let exp_short = &expected[..expected.len().min(12)];
            errors.push(format!(
                "{rel_path}: sha256 {act_short}… != lock {exp_short}… (owner: {owner})"
            ));
        }
    }

    if siblings {
        if let Some(parent) = resolved_root.parent() {
            for entry in files {
                let Some(rel_path) = entry.get_str("path") else {
                    continue;
                };
                let expected = entry.get_str("sha256").unwrap_or("");
                let owner = entry.get_str("owner").unwrap_or("unknown");
                let Some(repos) = entry.get("repos").and_then(|r| r.as_array()) else {
                    continue;
                };
                for r in repos {
                    let Some(repo) = r.as_str() else {
                        continue;
                    };
                    let candidate = parent.join(repo).join(rel_path);
                    if !candidate.is_file() {
                        continue;
                    }
                    checked += 1;
                    if let Ok(actual) = sha256_file(&candidate) {
                        if actual != expected {
                            let act_short = &actual[..actual.len().min(12)];
                            let exp_short = &expected[..expected.len().min(12)];
                            errors.push(format!(
                                "{repo}:{rel_path}: sha256 {act_short}… != lock {exp_short}… (owner: {owner})"
                            ));
                        }
                    }
                }
            }
        }
    }

    if !errors.is_empty() {
        let mut stderr = String::new();
        for line in &errors {
            stderr.push_str("lab-parity: ");
            stderr.push_str(line);
            stderr.push('\n');
        }
        stderr.push_str(&format!(
            "lab-parity: {} problem(s) for {name}\n",
            errors.len()
        ));
        return ParityResult {
            exit_code: 1,
            stdout: String::new(),
            stderr,
        };
    }

    ParityResult {
        exit_code: 0,
        stdout: format!("lab-parity: OK for {name} ({checked} file(s))\n"),
        stderr: String::new(),
    }
}

pub fn run_parity_cli(args: &[String]) -> ParityResult {
    let mut root: Option<PathBuf> = None;
    let mut repo: Option<String> = None;
    let mut siblings = false;
    let mut lock: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                if i >= args.len() {
                    return ParityResult {
                        exit_code: 2,
                        stdout: String::new(),
                        stderr: "error: --root requires a path\n".to_string(),
                    };
                }
                root = Some(PathBuf::from(&args[i]));
            }
            "--repo" => {
                i += 1;
                if i >= args.len() {
                    return ParityResult {
                        exit_code: 2,
                        stdout: String::new(),
                        stderr: "error: --repo requires a value\n".to_string(),
                    };
                }
                repo = Some(args[i].clone());
            }
            "--siblings" => {
                siblings = true;
            }
            "--lock" => {
                i += 1;
                if i >= args.len() {
                    return ParityResult {
                        exit_code: 2,
                        stdout: String::new(),
                        stderr: "error: --lock requires a path\n".to_string(),
                    };
                }
                lock = Some(PathBuf::from(&args[i]));
            }
            "-h" | "--help" => {
                return ParityResult {
                    exit_code: 0,
                    stdout: "Usage: check_lab_parity [--root PATH] [--repo NAME] [--siblings] [--lock PATH]\n"
                        .to_string(),
                    stderr: String::new(),
                };
            }
            other => {
                return ParityResult {
                    exit_code: 2,
                    stdout: String::new(),
                    stderr: format!("error: unrecognized argument {other}\n"),
                };
            }
        }
        i += 1;
    }

    let root_path = root.unwrap_or_else(|| PathBuf::from("."));
    check_lab_parity(&root_path, repo.as_deref(), siblings, lock.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_repo_passes_lab_parity() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let res = check_lab_parity(root, Some("autoresearcher"), false, None);
        assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
        assert_eq!(
            res.stdout,
            "lab-parity: OK for autoresearcher (5 file(s))\n"
        );
    }
}
