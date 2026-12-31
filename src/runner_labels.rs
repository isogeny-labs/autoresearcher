//! Native zero-dependency Rust port of `.github/scripts/check_runner_labels.py`.

use crate::json::{write_escaped_str, JsonValue};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const FORK_GUARD: &str = "head.repo.full_name == github.repository";
pub const EXEMPTIONS: &str = ".github/runner-policy-exemptions.txt";

const UNTRUSTED_EVENTS: &[&str] = &[
    "pull_request",
    "pull_request_target",
    "issue_comment",
    "issues",
    "pull_request_review",
    "pull_request_review_comment",
    "workflow_run",
    "repository_dispatch",
    "discussion",
    "discussion_comment",
    "watch",
    "fork",
];

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn match_hosted_at(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && is_word_byte(bytes[start - 1]) {
        return None;
    }
    let rest = &bytes[start..];
    let prefix_len = if rest.starts_with(b"ubuntu-") {
        7
    } else if rest.starts_with(b"macos-") {
        6
    } else if rest.starts_with(b"windows-") {
        8
    } else {
        return None;
    };

    let mut pos = start + prefix_len;
    if bytes[pos..].starts_with(b"latest") {
        pos += 6;
    } else if pos < bytes.len() && bytes[pos].is_ascii_digit() {
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos + 1 < bytes.len() && bytes[pos] == b'.' && bytes[pos + 1].is_ascii_digit() {
            pos += 1;
            while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                pos += 1;
            }
        }
    } else {
        return None;
    }

    for suffix in [
        &b"-arm64"[..],
        &b"-xlarge"[..],
        &b"-intel"[..],
        &b"-large"[..],
        &b"-arm"[..],
    ] {
        if bytes[pos..].starts_with(suffix) {
            let cand = pos + suffix.len();
            if cand == bytes.len() || !is_word_byte(bytes[cand]) {
                pos = cand;
                break;
            }
        }
    }

    if pos < bytes.len() && is_word_byte(bytes[pos]) {
        return None;
    }
    Some(pos)
}

pub fn is_hosted_fullmatch(s: &str) -> bool {
    match_hosted_at(s.as_bytes(), 0) == Some(s.len())
}

pub fn contains_hosted(s: &str) -> bool {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if matches!(bytes[i], b'u' | b'm' | b'w') && match_hosted_at(bytes, i).is_some() {
            return true;
        }
    }
    false
}

#[inline]
pub fn contains_self_hosted(s: &str) -> bool {
    s.contains("vars.RUNS_ON")
        || s.contains("wrx90")
        || s.contains("MACOS_RUNS_ON")
        || s.contains("self-hosted")
}

/// Match `github\.event_name\s*!=\s*'pull_request'`.
pub fn contains_bypass(s: &str) -> bool {
    let needle = "github.event_name";
    let mut search = s;
    while let Some(idx) = search.find(needle) {
        let after = search[idx + needle.len()..].trim_start();
        if let Some(after_neq) = after.strip_prefix("!=") {
            if after_neq.trim_start().starts_with("'pull_request'") {
                return true;
            }
        }
        search = &search[idx + needle.len()..];
    }
    false
}

/// Drop a trailing YAML comment, keeping `#` inside quotes or `${{ }}`.
pub fn strip_comment(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut quote: Option<char> = None;
    let mut depth: usize = 0;
    let mut index = 0;

    while index < bytes.len() {
        let ch = value[index..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            out.push(ch);
        } else if ch == '\'' || ch == '"' {
            quote = Some(ch);
            out.push(ch);
        } else if bytes[index..].starts_with(b"${{") {
            depth += 1;
            out.push_str("${{");
            index += 3;
            continue;
        } else if bytes[index..].starts_with(b"}}") && depth > 0 {
            depth -= 1;
            out.push_str("}}");
            index += 2;
            continue;
        } else if ch == '#'
            && depth == 0
            && (out.is_empty() || out.ends_with(' ') || out.ends_with('\t'))
        {
            break;
        } else {
            out.push(ch);
        }
        index += ch_len;
    }
    out.trim().to_string()
}

pub fn unquote(value: &str) -> &str {
    let b = value.as_bytes();
    if b.len() > 1 && b[0] == b[b.len() - 1] && (b[0] == b'\'' || b[0] == b'"') {
        &value[1..b.len() - 1]
    } else {
        value
    }
}

pub fn flow_items(value: &str) -> Option<Vec<String>> {
    if !(value.starts_with('[') && value.ends_with(']')) {
        return None;
    }
    let inner = &value[1..value.len() - 1];
    let items = inner
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| unquote(part).to_string())
        .collect();
    Some(items)
}

fn guarded(value: &str, target_trigger: bool, job_if: &str, untrusted: bool) -> bool {
    if !contains_self_hosted(value) {
        return true;
    }
    if !untrusted {
        return true;
    }
    if job_if.contains(FORK_GUARD) || job_if.contains("author_association") {
        return true;
    }
    if !value.contains(FORK_GUARD) || contains_bypass(value) {
        return false;
    }
    if target_trigger && !value.contains("pull_request_target") {
        return false;
    }
    true
}

pub fn classify(
    raw_value: &str,
    public: bool,
    target_trigger: bool,
    job_if: &str,
    untrusted: bool,
) -> &'static str {
    let value = strip_comment(raw_value);
    if value.is_empty() {
        return "ok";
    }

    if let Some(items) = flow_items(&value) {
        if items.iter().any(|i| is_hosted_fullmatch(i)) {
            return "bare";
        }
        if public && untrusted && job_if.is_empty() && items.iter().any(|i| contains_self_hosted(i))
        {
            return "unguarded";
        }
        return "ok";
    }

    if value.contains("${{") {
        if !contains_hosted(&value) {
            return if public && !guarded(&value, target_trigger, job_if, untrusted) {
                "unguarded"
            } else {
                "ok"
            };
        }
        if !(value.contains("&&") || value.contains("||") || value.contains('?')) {
            return "bare";
        }
        if !contains_self_hosted(&value) {
            return "hosted-only";
        }
        return if public && !guarded(&value, target_trigger, job_if, untrusted) {
            "unguarded"
        } else {
            "fallback"
        };
    }

    let label = unquote(&value);
    if is_hosted_fullmatch(label) {
        return "bare";
    }
    if public && contains_self_hosted(label) {
        "unguarded"
    } else {
        "ok"
    }
}

pub fn workflow_triggers(text: &str) -> BTreeSet<String> {
    let lines: Vec<&str> = text.lines().collect();

    // First look for `^on:[ \t]*$` (block `on:`).
    if let Some(idx) = lines.iter().position(|l| {
        if let Some(rest) = l.strip_prefix("on:") {
            rest.chars().all(|c| c == ' ' || c == '\t')
        } else {
            false
        }
    }) {
        let mut out = BTreeSet::new();
        for &line in &lines[idx + 1..] {
            if !line.trim().is_empty() && !line.starts_with(' ') && !line.starts_with('\t') {
                break;
            }
            if let Some(after_indent) = line.strip_prefix("  ") {
                if let Some(colon) = after_indent.find(':') {
                    let key = &after_indent[..colon];
                    if !key.is_empty() && key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
                        out.insert(key.to_string());
                    }
                }
            }
        }
        return out;
    }

    // Inline `^on:\s*(.+)$`.
    for line in lines {
        if let Some(rest) = line.strip_prefix("on:") {
            let raw = rest.trim();
            if !raw.is_empty() {
                if raw.starts_with('[') && raw.ends_with(']') {
                    return raw[1..raw.len() - 1]
                        .split(',')
                        .map(|t| t.trim().trim_matches(['\'', '"']).to_string())
                        .collect();
                }
                let mut set = BTreeSet::new();
                set.insert(raw.to_string());
                return set;
            }
        }
    }

    BTreeSet::new()
}

fn match_runs_on(line: &str) -> Option<&str> {
    let trimmed = line.trim_start_matches([' ', '\t']);
    trimmed.strip_prefix("runs-on:")
}

fn match_seq_item(line: &str) -> Option<&str> {
    let trimmed = line.trim_start_matches([' ', '\t']);
    let after_dash = trimmed.strip_prefix('-')?;
    if !after_dash.starts_with([' ', '\t']) {
        return None;
    }
    let item = after_dash.trim_matches([' ', '\t']);
    if item.is_empty() {
        None
    } else {
        Some(item)
    }
}

fn join_runs_on(lines: &[&str], index: usize) -> (String, usize) {
    let rest = match_runs_on(lines[index]).unwrap_or("").trim();
    let mut value = rest.to_string();
    let mut used = 1;
    if value.matches("${{").count() > value.matches("}}").count() {
        for &nxt in &lines[index + 1..] {
            value.push(' ');
            value.push_str(nxt.trim());
            used += 1;
            if value.matches("${{").count() <= value.matches("}}").count() {
                break;
            }
        }
    }
    let collapsed = value.split_whitespace().collect::<Vec<_>>().join(" ");
    (collapsed, used)
}

fn match_matrix_ref(value: &str) -> Option<&str> {
    let inner = value.strip_prefix("${{")?.strip_suffix("}}")?.trim();
    let key = inner.strip_prefix("matrix.")?;
    let bytes = key.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return None;
    }
    if bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        Some(key)
    } else {
        None
    }
}

pub fn matrix_values(lines: &[&str], start: usize, end: usize, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let end = end.min(lines.len());
    let key_colon = format!("{key}:");
    for &line in &lines[start..end] {
        let trimmed = line.trim();
        if let Some(after_key) = trimmed.strip_prefix(&key_colon) {
            let raw = after_key.trim();
            if raw.starts_with('[') && raw.ends_with(']') {
                for part in raw[1..raw.len() - 1].split(',') {
                    let p = part.trim();
                    if !p.is_empty() {
                        out.push(p.trim_matches(['\'', '"']).to_string());
                    }
                }
                continue;
            } else if !raw.is_empty() && !raw.starts_with('#') {
                out.push(raw.trim_matches(['\'', '"']).to_string());
                continue;
            }
        }

        // `include` entries: `- { os: ubuntu-latest, cc: gcc }`
        let bytes = line.as_bytes();
        let mut idx = 0;
        while idx < bytes.len() {
            if bytes[idx] == b'{' || bytes[idx] == b',' {
                let after = line[idx + 1..].trim_start();
                if let Some(after_k) = after.strip_prefix(&key_colon) {
                    let val_start = after_k.trim_start();
                    let len = val_start
                        .bytes()
                        .take_while(|b| {
                            b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-')
                        })
                        .count();
                    if len > 0 {
                        out.push(val_start[..len].to_string());
                    }
                }
            }
            idx += 1;
        }
    }
    out
}

fn line_indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn is_job_header_after_indent(trimmed: &str) -> bool {
    let Some(colon) = trimmed.find(':') else {
        return false;
    };
    if colon == 0 {
        return false;
    }
    trimmed[..colon]
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn job_spans(lines: &[&str]) -> Vec<(usize, usize, usize)> {
    let Some(top) = lines.iter().position(|l| {
        if let Some(rest) = l.strip_prefix("jobs:") {
            rest.trim().is_empty()
        } else {
            false
        }
    }) else {
        return Vec::new();
    };

    let depth = lines[top + 1..]
        .iter()
        .find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .map(|l| line_indent(l))
        .unwrap_or(2);

    let mut spans = Vec::new();
    let mut cur: Option<usize> = None;
    for (offset, &line) in lines[top + 1..].iter().enumerate() {
        let i = top + 1 + offset;
        if line.trim().is_empty() {
            continue;
        }
        let ind = line_indent(line);
        let trimmed = line.trim_start();
        if ind == depth && is_job_header_after_indent(trimmed) {
            if let Some(prev) = cur {
                spans.push((prev, i, depth + 2));
            }
            cur = Some(i);
        } else if ind < depth {
            break;
        }
    }
    if let Some(prev) = cur {
        spans.push((prev, lines.len(), depth + 2));
    }
    spans
}

fn job_if(lines: &[&str], start: usize, end: usize, body: usize) -> String {
    let end = end.min(lines.len());
    for i in start..end {
        let line = lines[i];
        if line.trim().is_empty() {
            continue;
        }
        if line_indent(line) != body {
            continue;
        }
        let trimmed = line.trim_start();
        let Some(rest_raw) = trimmed.strip_prefix("if:") else {
            continue;
        };
        let rest = rest_raw.trim();
        if !rest.is_empty() && !matches!(rest, "|" | ">" | "|-" | ">-" | "|+" | ">+") {
            return rest.to_string();
        }
        let mut parts = Vec::new();
        for &nxt in &lines[i + 1..] {
            if !nxt.trim().is_empty() && line_indent(nxt) <= body {
                break;
            }
            let t = nxt.trim();
            if !t.is_empty() {
                parts.push(t);
            }
        }
        return parts.join(" ");
    }
    String::new()
}

pub fn workflow_files(root: &Path) -> Vec<PathBuf> {
    let base = root.join(".github").join("workflows");
    let Ok(entries) = fs::read_dir(&base) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|d| d.path()))
        .filter(|p| {
            p.is_file() && matches!(p.extension().and_then(|s| s.to_str()), Some("yml" | "yaml"))
        })
        .collect();
    paths.sort();
    paths
}

pub fn read_exemptions(root: &Path) -> BTreeSet<String> {
    let path = root.join(EXEMPTIONS);
    let Ok(content) = fs::read_to_string(&path) else {
        return BTreeSet::new();
    };
    content
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn relpath_unix(path: &Path, root: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(root) {
        return rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
    }
    path.to_string_lossy().replace('\\', "/")
}

fn truncate_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

pub fn scan(paths: &[PathBuf], root: &Path, public: bool) -> BTreeMap<String, Vec<String>> {
    let mut found: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for path in paths {
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        let lines: Vec<&str> = text.lines().collect();
        let triggers = workflow_triggers(&text);
        let target_trigger = triggers.contains("pull_request_target");
        let untrusted = UNTRUSTED_EVENTS.iter().any(|ev| triggers.contains(*ev));
        let spans = job_spans(&lines);
        let rel = relpath_unix(path, root);

        let mut i = 0;
        while i < lines.len() {
            if match_runs_on(lines[i]).is_none() {
                i += 1;
                continue;
            }
            let (mut value, used) = join_runs_on(&lines, i);
            let number = i + 1;
            i += used;
            if value.is_empty() {
                let seq: Vec<&str> = lines[number..]
                    .iter()
                    .filter_map(|n| match_seq_item(n))
                    .collect();
                if seq.is_empty() {
                    continue;
                }
                value = format!("[{}]", seq.join(","));
            }
            let span = spans
                .iter()
                .copied()
                .find(|&(s0, s1, _)| s0 < number && number <= s1);
            let cond = match span {
                Some((s0, s1, b)) => job_if(&lines, s0, s1, b),
                None => String::new(),
            };
            let mut verdict = classify(&value, public, target_trigger, &cond, untrusted);
            if verdict == "ok" {
                if let (Some(key), Some((s0, s1, _))) = (match_matrix_ref(&value), span) {
                    let vals = matrix_values(&lines, s0, s1, key);
                    if vals.iter().any(|v| is_hosted_fullmatch(v)) {
                        verdict = "bare";
                        let uniq: BTreeSet<String> = vals.into_iter().collect();
                        let joined = uniq.into_iter().collect::<Vec<_>>().join(", ");
                        value = format!("{value} -> matrix {key}: {joined}");
                    }
                }
            }
            if verdict != "ok" {
                let entry = format!("{rel}:{number}: {}", truncate_chars(&value, 200));
                found.entry(verdict.to_string()).or_default().push(entry);
            }
        }
    }

    found
}

pub fn scan_json(paths: &[PathBuf], root: &Path, public: bool) -> String {
    let found = scan(paths, root, public);
    let mut obj = JsonValue::object();
    for (k, items) in found {
        obj.insert(
            k,
            JsonValue::Array(items.into_iter().map(JsonValue::Str).collect()),
        );
    }
    obj.to_canon()
}

#[derive(Debug, Clone)]
pub struct RunnerPolicyResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

fn label_description(verdict: &str) -> &'static str {
    match verdict {
        "bare" => "target a GitHub-hosted runner directly",
        "hosted-only" => "have no self-hosted branch at all, so their only route is hosted",
        "unguarded" => "expose a self-hosted runner to pull requests from forks",
        "fallback" => "keep a hosted label as the fallback of a self-hosted branch",
        _ => "",
    }
}

pub fn run_runner_labels(
    root: &str,
    strict: bool,
    require_fork_guard: bool,
    allow_empty: bool,
) -> RunnerPolicyResult {
    let root_path = Path::new(root);
    let paths = workflow_files(root_path);
    let mut stdout = String::new();

    if paths.is_empty() {
        stdout.push_str(&format!(
            "check_runner_labels: no workflow file under {root}/.github/workflows\n"
        ));
        if allow_empty {
            return RunnerPolicyResult {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            };
        }
        stdout.push_str(
            "ERROR: nothing was scanned. If that is expected, pass --allow-empty; otherwise the checkout is incomplete.\n",
        );
        return RunnerPolicyResult {
            exit_code: 1,
            stdout,
            stderr: String::new(),
        };
    }

    let exempt = read_exemptions(root_path);
    let found = scan(&paths, root_path, require_fork_guard);
    stdout.push_str(&format!(
        "check_runner_labels: {} workflow file(s) scanned\n",
        paths.len()
    ));

    let mut failing: BTreeSet<&str> = BTreeSet::from(["bare", "hosted-only"]);
    if require_fork_guard {
        failing.insert("unguarded");
    }
    if strict {
        failing.insert("fallback");
    }

    let mut status = 0;
    for verdict in ["bare", "hosted-only", "unguarded", "fallback"] {
        let Some(items) = found.get(verdict) else {
            continue;
        };
        if items.is_empty() {
            continue;
        }
        let live: Vec<&String> = items
            .iter()
            .filter(|i| {
                let path_part = i.split(':').next().unwrap_or("");
                !exempt.contains(path_part)
            })
            .collect();
        let skipped = items.len() - live.len();
        let fatal = failing.contains(verdict) && !live.is_empty();
        let head = if fatal { "ERROR" } else { "note" };
        stdout.push_str(&format!(
            "\n{head}: {} job(s) {}.\n",
            items.len(),
            label_description(verdict)
        ));
        if skipped > 0 {
            stdout.push_str(&format!("       {skipped} exempt via {EXEMPTIONS}.\n"));
        }
        if fatal || matches!(verdict, "bare" | "hosted-only") {
            for item in live.iter().take(60) {
                stdout.push_str("  ");
                stdout.push_str(item);
                stdout.push('\n');
            }
            if live.len() > 60 {
                stdout.push_str(&format!("  ... and {} more\n", live.len() - 60));
            }
        }
        if fatal {
            status = 1;
        }
    }

    if found.is_empty() {
        stdout.push_str("check_runner_labels: no GitHub-hosted runner label found.\n");
    }
    if status != 0 {
        stdout.push_str("\nUse ${{ vars.RUNS_ON || 'wrx90' }} (Linux) or the MACOS_RUNS_ON\n");
        stdout.push_str("expression (macOS). See .github/actionlint.yaml.\n");
    }

    RunnerPolicyResult {
        exit_code: status,
        stdout,
        stderr: String::new(),
    }
}

pub fn run_runner_labels_cli(args: &[String]) -> RunnerPolicyResult {
    let mut root = ".".to_string();
    let mut strict = false;
    let mut require_fork_guard = false;
    let mut allow_empty = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                if i >= args.len() {
                    return RunnerPolicyResult {
                        exit_code: 2,
                        stdout: String::new(),
                        stderr: "error: --root requires a path\n".to_string(),
                    };
                }
                root = args[i].clone();
            }
            "--strict" => strict = true,
            "--require-fork-guard" => require_fork_guard = true,
            "--allow-empty" => allow_empty = true,
            "-h" | "--help" => {
                return RunnerPolicyResult {
                    exit_code: 0,
                    stdout: "Usage: check_runner_labels [--root DIR] [--strict] [--require-fork-guard] [--allow-empty]\n"
                        .to_string(),
                    stderr: String::new(),
                };
            }
            other => {
                return RunnerPolicyResult {
                    exit_code: 2,
                    stdout: String::new(),
                    stderr: format!("error: unrecognized argument {other}\n"),
                };
            }
        }
        i += 1;
    }

    run_runner_labels(&root, strict, require_fork_guard, allow_empty)
}

pub fn triggers_json(text: &str) -> String {
    let trigs = workflow_triggers(text);
    let mut out = String::from("[");
    for (i, t) in trigs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_escaped_str(&mut out, t);
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SELF_HOSTED_EXPR: &str = "${{ vars.RUNS_ON || 'wrx90' }}";
    const MAC_EXPR: &str =
        "${{ fromJSON(vars.MACOS_RUNS_ON || '[\"self-hosted\",\"macOS\",\"isogeny-mac\"]') }}";
    const FALLBACK_EXPR: &str =
        "${{ github.event.repository.private && (vars.RUNS_ON || 'wrx90') || 'ubuntu-24.04' }}";
    const HOSTED_ONLY_EXPR: &str = "${{ github.event_name == 'push' && contains(vars.CRYPTO_EKS_WORKFLOWS, '|a.yml|') && 'crypto-eks-linux' || 'ubuntu-latest' }}";
    const GUARD_EXPR: &str = "(github.event_name == 'push' || ((github.event_name == 'pull_request' || github.event_name == 'pull_request_target') && github.event.pull_request.head.repo.full_name == github.repository))";

    #[test]
    fn classify_matches_all_python_cases() {
        for label in [
            "ubuntu-latest",
            "ubuntu-24.04",
            "ubuntu-24.04-arm",
            "ubuntu-22.04",
            "macos-14",
            "macos-latest",
            "macos-15-intel",
            "windows-latest",
            "windows-2022",
        ] {
            assert_eq!(classify(label, false, false, "", true), "bare", "{label}");
        }
        assert_eq!(classify("'ubuntu-latest'", false, false, "", true), "bare");
        assert_eq!(classify("\"macos-14\"", false, false, "", true), "bare");
        assert_eq!(
            classify("ubuntu-latest # temporary", false, false, "", true),
            "bare"
        );
        assert_eq!(
            classify("[self-hosted, ubuntu-latest]", false, false, "", true),
            "bare"
        );
        assert_eq!(
            classify(
                "[self-hosted, Linux, X64, kata-kvm]",
                false,
                false,
                "",
                true
            ),
            "ok"
        );
        assert_eq!(
            classify("[self-hosted, Linux, X64, kata-kvm]", true, false, "", true),
            "unguarded"
        );
        assert_eq!(
            classify("${{ 'ubuntu-latest' }}", false, false, "", true),
            "bare"
        );
        assert_eq!(
            classify(HOSTED_ONLY_EXPR, false, false, "", true),
            "hosted-only"
        );
        for label in [
            SELF_HOSTED_EXPR,
            MAC_EXPR,
            "wrx90",
            "crypto-eks-linux",
            "crypto-gke-linux",
            "self-hosted",
            "isogeny-mac",
            "ubuntu-pool",
            "wrx90-8",
        ] {
            assert_eq!(classify(label, false, false, "", true), "ok", "{label}");
        }
        assert_eq!(classify(FALLBACK_EXPR, false, false, "", true), "fallback");
        assert_eq!(
            classify(
                "${{ vars.RUNS_ON || 'wrx90' }} # pinned",
                false,
                false,
                "",
                true
            ),
            "ok"
        );

        let old_guard = "${{ (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository) && (vars.RUNS_ON || 'wrx90') || 'ubuntu-latest' }}";
        assert_eq!(classify(old_guard, true, false, "", true), "unguarded");

        let guarded_expr =
            format!("${{{{ {GUARD_EXPR} && (vars.RUNS_ON || 'wrx90') || 'ubuntu-latest' }}}}");
        assert_eq!(classify(&guarded_expr, true, false, "", true), "fallback");
    }

    #[test]
    fn current_repo_workflows_pass_strict_fork_guard() {
        let root = env!("CARGO_MANIFEST_DIR");
        let res = run_runner_labels(root, true, true, false);
        assert_eq!(res.exit_code, 0, "stdout:\n{}", res.stdout);
        assert!(res.stdout.contains("no GitHub-hosted runner label found."));
    }
}
