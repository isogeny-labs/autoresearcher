//! Native zero-dependency Rust engine for `isogeny-labs/autoresearcher`.
//!
//! Exposes both idiomatic Rust modules (`sha256`, `json`, `parity`, `runner_labels`,
//! `adherence_core`, `adherence_cli`) and C-ABI `extern "C"` entry points for zero-overhead
//! `ctypes` delegation from Python scripts.

pub mod adherence_cli;
pub mod adherence_core;
pub mod json;
pub mod parity;
pub mod runner_labels;
pub mod sha256;

use crate::adherence_cli::run_audit_cli;
use crate::adherence_core::{
    has_secret, load_taxonomy_cached, redact, KeywordScratch, LABELLED_KINDS,
};
use crate::json::{parse_json, JsonValue};
use crate::parity::run_parity_cli;
use crate::runner_labels::{
    classify, run_runner_labels_cli, scan_json, strip_comment, triggers_json,
};
use crate::sha256::{sha256_file, sha256_hex};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::catch_unwind;
use std::path::{Path, PathBuf};

fn to_c_string(s: String) -> *mut c_char {
    // Interior NUL bytes cannot exist in valid JSON/text outputs unless escaped; strip defensively.
    let clean = if s.as_bytes().contains(&0) {
        s.replace('\0', "")
    } else {
        s
    };
    CString::new(clean)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

unsafe fn from_c_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: Caller passes a valid NUL-terminated UTF-8 string pointer.
    unsafe { CStr::from_ptr(ptr) }.to_str().ok()
}

fn parse_string_array(raw_json: &str) -> Option<Vec<String>> {
    let val = parse_json(raw_json).ok()?;
    let arr = val.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(item.as_str()?.to_string());
    }
    Some(out)
}

fn cli_response_json(exit_code: i32, stdout: String, stderr: String) -> String {
    JsonValue::Object(vec![
        ("exit_code".into(), JsonValue::Int(exit_code as i64)),
        ("stdout".into(), JsonValue::Str(stdout)),
        ("stderr".into(), JsonValue::Str(stderr)),
    ])
    .to_canon()
}

/// Free a string previously returned by any `ar_*` function.
///
/// # Safety
/// `ptr` must be either null or a pointer returned by an `ar_*` function in this library
/// that has not yet been freed.
#[no_mangle]
pub unsafe extern "C" fn ar_free_str(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: `ptr` was allocated via `CString::into_raw` in this module.
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }
}

#[no_mangle]
pub extern "C" fn ar_version() -> *mut c_char {
    to_c_string(
        option_env!("CARGO_PKG_VERSION")
            .unwrap_or("0.1.0")
            .to_string(),
    )
}

/// Compute SHA-256 hex digest of an arbitrary byte slice.
///
/// # Safety
/// If `len > 0`, `ptr` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn ar_sha256_bytes(ptr: *const u8, len: usize) -> *mut c_char {
    let res = catch_unwind(|| {
        let slice = if len == 0 {
            &[][..]
        } else if ptr.is_null() {
            return std::ptr::null_mut();
        } else {
            // SAFETY: Caller guarantees `ptr` is valid for `len` bytes.
            unsafe { std::slice::from_raw_parts(ptr, len) }
        };
        to_c_string(sha256_hex(slice))
    });
    res.unwrap_or(std::ptr::null_mut())
}

/// Compute SHA-256 hex digest of a file on disk (returns empty string on I/O error).
///
/// # Safety
/// `path` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn ar_sha256_file(path: *const c_char) -> *mut c_char {
    let res = catch_unwind(|| {
        let Some(p) = (unsafe { from_c_str(path) }) else {
            return to_c_string(String::new());
        };
        match sha256_file(Path::new(p)) {
            Ok(hex) => to_c_string(hex),
            Err(_) => to_c_string(String::new()),
        }
    });
    res.unwrap_or(std::ptr::null_mut())
}

/// Redact all 7 secret patterns in `text`.
///
/// # Safety
/// `text` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn ar_redact(text: *const c_char) -> *mut c_char {
    let res = catch_unwind(|| {
        let Some(s) = (unsafe { from_c_str(text) }) else {
            return std::ptr::null_mut();
        };
        to_c_string(redact(s))
    });
    res.unwrap_or(std::ptr::null_mut())
}

/// Check whether `text` matches any secret pattern (1 = yes, 0 = no, -1 = invalid input).
///
/// # Safety
/// `text` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn ar_has_secret(text: *const c_char) -> i32 {
    let res = catch_unwind(|| {
        let Some(s) = (unsafe { from_c_str(text) }) else {
            return -1;
        };
        i32::from(has_secret(s))
    });
    res.unwrap_or(-1)
}

/// Strip YAML comments from a `runs-on` expression while preserving `#` in quotes and `${{ }}`.
///
/// # Safety
/// `val` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn ar_runner_strip_comment(val: *const c_char) -> *mut c_char {
    let res = catch_unwind(|| {
        let Some(s) = (unsafe { from_c_str(val) }) else {
            return std::ptr::null_mut();
        };
        to_c_string(strip_comment(s))
    });
    res.unwrap_or(std::ptr::null_mut())
}

/// Classify a workflow `runs-on` expression into `bare`, `hosted-only`, `unguarded`, `fallback`, or `ok`.
///
/// # Safety
/// `val` and `job_if` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn ar_runner_classify(
    val: *const c_char,
    public: i32,
    target_trigger: i32,
    job_if: *const c_char,
    untrusted: i32,
) -> *mut c_char {
    let res = catch_unwind(|| {
        let Some(v) = (unsafe { from_c_str(val) }) else {
            return std::ptr::null_mut();
        };
        let jif = unsafe { from_c_str(job_if) }.unwrap_or("");
        let verdict = classify(v, public != 0, target_trigger != 0, jif, untrusted != 0);
        to_c_string(verdict.to_string())
    });
    res.unwrap_or(std::ptr::null_mut())
}

/// Extract workflow trigger event names under `on:` as a JSON string array.
///
/// # Safety
/// `text` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn ar_runner_triggers_json(text: *const c_char) -> *mut c_char {
    let res = catch_unwind(|| {
        let Some(t) = (unsafe { from_c_str(text) }) else {
            return std::ptr::null_mut();
        };
        to_c_string(triggers_json(t))
    });
    res.unwrap_or(std::ptr::null_mut())
}

/// Scan a JSON list of workflow file paths and return the verdict map as canonical JSON.
///
/// # Safety
/// `paths_json` and `root` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn ar_runner_scan_json(
    paths_json: *const c_char,
    root: *const c_char,
    public: i32,
) -> *mut c_char {
    let res = catch_unwind(|| {
        let Some(pj) = (unsafe { from_c_str(paths_json) }) else {
            return std::ptr::null_mut();
        };
        let Some(rt) = (unsafe { from_c_str(root) }) else {
            return std::ptr::null_mut();
        };
        let Some(list) = parse_string_array(pj) else {
            return std::ptr::null_mut();
        };
        let pbufs: Vec<PathBuf> = list.into_iter().map(PathBuf::from).collect();
        to_c_string(scan_json(&pbufs, Path::new(rt), public != 0))
    });
    res.unwrap_or(std::ptr::null_mut())
}

/// Execute `check_runner_labels` CLI arguments and return `{"exit_code","stdout","stderr"}` JSON.
///
/// # Safety
/// `args_json` must be a valid NUL-terminated UTF-8 JSON array of argument strings.
#[no_mangle]
pub unsafe extern "C" fn ar_runner_cli_json(args_json: *const c_char) -> *mut c_char {
    let res = catch_unwind(|| {
        let Some(aj) = (unsafe { from_c_str(args_json) }) else {
            return std::ptr::null_mut();
        };
        let Some(args) = parse_string_array(aj) else {
            return to_c_string(cli_response_json(
                2,
                String::new(),
                "invalid args JSON\n".into(),
            ));
        };
        let out = run_runner_labels_cli(&args);
        to_c_string(cli_response_json(out.exit_code, out.stdout, out.stderr))
    });
    res.unwrap_or(std::ptr::null_mut())
}

/// Execute `check_lab_parity` CLI arguments and return `{"exit_code","stdout","stderr"}` JSON.
///
/// # Safety
/// `args_json` must be a valid NUL-terminated UTF-8 JSON array of argument strings.
#[no_mangle]
pub unsafe extern "C" fn ar_parity_cli_json(args_json: *const c_char) -> *mut c_char {
    let res = catch_unwind(|| {
        let Some(aj) = (unsafe { from_c_str(args_json) }) else {
            return std::ptr::null_mut();
        };
        let Some(args) = parse_string_array(aj) else {
            return to_c_string(cli_response_json(
                2,
                String::new(),
                "invalid args JSON\n".into(),
            ));
        };
        let out = run_parity_cli(&args);
        to_c_string(cli_response_json(out.exit_code, out.stdout, out.stderr))
    });
    res.unwrap_or(std::ptr::null_mut())
}

/// Execute `adherence_audit` CLI arguments and return `{"exit_code","stdout","stderr"}` JSON.
///
/// # Safety
/// `args_json` must be a valid NUL-terminated UTF-8 JSON array of argument strings.
#[no_mangle]
pub unsafe extern "C" fn ar_audit_cli_json(args_json: *const c_char) -> *mut c_char {
    let res = catch_unwind(|| {
        let Some(aj) = (unsafe { from_c_str(args_json) }) else {
            return std::ptr::null_mut();
        };
        let Some(args) = parse_string_array(aj) else {
            return to_c_string(cli_response_json(
                2,
                String::new(),
                "invalid args JSON\n".into(),
            ));
        };
        let out = run_audit_cli(&args);
        to_c_string(cli_response_json(out.exit_code, out.stdout, out.stderr))
    });
    res.unwrap_or(std::ptr::null_mut())
}

/// Batch keyword-classify an in-memory JSON array of events against a frozen taxonomy file.
/// Returns `{"ok": true, "labels": [[i, node_id], ...]}` or `{"ok": false, "error": "..."}`.
///
/// # Safety
/// `taxonomy_path` and `events_json` must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn ar_classify_keywords_batch_json(
    taxonomy_path: *const c_char,
    events_json: *const c_char,
) -> *mut c_char {
    let res = catch_unwind(|| {
        let Some(tp) = (unsafe { from_c_str(taxonomy_path) }) else {
            return std::ptr::null_mut();
        };
        let Some(ej) = (unsafe { from_c_str(events_json) }) else {
            return std::ptr::null_mut();
        };
        let step: Result<String, String> = (|| {
            let (_, compiled) = load_taxonomy_cached(Path::new(tp))?;
            let mut scratch = KeywordScratch::new(&compiled);
            let evs_val = parse_json(ej).map_err(|e| format!("events JSON: {e}"))?;
            let evs = evs_val
                .as_array()
                .ok_or_else(|| "events must be a JSON array".to_string())?;
            let mut pairs = Vec::with_capacity(evs.len());
            for e in evs {
                let kind = e.get_str("kind").unwrap_or("");
                if !LABELLED_KINDS.contains(&kind) {
                    continue;
                }
                let idx = e.get_i64("i").unwrap_or(0);
                let text = e.get_str("text").unwrap_or("");
                let label = compiled.label_event_with_scratch(kind, text, &mut scratch);
                pairs.push(JsonValue::Array(vec![
                    JsonValue::Int(idx),
                    JsonValue::Str(label.to_string()),
                ]));
            }
            Ok(JsonValue::Object(vec![
                ("ok".into(), JsonValue::Bool(true)),
                ("labels".into(), JsonValue::Array(pairs)),
            ])
            .to_canon())
        })();
        match step {
            Ok(s) => to_c_string(s),
            Err(err) => to_c_string(
                JsonValue::Object(vec![
                    ("ok".into(), JsonValue::Bool(false)),
                    ("error".into(), JsonValue::Str(err)),
                ])
                .to_canon(),
            ),
        }
    });
    res.unwrap_or(std::ptr::null_mut())
}
