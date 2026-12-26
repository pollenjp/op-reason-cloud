use serde::{Deserialize, Serialize};
use std::env;

/// Environment variable carrying the human-readable reason for a cloud credential request.
///
/// Values starting with `pct:` are decoded as percent-encoded UTF-8, matching
/// `op-reason`'s `OPREASON_SSH_REASON` convention.
pub const ENV_REASON: &str = "OPREASON_CLOUD_REASON";

/// Environment variable indicating where the reason originated
/// (e.g. `bash-description`, `powershell-description`, `manual`).
pub const ENV_REASON_SOURCE: &str = "OPREASON_CLOUD_REASON_SOURCE";

/// Optional explicit caller root identifier override (useful for grouping calls or tests).
pub const ENV_CALLER_ID: &str = "OPREASON_CLOUD_CALLER_ID";

/// Prefix indicating percent-encoded UTF-8 reason text.
pub const ENCODED_PREFIX: &str = "pct:";

/// Maximum length for formatted reason strings passed to `op-reason`.
const MAX_REASON_CHARS: usize = 512;

/// Maximum length for reason source labels.
const MAX_SOURCE_CHARS: usize = 64;

/// Maximum length for captured parent command summary.
#[cfg(target_os = "linux")]
const MAX_CMD_CHARS: usize = 160;

/// Encode a reason string with the `pct:` prefix using shell-inert characters
/// (`[A-Za-z0-9_.%-]`), matching `op-reason`'s encoding contract.
pub fn encode_reason(reason: &str) -> String {
    let mut out = String::from(ENCODED_PREFIX);
    for b in reason.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Decode a reason string from `OPREASON_CLOUD_REASON`.
///
/// If `value` begins with `pct:`, percent-encoded bytes are decoded and converted
/// to UTF-8. If the resulting bytes are not valid UTF-8, the original `value` is
/// returned verbatim (matching `op-reason-core`'s `decode_reason`).
pub fn decode_reason(value: &str) -> String {
    let Some(rest) = value.strip_prefix(ENCODED_PREFIX) else {
        return value.to_owned();
    };
    let b = rest.as_bytes();
    let mut bytes = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        match (
            b[i],
            b.get(i + 1).copied().and_then(hex),
            b.get(i + 2).copied().and_then(hex),
        ) {
            (b'%', Some(hi), Some(lo)) => {
                bytes.push((hi * 16 + lo) as u8);
                i += 3;
            }
            (c, _, _) => {
                bytes.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| value.to_owned())
}

/// Strip or visibly escape ASCII control characters and Unicode bidi/zero-width
/// spoofing characters, collapsing runs of whitespace into single spaces.
pub fn sanitize_text(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_chars));
    let mut prev_space = true;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        if is_hidden_or_bidi(ch) || ch.is_control() {
            out.push_str(&format!("<U+{:04X}>", ch as u32));
            prev_space = false;
            continue;
        }
        out.push(ch);
        prev_space = false;
    }
    let trimmed = out.trim();
    clip_chars(trimmed, max_chars)
}

fn is_hidden_or_bidi(c: char) -> bool {
    matches!(
        c as u32,
        0x200B..=0x200F // zero-width & LRM/RLM
        | 0x202A..=0x202E // bidi embedding / override (e.g. RLO U+202E)
        | 0x2066..=0x2069 // bidi isolates
        | 0xFEFF          // BOM / ZWNBSP
    )
}

fn clip_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let taken: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() && max_chars > 1 {
        let mut clipped: String = taken.chars().take(max_chars - 1).collect();
        clipped.push('…');
        clipped
    } else {
        taken
    }
}

/// Context identifying who is requesting a cloud credential and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerContext {
    /// Current client process PID.
    pub pid: u32,
    /// Parent process PID, when available.
    pub ppid: Option<u32>,
    /// Stable identifier for the calling root invocation, used to scope per-call caching.
    pub caller_root_id: String,
    /// Optional summary of the parent process command line.
    pub parent_command: Option<String>,
    /// Decoded and sanitized human-readable reason, if supplied.
    pub reason: Option<String>,
    /// Sanitized reason source (e.g. `bash-description`), if supplied.
    pub reason_source: Option<String>,
}

impl CallerContext {
    /// Collect caller context from the current process and environment variables.
    pub fn from_current_process(reason_override: Option<&str>) -> Self {
        let pid = std::process::id();
        let raw_reason = reason_override
            .map(ToOwned::to_owned)
            .or_else(|| env::var(ENV_REASON).ok());
        let reason = raw_reason
            .map(|r| decode_reason(&r))
            .map(|r| sanitize_text(&r, MAX_REASON_CHARS))
            .filter(|r| !r.is_empty());
        let reason_source = if reason.is_some() {
            env::var(ENV_REASON_SOURCE)
                .ok()
                .map(|s| sanitize_text(&s, MAX_SOURCE_CHARS))
                .filter(|s| !s.is_empty())
        } else {
            None
        };

        let (ppid, parent_command, proc_root_id) = inspect_parent_process(pid);
        let caller_root_id = env::var(ENV_CALLER_ID)
            .ok()
            .map(|v| sanitize_text(&v, 128))
            .filter(|v| !v.is_empty())
            .unwrap_or(proc_root_id);

        Self {
            pid,
            ppid,
            caller_root_id,
            parent_command,
            reason,
            reason_source,
        }
    }

    /// Construct a `CallerContext` explicitly (useful in unit tests).
    pub fn for_test(caller_root_id: impl Into<String>, reason: Option<&str>) -> Self {
        Self {
            pid: 1000,
            ppid: Some(999),
            caller_root_id: caller_root_id.into(),
            parent_command: Some("test-runner".to_owned()),
            reason: reason
                .map(decode_reason)
                .map(|r| sanitize_text(&r, MAX_REASON_CHARS))
                .filter(|r| !r.is_empty()),
            reason_source: Some("unit-test".to_owned()),
        }
    }

    /// Build the `--reason` string sent to `op-reason`.
    pub fn format_op_reason(&self, action: &str, profile: &str) -> String {
        let mut parts = Vec::new();
        match (&self.reason, &self.reason_source) {
            (Some(r), Some(src)) => parts.push(format!("{r} [{src}]")),
            (Some(r), None) => parts.push(r.clone()),
            (None, _) => parts.push(format!("Cloud credential access ({action})")),
        }
        parts.push(format!("profile={profile}"));
        if let Some(cmd) = &self.parent_command
            && !cmd.is_empty()
        {
            parts.push(format!("caller={cmd}"));
        } else {
            parts.push(format!("pid={}", self.pid));
        }
        sanitize_text(&parts.join(" | "), MAX_REASON_CHARS)
    }
}

#[cfg(target_os = "linux")]
fn inspect_parent_process(pid: u32) -> (Option<u32>, Option<String>, String) {
    let ppid = read_linux_ppid(pid);
    let Some(parent) = ppid else {
        return (None, None, format!("pid:{pid}"));
    };
    let parent_cmd = read_linux_cmdline(parent);
    let root_id = match read_linux_starttime(parent) {
        Some(start) => format!("linux-ppid:{parent}:{start}"),
        None => format!("linux-ppid:{parent}"),
    };
    (Some(parent), parent_cmd, root_id)
}

#[cfg(target_os = "linux")]
fn read_linux_ppid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Fields after the closing ')' of comm: state (0), ppid (1), ...
    let after_comm = stat.rsplit_once(')')?.1;
    after_comm.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(target_os = "linux")]
fn read_linux_starttime(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // After ')': state=0, ppid=1, ..., starttime is field 22 overall -> index 19 after comm
    let after_comm = stat.rsplit_once(')')?.1;
    after_comm.split_whitespace().nth(19)?.parse().ok()
}

#[cfg(target_os = "linux")]
fn read_linux_cmdline(pid: u32) -> Option<String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if raw.is_empty() {
        return None;
    }
    let joined = raw
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s))
        .collect::<Vec<_>>()
        .join(" ");
    let cleaned = sanitize_text(&joined, MAX_CMD_CHARS);
    (!cleaned.is_empty()).then_some(cleaned)
}

#[cfg(not(target_os = "linux"))]
fn inspect_parent_process(pid: u32) -> (Option<u32>, Option<String>, String) {
    // On Windows/macOS, fall back to process-level identifier unless OPREASON_CLOUD_CALLER_ID is set.
    (None, None, format!("pid:{pid}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pct_round_trip_matches_op_reason_contract() {
        let sample = "it's \"$(id)\" `x` \\ ; 日本語 %20 pct:";
        let encoded = encode_reason(sample);
        assert!(encoded.starts_with("pct:"));
        assert_eq!(decode_reason(&encoded), sample);
    }

    #[test]
    fn pct_decode_handles_plain_partial_and_invalid_utf8() {
        assert_eq!(decode_reason("List S3 buckets"), "List S3 buckets");
        assert_eq!(decode_reason("pct:List%20S3%20buckets"), "List S3 buckets");
        assert_eq!(decode_reason("pct:100%"), "100%");
        assert_eq!(decode_reason("pct:%FF%FE"), "pct:%FF%FE");
    }

    #[test]
    fn sanitize_escapes_bidi_and_control_characters() {
        let dirty = "Deploy \u{202E}gnp.exe\u{200B}\nnext";
        let clean = sanitize_text(dirty, 200);
        assert!(clean.contains("<U+202E>"));
        assert!(clean.contains("<U+200B>"));
        assert!(!clean.contains('\n'));
    }
}
