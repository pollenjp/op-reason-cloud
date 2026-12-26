use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const UTF8_BOM: char = '\u{FEFF}';

const ASSETS_SECTION: &str = "\
## Assets

See the [README](https://github.com/pollenjp/op-reason-cloud#readme) for installation and SHA-256 verification.
`op-reason-cloud-x86_64-linux` and `op-reason-cloud-aarch64-linux` are static Linux executables.
`op-reason-cloud-x86_64-windows.zip` contains `op-reason-cloud.exe`, `skill/SKILL.md`, the READMEs, and the licenses.
Each asset has a matching `.sha256` file.";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("xtask: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<String, String> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err("usage: xtask release-notes [--root <dir>] [<tag>]".to_owned());
    };
    match cmd.as_str() {
        "release-notes" => run_release_notes(rest),
        other => Err(format!(
            "unknown subcommand '{other}' (expected 'release-notes')"
        )),
    }
}

fn run_release_notes(args: &[String]) -> Result<String, String> {
    let mut root: Option<PathBuf> = None;
    let mut tag: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("--root requires a directory argument".to_owned());
                };
                root = Some(PathBuf::from(val));
                i += 2;
            }
            arg if arg.starts_with('-') => {
                return Err(format!("unknown flag '{arg}'"));
            }
            arg => {
                if tag.is_some() {
                    return Err(format!("unexpected extra argument '{arg}'"));
                }
                tag = Some(arg.to_owned());
                i += 1;
            }
        }
    }

    let root = match root {
        Some(dir) => dir,
        None => {
            let cwd = env::current_dir().map_err(|e| format!("failed to read cwd: {e}"))?;
            find_repo_root(&cwd)?
        }
    };

    generate_release_notes(&root, tag.as_deref())
}

fn find_repo_root(start: &Path) -> Result<PathBuf, String> {
    let mut dir = start;
    loop {
        let cargo = dir.join("Cargo.toml");
        if cargo.is_file()
            && let Ok(text) = fs::read_to_string(&cargo)
            && parse_workspace_version(&text).is_some()
        {
            return Ok(dir.to_path_buf());
        }
        let Some(parent) = dir.parent() else {
            return Err(format!(
                "could not locate workspace Cargo.toml above '{}'",
                start.display()
            ));
        };
        dir = parent;
    }
}

fn generate_release_notes(root: &Path, tag: Option<&str>) -> Result<String, String> {
    let cargo_path = root.join("Cargo.toml");
    let cargo_raw = fs::read_to_string(&cargo_path)
        .map_err(|e| format!("failed to read '{}': {e}", cargo_path.display()))?;
    let version = parse_workspace_version(&cargo_raw).ok_or_else(|| {
        format!(
            "'{}' has no version in [workspace.package]",
            cargo_path.display()
        )
    })?;

    if let Some(tag_name) = tag
        && !is_valid_tag(tag_name, &version)
    {
        return Err(format!(
            "tag '{tag_name}' is neither 'v{version}' nor 'v{version}-<pre-release>' (Cargo.toml has version '{version}')"
        ));
    }

    let changelog_path = root.join("CHANGELOG.md");
    let changelog_raw = fs::read_to_string(&changelog_path)
        .map_err(|e| format!("failed to read '{}': {e}", changelog_path.display()))?;
    let section = extract_changelog_section(&changelog_raw, &version).ok_or_else(|| {
        format!(
            "'{}' has no non-empty section '## {version} — <date>'",
            changelog_path.display()
        )
    })?;

    let raw = format!("## Changes\n\n{section}\n\n{ASSETS_SECTION}\n");
    Ok(unwrap_markdown(&raw))
}

fn parse_workspace_version(cargo_toml: &str) -> Option<String> {
    let content = cargo_toml.strip_prefix(UTF8_BOM).unwrap_or(cargo_toml);
    let mut in_workspace_package = false;
    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_workspace_package = line == "[workspace.package]";
            continue;
        }
        if !in_workspace_package {
            continue;
        }
        let Some((key, rest)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "version" {
            continue;
        }
        let value = rest.split('#').next().unwrap_or("").trim();
        if let Some(inner) = value
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| value.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        {
            let trimmed = inner.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn is_valid_tag(tag: &str, version: &str) -> bool {
    let exact = format!("v{version}");
    if tag == exact {
        return true;
    }
    let prefix = format!("{exact}-");
    let Some(suffix) = tag.strip_prefix(&prefix) else {
        return false;
    };
    !suffix.is_empty() && !suffix.chars().any(char::is_whitespace)
}

fn extract_changelog_section(changelog: &str, version: &str) -> Option<String> {
    let content = changelog.strip_prefix(UTF8_BOM).unwrap_or(changelog);
    let mut found = false;
    let mut lines: Vec<&str> = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("## ") {
            if found {
                break;
            }
            let heading_ver = rest.split_whitespace().next().unwrap_or("");
            if heading_ver == version {
                found = true;
            }
            continue;
        }
        if found {
            lines.push(line);
        }
    }

    let first = lines.iter().position(|l| !l.trim().is_empty())?;
    let last = lines.iter().rposition(|l| !l.trim().is_empty())?;
    Some(lines[first..=last].join("\n"))
}

fn unwrap_markdown(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut buf = String::new();
    let mut in_fence = false;

    let flush = |buf: &mut String, out: &mut String| {
        if !buf.is_empty() {
            out.push_str(buf);
            out.push('\n');
            buf.clear();
        }
    };

    for raw_line in input.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed_left = line.trim_start_matches([' ', '\t']);

        if trimmed_left.starts_with("```") {
            flush(&mut buf, &mut out);
            in_fence = !in_fence;
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if in_fence {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if trimmed_left.is_empty() {
            flush(&mut buf, &mut out);
            out.push('\n');
            continue;
        }
        if starts_block(trimmed_left) {
            flush(&mut buf, &mut out);
            buf.push_str(line);
            if trimmed_left.starts_with('#') {
                flush(&mut buf, &mut out);
            }
            continue;
        }
        if !buf.is_empty() {
            buf.push(' ');
            buf.push_str(trimmed_left);
        } else {
            buf.push_str(line);
        }
    }
    flush(&mut buf, &mut out);
    out
}

fn starts_block(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    match first {
        b'#' | b'>' | b'|' | b'<' => return true,
        b'-' | b'*' | b'+' => return bytes.get(1) == Some(&b' '),
        _ => {}
    }
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    i > 0 && i + 1 < bytes.len() && matches!(bytes[i], b'.' | b')') && bytes[i + 1] == b' '
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_tag_accepts_release_and_prerelease_and_rejects_mismatch() {
        assert!(is_valid_tag("v0.1.0", "0.1.0"));
        assert!(is_valid_tag("v0.1.0-rc.1", "0.1.0"));
        assert!(is_valid_tag("v0.1.0-beta.2", "0.1.0"));

        assert!(!is_valid_tag("0.1.0", "0.1.0"));
        assert!(!is_valid_tag("v0.1.0-", "0.1.0"));
        assert!(!is_valid_tag("v0.1.0-rc 1", "0.1.0"));
        assert!(!is_valid_tag("v0.2.0", "0.1.0"));
        assert!(!is_valid_tag("v0.1.00", "0.1.0"));
    }

    #[test]
    fn parse_workspace_version_reads_version_from_workspace_package() {
        let toml = "\u{FEFF}[workspace]\nmembers = [\"a\"]\n\n[workspace.package]\nversion = \"0.1.0\" # comment\nedition = \"2024\"\n";
        assert_eq!(parse_workspace_version(toml).as_deref(), Some("0.1.0"));

        let missing = "[package]\nversion = \"9.9.9\"\n";
        assert_eq!(parse_workspace_version(missing), None);
    }

    #[test]
    fn extract_section_handles_em_dash_bom_crlf_and_stops_at_next_heading() {
        let md = "\u{FEFF}# Changelog\r\n\r\n## 0.2.0 — 2026-12-30\r\n\r\n- **Next.** Later.\r\n\r\n## 0.1.0 — 2026-12-26\r\n\r\n- **First.** Initial.\r\n  Continued line.\r\n\r\n";
        assert_eq!(
            extract_changelog_section(md, "0.1.0").as_deref(),
            Some("- **First.** Initial.\n  Continued line.")
        );
        assert_eq!(
            extract_changelog_section(md, "0.2.0").as_deref(),
            Some("- **Next.** Later.")
        );
        assert_eq!(extract_changelog_section(md, "0.3.0"), None);
    }

    #[test]
    fn unwrap_markdown_joins_wrapped_paragraphs_and_preserves_fences() {
        let input = "## Changes\n\n- **Item one.** Line one\n  line two.\n\n```sh\nfoo\nbar\n```\n";
        let expected = "## Changes\n\n- **Item one.** Line one line two.\n\n```sh\nfoo\nbar\n```\n";
        assert_eq!(unwrap_markdown(input), expected);
    }

    #[test]
    fn generate_validates_repo_cargo_toml_and_changelog() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("xtask lives under repo root");
        let version =
            parse_workspace_version(&fs::read_to_string(repo_root.join("Cargo.toml")).unwrap())
                .unwrap();

        let notes = generate_release_notes(repo_root, Some(&format!("v{version}"))).unwrap();
        assert!(notes.starts_with("## Changes\n\n"));
        assert!(notes.contains("## Assets\n\n"));

        let rc_notes =
            generate_release_notes(repo_root, Some(&format!("v{version}-rc.1"))).unwrap();
        assert_eq!(notes, rc_notes);

        let err = generate_release_notes(repo_root, Some("v99.99.99")).unwrap_err();
        assert!(err.contains("v99.99.99"));
    }
}
