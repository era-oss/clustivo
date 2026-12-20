//! Read-only `~/.ssh/config`, `Include` directives, VS Code Remote-SSH, and Coder host discovery.
//!
//! Never mutates any SSH configuration file on disk.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use clustivo_types::{SshConfigHost, SshConfigHostSource};

const MAX_INCLUDE_DEPTH: usize = 8;

/// Discovers SSH hosts from `~/.ssh/config` (following `Include` directives) and any custom
/// `remote.SSH.configFile` configured in VS Code settings, 100% read-only.
#[must_use]
pub fn parse_ssh_config_hosts(home: &Path) -> Vec<SshConfigHost> {
    let mut visited = HashSet::new();
    let mut hosts = Vec::new();
    let mut seen_aliases = HashSet::new();

    let default_ssh_cfg = home.join(".ssh").join("config");
    if default_ssh_cfg.is_file() {
        collect_from_file(
            &default_ssh_cfg,
            home,
            SshConfigHostSource::UserSshConfig,
            &mut visited,
            0,
            &mut hosts,
            &mut seen_aliases,
        );
    }

    for extra_path in discover_vscode_ssh_config_paths(home) {
        if extra_path.is_file() {
            collect_from_file(
                &extra_path,
                home,
                SshConfigHostSource::VsCodeRemoteSsh,
                &mut visited,
                0,
                &mut hosts,
                &mut seen_aliases,
            );
        }
    }

    hosts
}

/// Inspects standard VS Code settings locations under `home` for `"remote.SSH.configFile"`.
#[must_use]
pub fn discover_vscode_ssh_config_paths(home: &Path) -> Vec<PathBuf> {
    let candidates = [
        home.join(".vscode").join("settings.json"),
        home.join(".config")
            .join("Code")
            .join("User")
            .join("settings.json"),
        home.join("Library")
            .join("Application Support")
            .join("Code")
            .join("User")
            .join("settings.json"),
        home.join("AppData")
            .join("Roaming")
            .join("Code")
            .join("User")
            .join("settings.json"),
    ];

    let mut out = Vec::new();
    for settings_path in candidates {
        let Ok(raw) = fs::read_to_string(&settings_path) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        if let Some(cfg_str) = json
            .get("remote.SSH.configFile")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let resolved = expand_tilde_path(cfg_str, home);
            if !out.contains(&resolved) {
                out.push(resolved);
            }
        }
    }
    out
}

/// Pure parser for a single OpenSSH config document (does not follow `Include` files on disk).
#[must_use]
pub fn parse_ssh_config_str(
    content: &str,
    source: SshConfigHostSource,
    source_path: &str,
) -> Vec<SshConfigHost> {
    let (hosts, _includes) = parse_ssh_config_str_with_includes(content, source, source_path);
    hosts
}

fn collect_from_file(
    path: &Path,
    home: &Path,
    source: SshConfigHostSource,
    visited: &mut HashSet<PathBuf>,
    depth: usize,
    out: &mut Vec<SshConfigHost>,
    seen_aliases: &mut HashSet<String>,
) {
    if depth > MAX_INCLUDE_DEPTH {
        return;
    }
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(canonical) {
        return;
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };

    let source_path = path.to_string_lossy().into_owned();
    let (hosts, include_patterns) = parse_ssh_config_str_with_includes(&raw, source, &source_path);

    for host in hosts {
        if seen_aliases.insert(host.alias.clone()) {
            out.push(host);
        }
    }

    let ssh_dir = home.join(".ssh");
    let base_dir = path.parent().unwrap_or(&ssh_dir);
    for pattern in include_patterns {
        for included_file in resolve_include_pattern(&pattern, home, base_dir) {
            collect_from_file(
                &included_file,
                home,
                SshConfigHostSource::IncludedConfig,
                visited,
                depth + 1,
                out,
                seen_aliases,
            );
        }
    }
}

fn parse_ssh_config_str_with_includes(
    content: &str,
    default_source: SshConfigHostSource,
    source_path: &str,
) -> (Vec<SshConfigHost>, Vec<String>) {
    let mut hosts = Vec::new();
    let mut includes = Vec::new();
    let mut active_indices: Vec<usize> = Vec::new();

    for raw_line in content.lines() {
        let line = strip_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let Some((keyword, rest)) = split_directive(line) else {
            continue;
        };
        let key_lower = keyword.to_ascii_lowercase();
        match key_lower.as_str() {
            "include" => {
                for token in split_ssh_tokens(rest) {
                    if !token.is_empty() {
                        includes.push(token);
                    }
                }
            }
            "host" => {
                active_indices.clear();
                for alias in split_ssh_tokens(rest) {
                    if is_concrete_host_alias(&alias) {
                        let source = if is_coder_alias(&alias) {
                            SshConfigHostSource::Coder
                        } else {
                            default_source
                        };
                        let idx = hosts.len();
                        hosts.push(SshConfigHost {
                            alias,
                            hostname: None,
                            user: None,
                            port: None,
                            proxy_jump: None,
                            identity_file: None,
                            source,
                            source_path: source_path.to_owned(),
                        });
                        active_indices.push(idx);
                    }
                }
            }
            "match" => {
                // Stop attributing subsequent options to prior Host blocks.
                active_indices.clear();
            }
            "hostname" => {
                let val = unquote_token(rest);
                for &idx in &active_indices {
                    if hosts[idx].hostname.is_none() {
                        hosts[idx].hostname = Some(val.clone());
                    }
                }
            }
            "user" => {
                let val = unquote_token(rest);
                for &idx in &active_indices {
                    if hosts[idx].user.is_none() {
                        hosts[idx].user = Some(val.clone());
                    }
                }
            }
            "port" => {
                if let Ok(port) = unquote_token(rest).parse::<u16>() {
                    for &idx in &active_indices {
                        if hosts[idx].port.is_none() {
                            hosts[idx].port = Some(port);
                        }
                    }
                }
            }
            "proxyjump" => {
                let val = unquote_token(rest);
                for &idx in &active_indices {
                    if hosts[idx].proxy_jump.is_none() {
                        hosts[idx].proxy_jump = Some(val.clone());
                    }
                }
            }
            "identityfile" => {
                let val = unquote_token(rest);
                for &idx in &active_indices {
                    if hosts[idx].identity_file.is_none() {
                        hosts[idx].identity_file = Some(val.clone());
                    }
                }
            }
            "proxycommand" => {
                let lower = rest.to_ascii_lowercase();
                if lower.contains("coder") {
                    for &idx in &active_indices {
                        hosts[idx].source = SshConfigHostSource::Coder;
                    }
                }
            }
            _ => {}
        }
    }

    (hosts, includes)
}

fn strip_inline_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn split_directive(line: &str) -> Option<(&str, &str)> {
    let mut split_at = None;
    for (idx, ch) in line.char_indices() {
        if ch.is_whitespace() || ch == '=' {
            split_at = Some(idx);
            break;
        }
    }
    let idx = split_at?;
    let key = &line[..idx];
    let rest = line[idx..].trim_start_matches(|c: char| c.is_whitespace() || c == '=');
    if key.is_empty() || rest.is_empty() {
        None
    } else {
        Some((key, rest))
    }
}

fn split_ssh_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in input.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn unquote_token(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1].to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn is_concrete_host_alias(alias: &str) -> bool {
    !alias.is_empty() && !alias.starts_with('!') && !alias.contains('*') && !alias.contains('?')
}

fn is_coder_alias(alias: &str) -> bool {
    alias.starts_with("coder.") || alias.starts_with("coder-")
}

fn expand_tilde_path(raw: &str, home: &Path) -> PathBuf {
    if let Some(stripped) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix(r"~\")) {
        home.join(stripped)
    } else if raw == "~" {
        home.to_path_buf()
    } else {
        PathBuf::from(raw)
    }
}

fn resolve_include_pattern(pattern: &str, home: &Path, base_dir: &Path) -> Vec<PathBuf> {
    let expanded = if pattern.starts_with('~') {
        expand_tilde_path(pattern, home)
    } else {
        let p = PathBuf::from(pattern);
        if p.is_absolute() {
            p
        } else {
            let rel_ssh = home.join(".ssh").join(&p);
            if rel_ssh.exists() || pattern.contains('*') {
                rel_ssh
            } else {
                base_dir.join(p)
            }
        }
    };

    let Some(file_name) = expanded.file_name().and_then(|s| s.to_str()) else {
        return Vec::new();
    };
    if !file_name.contains('*') {
        return if expanded.is_file() {
            vec![expanded]
        } else {
            Vec::new()
        };
    }

    let Some(parent) = expanded.parent() else {
        return Vec::new();
    };
    let Ok(read_dir) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut matched: Vec<PathBuf> = read_dir
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| wildcard_matches(file_name, n))
        })
        .collect();
    matched.sort();
    matched
}

fn wildcard_matches(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut remainder = text;
    if !parts[0].is_empty() {
        let Some(next) = remainder.strip_prefix(parts[0]) else {
            return false;
        };
        remainder = next;
    }
    let last = parts[parts.len() - 1];
    if !last.is_empty() {
        let Some(next) = remainder.strip_suffix(last) else {
            return false;
        };
        remainder = next;
    }
    for middle in &parts[1..parts.len() - 1] {
        if middle.is_empty() {
            continue;
        }
        let Some(pos) = remainder.find(middle) else {
            return false;
        };
        remainder = &remainder[pos + middle.len()..];
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssh_config_includes_vscode_and_coder_read_only() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let ssh_dir = home.join(".ssh");
        let conf_d = ssh_dir.join("config.d");
        let vscode_dir = home.join(".vscode");
        fs::create_dir_all(&conf_d).unwrap();
        fs::create_dir_all(&vscode_dir).unwrap();

        fs::write(
            ssh_dir.join("config"),
            r#"
# Top-level comment
Include config.d/*.conf

Host *
    ServerAliveInterval 60

Host bastion-prod prod-jump
    HostName 10.20.30.40
    User ops
    Port 2222
    IdentityFile ~/.ssh/id_ed25519

Host coder.dev-ws
    HostName 127.0.0.1
    ProxyCommand coder ssh --stdio dev-ws
"#,
        )
        .unwrap();

        fs::write(
            conf_d.join("10-staging.conf"),
            r#"
Host staging-bastion
    HostName staging.internal
    User deploy
    ProxyJump bastion-prod

# Duplicate alias should not overwrite primary config entry
Host bastion-prod
    HostName 192.0.2.99
"#,
        )
        .unwrap();

        let vscode_ssh_cfg = home.join("vscode-extra-ssh.conf");
        fs::write(
            &vscode_ssh_cfg,
            r#"
Host vscode-remote-box
    HostName 10.99.0.5
    User ubuntu
"#,
        )
        .unwrap();

        let settings_json = serde_json::json!({
            "remote.SSH.configFile": vscode_ssh_cfg.to_string_lossy()
        });
        fs::write(
            vscode_dir.join("settings.json"),
            serde_json::to_string_pretty(&settings_json).unwrap(),
        )
        .unwrap();

        let hosts = parse_ssh_config_hosts(home);
        let aliases: Vec<&str> = hosts.iter().map(|h| h.alias.as_str()).collect();
        assert_eq!(
            aliases,
            vec![
                "bastion-prod",
                "prod-jump",
                "coder.dev-ws",
                "staging-bastion",
                "vscode-remote-box"
            ]
        );

        let prod = &hosts[0];
        assert_eq!(prod.hostname.as_deref(), Some("10.20.30.40"));
        assert_eq!(prod.user.as_deref(), Some("ops"));
        assert_eq!(prod.port, Some(2222));
        assert_eq!(prod.source, SshConfigHostSource::UserSshConfig);

        let coder = &hosts[2];
        assert_eq!(coder.source, SshConfigHostSource::Coder);

        let staging = &hosts[3];
        assert_eq!(staging.proxy_jump.as_deref(), Some("bastion-prod"));
        assert_eq!(staging.source, SshConfigHostSource::IncludedConfig);

        let vscode = &hosts[4];
        assert_eq!(vscode.hostname.as_deref(), Some("10.99.0.5"));
        assert_eq!(vscode.source, SshConfigHostSource::VsCodeRemoteSsh);
    }

    #[test]
    fn include_cycle_terminates_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let ssh_dir = tmp.path().join(".ssh");
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::write(
            ssh_dir.join("config"),
            "Include config\nHost loop-ok\n  HostName 127.0.0.1\n",
        )
        .unwrap();

        let hosts = parse_ssh_config_hosts(tmp.path());
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].alias, "loop-ok");
    }

    #[test]
    fn expand_tilde_path_supports_posix_and_windows_separators() {
        let home = Path::new("/users/dev");
        assert_eq!(expand_tilde_path("~", home), PathBuf::from("/users/dev"));
        assert_eq!(
            expand_tilde_path("~/.ssh/extra.conf", home),
            home.join(".ssh/extra.conf")
        );
        assert_eq!(
            expand_tilde_path(r"~\.ssh\extra.conf", home),
            home.join(r".ssh\extra.conf")
        );
        assert_eq!(
            expand_tilde_path("/etc/ssh/ssh_config", home),
            PathBuf::from("/etc/ssh/ssh_config")
        );
    }
}
