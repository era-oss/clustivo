//! macOS code-signing inspection, anti-downgrade guard, local persistent certificate re-signing,
//! quarantine clearing, and LaunchServices (`lsregister`) refresh (`F-17.5`).
//!
//! All parsing, classification, policy planning, and orchestration logic is platform-independent
//! and injectable via [`MacosSigningOps`] so Linux and Windows CI verify every state transition.

use std::path::{Path, PathBuf};

use clustivo_types::AppError;

use crate::process::std_command_no_window;

/// Canonical path to macOS LaunchServices registration utility (`lsregister`).
pub const MACOS_LSREGISTER_PATH: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";

/// Classified macOS code-signing identity of an `.app` bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MacosSigningKind {
    /// Bundle has no code signature (`code object is not signed at all`).
    Unsigned,
    /// Ad-hoc or linker-signed bundle (no certificate authority chain).
    AdHoc,
    /// Signed by a local self-signed / user-keychain persistent certificate to stabilize TCC grants.
    LocalPersistentCert {
        common_name: String,
        sha1_fingerprint: Option<String>,
    },
    /// Official Apple Developer ID Application signature (`Developer ID Application: ...`).
    AppleDeveloperId { team_id: String, authority: String },
    /// Signed by another certificate authority (e.g. Apple Development, Enterprise, or MDM).
    OtherSigned {
        authority: String,
        team_id: Option<String>,
    },
}

impl MacosSigningKind {
    /// Human-readable short description used in diagnostics and UI warnings.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Unsigned => "unsigned".to_owned(),
            Self::AdHoc => "ad-hoc signed".to_owned(),
            Self::LocalPersistentCert { common_name, .. } => {
                format!("local certificate `{common_name}`")
            }
            Self::AppleDeveloperId { team_id, authority } => {
                if team_id.is_empty() {
                    format!("Apple Developer ID (`{authority}`)")
                } else {
                    format!("Apple Developer ID `{team_id}` (`{authority}`)")
                }
            }
            Self::OtherSigned { authority, .. } => format!("signed (`{authority}`)"),
        }
    }
}

/// Parsed signature metadata collected from `codesign -dv --verbose=4` and `codesign -d -r-`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacosCodeSignature {
    pub kind: MacosSigningKind,
    pub identifier: Option<String>,
    pub team_identifier: Option<String>,
    pub cdhash: Option<String>,
    pub authorities: Vec<String>,
    pub designated_requirement: Option<String>,
    pub is_linker_signed: bool,
}

impl Default for MacosCodeSignature {
    fn default() -> Self {
        Self {
            kind: MacosSigningKind::Unsigned,
            identifier: None,
            team_identifier: None,
            cdhash: None,
            authorities: Vec::new(),
            designated_requirement: None,
            is_linker_signed: false,
        }
    }
}

/// Signing action decided before replacing an installed macOS `.app` bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateSigningPlan {
    /// Accept the incoming `.app` bundle's signature as-is (optional non-fatal TCC warning).
    KeepIncoming {
        reason: String,
        warning: Option<String>,
    },
    /// Re-sign the staged `.app` bundle inside-out with the matching local persistent certificate
    /// so macOS Keychain & TCC grants survive the in-app update without re-prompting.
    ResignWithLocalIdentity {
        identity: String,
        common_name: String,
        reason: String,
    },
    /// Fail closed: refuse replacing the installed bundle because the incoming signature is a
    /// downgrade (e.g. Apple Developer ID -> unsigned/ad-hoc/local/other-team).
    RefuseDowngrade {
        current: MacosSigningKind,
        incoming: MacosSigningKind,
        reason: String,
    },
}

/// End-to-end outcome of inspecting, preparing, and finalizing macOS `.app` bundle signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateSigningOutcome {
    pub current: MacosCodeSignature,
    pub incoming: MacosCodeSignature,
    pub plan: UpdateSigningPlan,
    pub resigned: bool,
    pub verified_after_swap: bool,
    pub launch_services_refreshed: bool,
    pub warning: Option<String>,
}

/// Parses `codesign -dv --verbose=4 <app_bundle>` output (normally written to stderr).
#[must_use]
pub fn parse_codesign_dv_output(raw: &str) -> MacosCodeSignature {
    let lower = raw.to_ascii_lowercase();
    if raw.trim().is_empty() || lower.contains("code object is not signed at all") {
        return MacosCodeSignature::default();
    }

    let mut identifier = None;
    let mut team_identifier = None;
    let mut cdhash = None;
    let mut authorities = Vec::new();
    let mut saw_adhoc = false;
    let mut is_linker_signed = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Identifier=") {
            let v = val.trim();
            if !v.is_empty() {
                identifier = Some(v.to_owned());
            }
        } else if let Some(val) = trimmed.strip_prefix("TeamIdentifier=") {
            let v = val.trim();
            if !v.is_empty() && !v.eq_ignore_ascii_case("not set") {
                team_identifier = Some(v.to_owned());
            }
        } else if let Some(val) = trimmed.strip_prefix("CDHash=") {
            let v = val.trim();
            if !v.is_empty() {
                cdhash = Some(v.to_owned());
            }
        } else if let Some(val) = trimmed.strip_prefix("Authority=") {
            let v = val.trim();
            if !v.is_empty() {
                authorities.push(v.to_owned());
            }
        } else if let Some(val) = trimmed.strip_prefix("Signature=") {
            if val.trim().eq_ignore_ascii_case("adhoc") {
                saw_adhoc = true;
            }
        } else if trimmed.starts_with("CodeDirectory ") {
            let low = trimmed.to_ascii_lowercase();
            if low.contains("(adhoc") || low.contains(",adhoc") {
                saw_adhoc = true;
            }
            if low.contains("linker-signed") {
                is_linker_signed = true;
                saw_adhoc = true;
            }
        }
    }

    let kind = classify_signing_kind(&authorities, team_identifier.as_deref(), saw_adhoc);

    MacosCodeSignature {
        kind,
        identifier,
        team_identifier,
        cdhash,
        authorities,
        designated_requirement: None,
        is_linker_signed,
    }
}

/// Extracts the `designated => ...` expression from `codesign -d -r-` output.
#[must_use]
pub fn parse_designated_requirement_output(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("designated =>") {
            let expr = rest.trim();
            if !expr.is_empty() {
                return Some(expr.to_owned());
            }
        }
    }
    None
}

/// Attaches a parsed Designated Requirement to `sig`, enriching `team_identifier` if the DR
/// specifies `certificate leaf[subject.OU] = "..."` and re-classifying `sig.kind`.
pub fn merge_designated_requirement(sig: &mut MacosCodeSignature, dr: Option<String>) {
    if let Some(ref expr) = dr
        && sig.team_identifier.is_none()
        && let Some(ou) = extract_dr_quoted_attr(expr, "subject.OU")
    {
        sig.team_identifier = Some(ou);
        if !matches!(sig.kind, MacosSigningKind::Unsigned) {
            let was_adhoc = matches!(sig.kind, MacosSigningKind::AdHoc);
            sig.kind =
                classify_signing_kind(&sig.authorities, sig.team_identifier.as_deref(), was_adhoc);
        }
    }
    sig.designated_requirement = dr;
}

/// Parses `security find-identity -v -p codesigning` output into `(sha1_hex, common_name)` pairs.
#[must_use]
pub fn parse_security_identities(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        // Typical line: `  1) 0123456789ABCDEF0123456789ABCDEF01234567 "Clustivo Local Sign"`
        let Some((_, rest)) = trimmed.split_once(')') else {
            continue;
        };
        let rest = rest.trim();
        let mut parts = rest.splitn(2, char::is_whitespace);
        let Some(sha1) = parts.next() else {
            continue;
        };
        let Some(tail) = parts.next() else {
            continue;
        };
        if sha1.len() != 40 || !sha1.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let tail = tail.trim();
        if let Some(quoted) = tail.strip_prefix('"')
            && let Some(end_quote) = quoted.find('"')
        {
            let cn = quoted[..end_quote].trim();
            if !cn.is_empty() {
                out.push((sha1.to_ascii_uppercase(), cn.to_owned()));
            }
        }
    }
    out
}

/// Pure policy planner enforcing the macOS code-signing anti-downgrade guard and TCC-preserving
/// local certificate re-signing (`F-17.5`).
#[must_use]
pub fn plan_update_signing_action(
    current: &MacosCodeSignature,
    incoming: &MacosCodeSignature,
    available_local_identities: &[(String, String)],
) -> UpdateSigningPlan {
    match &current.kind {
        MacosSigningKind::AppleDeveloperId {
            team_id: cur_team,
            authority: cur_auth,
        } => match &incoming.kind {
            MacosSigningKind::AppleDeveloperId {
                team_id: inc_team,
                authority: inc_auth,
            } => {
                if !cur_team.is_empty() && cur_team == inc_team {
                    UpdateSigningPlan::KeepIncoming {
                        reason: format!(
                            "incoming bundle matches Apple Developer ID team `{inc_team}` (`{inc_auth}`)"
                        ),
                        warning: None,
                    }
                } else {
                    UpdateSigningPlan::RefuseDowngrade {
                        current: current.kind.clone(),
                        incoming: incoming.kind.clone(),
                        reason: format!(
                            "refusing to replace Apple Developer ID team `{cur_team}` (`{cur_auth}`) with team `{inc_team}` (`{inc_auth}`)"
                        ),
                    }
                }
            }
            other => UpdateSigningPlan::RefuseDowngrade {
                current: current.kind.clone(),
                incoming: other.clone(),
                reason: format!(
                    "refusing signature downgrade from {} to {}",
                    current.kind.describe(),
                    other.describe()
                ),
            },
        },
        MacosSigningKind::LocalPersistentCert {
            common_name,
            sha1_fingerprint,
        } => match &incoming.kind {
            MacosSigningKind::AppleDeveloperId { authority, .. } => {
                UpdateSigningPlan::KeepIncoming {
                    reason: format!(
                        "upgrading from local certificate `{common_name}` to official Apple Developer ID (`{authority}`)"
                    ),
                    warning: None,
                }
            }
            MacosSigningKind::LocalPersistentCert {
                common_name: inc_cn,
                ..
            } if inc_cn == common_name => UpdateSigningPlan::KeepIncoming {
                reason: format!("incoming bundle already signed with `{common_name}`"),
                warning: None,
            },
            MacosSigningKind::AdHoc | MacosSigningKind::Unsigned => {
                if let Some((sha1, cn)) =
                    find_matching_local_identity(available_local_identities, sha1_fingerprint.as_deref(), common_name)
                {
                    UpdateSigningPlan::ResignWithLocalIdentity {
                        identity: sha1.to_owned(),
                        common_name: cn.to_owned(),
                        reason: format!(
                            "re-signing incoming {} bundle with local certificate `{cn}` to preserve macOS Keychain & TCC grants",
                            incoming.kind.describe()
                        ),
                    }
                } else {
                    UpdateSigningPlan::KeepIncoming {
                        reason: format!(
                            "local certificate `{common_name}` not found in keychain; keeping incoming {} signature",
                            incoming.kind.describe()
                        ),
                        warning: Some(format!(
                            "Local code-signing certificate `{common_name}` was not found in the login keychain; macOS Keychain or TCC permissions may prompt again after update."
                        )),
                    }
                }
            }
            other => UpdateSigningPlan::KeepIncoming {
                reason: format!("accepting incoming {} bundle", other.describe()),
                warning: None,
            },
        },
        MacosSigningKind::OtherSigned { .. } => match &incoming.kind {
            MacosSigningKind::Unsigned | MacosSigningKind::AdHoc => {
                UpdateSigningPlan::RefuseDowngrade {
                    current: current.kind.clone(),
                    incoming: incoming.kind.clone(),
                    reason: format!(
                        "refusing signature downgrade from {} to {}",
                        current.kind.describe(),
                        incoming.kind.describe()
                    ),
                }
            }
            other => UpdateSigningPlan::KeepIncoming {
                reason: format!("accepting incoming {} bundle", other.describe()),
                warning: None,
            },
        },
        MacosSigningKind::AdHoc | MacosSigningKind::Unsigned => match &incoming.kind {
            MacosSigningKind::Unsigned if matches!(current.kind, MacosSigningKind::AdHoc) => {
                UpdateSigningPlan::KeepIncoming {
                    reason: "incoming bundle is unsigned while current bundle is ad-hoc signed"
                        .to_owned(),
                    warning: Some(
                        "Incoming macOS bundle is unsigned; macOS Gatekeeper or Apple Silicon code-signing may require re-signing."
                            .to_owned(),
                    ),
                }
            }
            other => UpdateSigningPlan::KeepIncoming {
                reason: format!("accepting incoming {} bundle", other.describe()),
                warning: None,
            },
        },
    }
}

/// Injectable macOS signing/LaunchServices command runner enabling full cross-OS unit tests.
pub trait MacosSigningOps {
    fn inspect_codesign_dv(&self, app_bundle: &Path) -> Result<String, AppError>;
    fn inspect_designated_requirement(&self, app_bundle: &Path) -> Result<String, AppError>;
    fn find_local_signing_identities(&self) -> Result<Vec<(String, String)>, AppError>;
    fn resign_bundle_inside_out(&self, staged_app: &Path, identity: &str) -> Result<(), AppError>;
    fn verify_bundle_signature(&self, app_bundle: &Path) -> Result<(), AppError>;
    fn clear_quarantine(&self, app_bundle: &Path) -> Result<(), AppError>;
    fn refresh_launch_services(&self, app_bundle: &Path) -> Result<(), AppError>;
}

/// Production macOS implementation invoking `/usr/bin/codesign`, `/usr/bin/security`,
/// `/usr/bin/xattr`, and LaunchServices `lsregister`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemMacosSigningOps;

impl MacosSigningOps for SystemMacosSigningOps {
    fn inspect_codesign_dv(&self, app_bundle: &Path) -> Result<String, AppError> {
        let out = std_command_no_window("/usr/bin/codesign")
            .args(["-dv", "--verbose=4", "--"])
            .arg(app_bundle)
            .output()
            .map_err(|e| AppError::internal(format!("failed running codesign -dv: {e}")))?;
        let mut combined = String::from_utf8_lossy(&out.stderr).into_owned();
        if !out.stdout.is_empty() {
            combined.push('\n');
            combined.push_str(&String::from_utf8_lossy(&out.stdout));
        }
        Ok(combined)
    }

    fn inspect_designated_requirement(&self, app_bundle: &Path) -> Result<String, AppError> {
        let out = std_command_no_window("/usr/bin/codesign")
            .args(["-d", "-r-", "--"])
            .arg(app_bundle)
            .output()
            .map_err(|e| AppError::internal(format!("failed running codesign -d -r-: {e}")))?;
        let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
        if !out.stderr.is_empty() {
            combined.push('\n');
            combined.push_str(&String::from_utf8_lossy(&out.stderr));
        }
        Ok(combined)
    }

    fn find_local_signing_identities(&self) -> Result<Vec<(String, String)>, AppError> {
        let out = std_command_no_window("/usr/bin/security")
            .args(["find-identity", "-v", "-p", "codesigning"])
            .output()
            .map_err(|e| {
                AppError::internal(format!("failed running security find-identity: {e}"))
            })?;
        if !out.status.success() {
            return Ok(Vec::new());
        }
        Ok(parse_security_identities(&String::from_utf8_lossy(
            &out.stdout,
        )))
    }

    fn resign_bundle_inside_out(&self, staged_app: &Path, identity: &str) -> Result<(), AppError> {
        for nested in collect_nested_signable_paths(staged_app) {
            run_codesign_sign(&nested, identity)?;
        }
        run_codesign_sign(staged_app, identity)
    }

    fn verify_bundle_signature(&self, app_bundle: &Path) -> Result<(), AppError> {
        let out = std_command_no_window("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict", "--verbose=2", "--"])
            .arg(app_bundle)
            .output()
            .map_err(|e| AppError::internal(format!("failed running codesign --verify: {e}")))?;
        if !out.status.success() {
            return Err(AppError::validation(format!(
                "codesign verification failed for `{}`: {}",
                app_bundle.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    fn clear_quarantine(&self, app_bundle: &Path) -> Result<(), AppError> {
        let out = std_command_no_window("/usr/bin/xattr")
            .args(["-dr", "com.apple.quarantine", "--"])
            .arg(app_bundle)
            .output()
            .map_err(|e| AppError::internal(format!("failed running xattr: {e}")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !stderr.contains("No such xattr") {
                return Err(AppError::internal(format!(
                    "xattr clear quarantine failed: {}",
                    stderr.trim()
                )));
            }
        }
        Ok(())
    }

    fn refresh_launch_services(&self, app_bundle: &Path) -> Result<(), AppError> {
        if !Path::new(MACOS_LSREGISTER_PATH).is_file() {
            return Ok(());
        }
        let raw = app_bundle.as_os_str().to_string_lossy();
        if raw.is_empty() || raw.starts_with('-') {
            return Err(AppError::validation(format!(
                "refusing invalid app bundle path for lsregister: `{raw}`"
            )));
        }
        let out = std_command_no_window(MACOS_LSREGISTER_PATH)
            .arg("-f")
            .arg(app_bundle)
            .output()
            .map_err(|e| AppError::internal(format!("failed running lsregister -f: {e}")))?;
        if !out.status.success() {
            return Err(AppError::internal(format!(
                "lsregister -f failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }
}

/// Inspects a macOS `.app` bundle via `codesign -dv --verbose=4` + `codesign -d -r-`.
pub fn inspect_app_bundle_signature(
    app_bundle: &Path,
    ops: &dyn MacosSigningOps,
) -> Result<MacosCodeSignature, AppError> {
    let dv = ops.inspect_codesign_dv(app_bundle)?;
    let mut sig = parse_codesign_dv_output(&dv);
    if !matches!(sig.kind, MacosSigningKind::Unsigned)
        && let Ok(dr_raw) = ops.inspect_designated_requirement(app_bundle)
    {
        let dr = parse_designated_requirement_output(&dr_raw);
        merge_designated_requirement(&mut sig, dr);
    }
    Ok(sig)
}

/// Enforces the anti-downgrade guard and executes any required local persistent re-signing on
/// `staged_incoming` **before** swapping over `current_bundle`.
///
/// Fails closed with [`AppError::validation`] whenever an Apple Developer ID bundle would be
/// downgraded or an incoming signed bundle fails `codesign --verify --deep --strict`.
pub fn prepare_staged_app_bundle_signing(
    current_bundle: &Path,
    staged_incoming: &Path,
    ops: &dyn MacosSigningOps,
) -> Result<UpdateSigningOutcome, AppError> {
    let current = inspect_app_bundle_signature(current_bundle, ops)?;
    let incoming = inspect_app_bundle_signature(staged_incoming, ops)?;

    let local_identities = if matches!(current.kind, MacosSigningKind::LocalPersistentCert { .. }) {
        ops.find_local_signing_identities().unwrap_or_default()
    } else {
        Vec::new()
    };

    let plan = plan_update_signing_action(&current, &incoming, &local_identities);
    let mut resigned = false;
    let warning = match &plan {
        UpdateSigningPlan::RefuseDowngrade { reason, .. } => {
            return Err(AppError::validation(format!(
                "macOS code-signing anti-downgrade guard blocked update: {reason}"
            )));
        }
        UpdateSigningPlan::ResignWithLocalIdentity { identity, .. } => {
            ops.resign_bundle_inside_out(staged_incoming, identity)?;
            ops.verify_bundle_signature(staged_incoming)?;
            resigned = true;
            None
        }
        UpdateSigningPlan::KeepIncoming { warning, .. } => {
            if !matches!(incoming.kind, MacosSigningKind::Unsigned) {
                ops.verify_bundle_signature(staged_incoming)?;
            }
            warning.clone()
        }
    };

    Ok(UpdateSigningOutcome {
        current,
        incoming,
        plan,
        resigned,
        verified_after_swap: false,
        launch_services_refreshed: false,
        warning,
    })
}

/// Best-effort post-swap macOS finalization: clears `com.apple.quarantine`, refreshes
/// LaunchServices (`lsregister -f`), and verifies the final swapped `.app` bundle.
pub fn finalize_swapped_app_bundle(
    bundle: &Path,
    outcome: &mut UpdateSigningOutcome,
    ops: &dyn MacosSigningOps,
) {
    drop(ops.clear_quarantine(bundle));
    if ops.refresh_launch_services(bundle).is_ok() {
        outcome.launch_services_refreshed = true;
    }
    if !matches!(outcome.incoming.kind, MacosSigningKind::Unsigned) || outcome.resigned {
        match ops.verify_bundle_signature(bundle) {
            Ok(()) => outcome.verified_after_swap = true,
            Err(err) => {
                let msg = format!("post-swap codesign verification warning: {err}");
                outcome.warning = Some(match outcome.warning.take() {
                    Some(prev) => format!("{prev}; {msg}"),
                    None => msg,
                });
            }
        }
    }
}

fn has_apple_developer_id_chain(authorities: &[String]) -> bool {
    authorities
        .iter()
        .any(|a| a == "Developer ID Certification Authority")
        && authorities.iter().any(|a| a == "Apple Root CA")
}

fn classify_signing_kind(
    authorities: &[String],
    team_identifier: Option<&str>,
    saw_adhoc: bool,
) -> MacosSigningKind {
    let non_empty_team = team_identifier.map(str::trim).filter(|t| !t.is_empty());
    if let Some(dev_auth) = authorities
        .iter()
        .find(|a| a.starts_with("Developer ID Application:"))
        && has_apple_developer_id_chain(authorities)
        && let Some(team) = non_empty_team
    {
        return MacosSigningKind::AppleDeveloperId {
            team_id: team.to_owned(),
            authority: dev_auth.clone(),
        };
    }

    if saw_adhoc || authorities.is_empty() {
        return MacosSigningKind::AdHoc;
    }

    let has_apple_chain = authorities.iter().any(|a| {
        a.starts_with("Apple ")
            || a.contains("Apple Worldwide Developer Relations")
            || a.contains("Apple Root CA")
            || a.starts_with("Developer ID Certification Authority")
    });

    let leaf = authorities[0].clone();
    if !has_apple_chain && non_empty_team.is_none() {
        MacosSigningKind::LocalPersistentCert {
            common_name: leaf,
            sha1_fingerprint: None,
        }
    } else {
        MacosSigningKind::OtherSigned {
            authority: leaf,
            team_id: non_empty_team.map(str::to_owned),
        }
    }
}

fn find_matching_local_identity<'a>(
    identities: &'a [(String, String)],
    sha1_hint: Option<&str>,
    common_name: &str,
) -> Option<(&'a str, &'a str)> {
    if let Some(hint) = sha1_hint
        && let Some((sha1, cn)) = identities
            .iter()
            .find(|(s, _)| s.eq_ignore_ascii_case(hint))
    {
        return Some((sha1.as_str(), cn.as_str()));
    }
    identities
        .iter()
        .find(|(_, cn)| cn == common_name)
        .map(|(sha1, cn)| (sha1.as_str(), cn.as_str()))
}

fn extract_dr_quoted_attr(dr: &str, attr_key: &str) -> Option<String> {
    let needle = format!("[{attr_key}]");
    let idx = dr.find(&needle)?;
    let after = &dr[idx + needle.len()..];
    let after_eq = after.split_once('=')?.1.trim_start();
    let quoted = after_eq.strip_prefix('"')?;
    let end = quoted.find('"')?;
    let val = quoted[..end].trim();
    (!val.is_empty()).then(|| val.to_owned())
}

fn run_codesign_sign(target: &Path, identity: &str) -> Result<(), AppError> {
    let out = std_command_no_window("/usr/bin/codesign")
        .args(["--force", "--sign", identity, "--"])
        .arg(target)
        .output()
        .map_err(|e| AppError::internal(format!("failed running codesign --sign: {e}")))?;
    if !out.status.success() {
        return Err(AppError::internal(format!(
            "codesign --sign failed for `{}`: {}",
            target.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// Returns `true` if `path` begins with a 32-bit, 64-bit, or universal Mach-O magic header.
fn is_macho_binary_file(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if file.read_exact(&mut magic).is_err() {
        return false;
    }
    let be = u32::from_be_bytes(magic);
    matches!(
        be,
        0xFEED_FACE
            | 0xCEFA_EDFE
            | 0xFEED_FACF
            | 0xCFFA_EDFE
            | 0xCAFE_BABE
            | 0xBEBA_FECA
            | 0xCAFE_BABF
            | 0xBFBA_FECA
    )
}

/// Collects nested binaries/dylibs/frameworks inside `<app>/Contents` deepest-first for
/// inside-out macOS re-signing, including extensionless Mach-O helper executables under
/// `Contents/Helpers/` (and any other nested Mach-O files outside `Contents/MacOS`).
fn collect_nested_signable_paths(app_bundle: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let contents = app_bundle.join("Contents");
    let main_macos_dir = contents.join("MacOS");
    let mut stack = vec![contents];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if meta.is_dir() {
                stack.push(path.clone());
                if name.ends_with(".framework")
                    || name.ends_with(".app")
                    || name.ends_with(".xpc")
                    || name.ends_with(".appex")
                {
                    found.push(path);
                }
            } else if name.ends_with(".dylib")
                || name.ends_with(".so")
                || (meta.file_type().is_file()
                    && path.parent() != Some(main_macos_dir.as_path())
                    && is_macho_binary_file(&path))
            {
                found.push(path);
            }
        }
    }
    // Sign deepest nested components before outer bundles.
    found.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });
    found
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    const SAMPLE_DEV_ID_DV: &str = "\
Executable=/Applications/Clustivo.app/Contents/MacOS/clustivo
Identifier=dev.clustivo.app
Format=app bundle with Mach-O universal (x86_64 arm64)
CodeDirectory v=20500 size=1234 flags=0x10000(runtime) hashes=32+7 location=embedded
CDHash=a1b2c3d4e5f60718293a4b5c6d7e8f9012345678
Authority=Developer ID Application: Era OSS Inc. (ABCD123456)
Authority=Developer ID Certification Authority
Authority=Apple Root CA
TeamIdentifier=ABCD123456
";

    const SAMPLE_DEV_ID_DR: &str = "\
designated => identifier \"dev.clustivo.app\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[subject.OU] = \"ABCD123456\"
";

    const SAMPLE_ADHOC_DV: &str = "\
Executable=/Applications/Clustivo.app/Contents/MacOS/clustivo
Identifier=dev.clustivo.app
CodeDirectory v=20400 size=420 flags=0x2(adhoc) hashes=10+2 location=embedded
CDHash=deadbeef0102030405060708090a0b0c0d0e0f10
Signature=adhoc
TeamIdentifier=not set
";

    const SAMPLE_LOCAL_CERT_DV: &str = "\
Executable=/Applications/Clustivo.app/Contents/MacOS/clustivo
Identifier=dev.clustivo.app
CodeDirectory v=20400 size=420 flags=0x0(none) hashes=10+2 location=embedded
CDHash=11223344556677889900aabbccddeeff00112233
Authority=Clustivo Local Code Signing
TeamIdentifier=not set
";

    const SAMPLE_UNSIGNED_DV: &str =
        "/Applications/Clustivo.app: code object is not signed at all\n";

    struct MockSigningOps {
        current_dv: String,
        current_dr: String,
        incoming_dv: String,
        incoming_dr: String,
        local_identities: Vec<(String, String)>,
        verify_ok: bool,
        calls: RefCell<Vec<String>>,
    }

    impl MockSigningOps {
        fn new(current_dv: &str, incoming_dv: &str) -> Self {
            Self {
                current_dv: current_dv.to_owned(),
                current_dr: String::new(),
                incoming_dv: incoming_dv.to_owned(),
                incoming_dr: String::new(),
                local_identities: Vec::new(),
                verify_ok: true,
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl MacosSigningOps for MockSigningOps {
        fn inspect_codesign_dv(&self, app_bundle: &Path) -> Result<String, AppError> {
            let p = app_bundle.to_string_lossy();
            self.calls.borrow_mut().push(format!("dv:{p}"));
            if p.contains("staged") {
                Ok(self.incoming_dv.clone())
            } else {
                Ok(self.current_dv.clone())
            }
        }

        fn inspect_designated_requirement(&self, app_bundle: &Path) -> Result<String, AppError> {
            let p = app_bundle.to_string_lossy();
            self.calls.borrow_mut().push(format!("dr:{p}"));
            if p.contains("staged") {
                Ok(self.incoming_dr.clone())
            } else {
                Ok(self.current_dr.clone())
            }
        }

        fn find_local_signing_identities(&self) -> Result<Vec<(String, String)>, AppError> {
            self.calls.borrow_mut().push("find_identities".to_owned());
            Ok(self.local_identities.clone())
        }

        fn resign_bundle_inside_out(
            &self,
            staged_app: &Path,
            identity: &str,
        ) -> Result<(), AppError> {
            self.calls
                .borrow_mut()
                .push(format!("resign:{}:{identity}", staged_app.display()));
            Ok(())
        }

        fn verify_bundle_signature(&self, app_bundle: &Path) -> Result<(), AppError> {
            self.calls
                .borrow_mut()
                .push(format!("verify:{}", app_bundle.display()));
            if self.verify_ok {
                Ok(())
            } else {
                Err(AppError::validation("tampered bundle signature"))
            }
        }

        fn clear_quarantine(&self, app_bundle: &Path) -> Result<(), AppError> {
            self.calls
                .borrow_mut()
                .push(format!("xattr:{}", app_bundle.display()));
            Ok(())
        }

        fn refresh_launch_services(&self, app_bundle: &Path) -> Result<(), AppError> {
            self.calls
                .borrow_mut()
                .push(format!("lsregister:{}", app_bundle.display()));
            Ok(())
        }
    }

    #[test]
    fn parses_codesign_dv_dr_and_security_identities_accurately() {
        let mut dev = parse_codesign_dv_output(SAMPLE_DEV_ID_DV);
        assert_eq!(dev.identifier.as_deref(), Some("dev.clustivo.app"));
        assert_eq!(dev.team_identifier.as_deref(), Some("ABCD123456"));
        assert_eq!(
            dev.cdhash.as_deref(),
            Some("a1b2c3d4e5f60718293a4b5c6d7e8f9012345678")
        );
        assert!(matches!(
            dev.kind,
            MacosSigningKind::AppleDeveloperId { ref team_id, .. } if team_id == "ABCD123456"
        ));
        let dr = parse_designated_requirement_output(SAMPLE_DEV_ID_DR);
        assert!(dr.as_deref().is_some_and(|s| s.contains("subject.OU")));
        merge_designated_requirement(&mut dev, dr);
        assert!(dev.designated_requirement.is_some());

        // DR fallback populates missing TeamIdentifier
        let dv_without_team = SAMPLE_DEV_ID_DV.replace("TeamIdentifier=ABCD123456\n", "");
        let mut dev_no_team = parse_codesign_dv_output(&dv_without_team);
        assert_eq!(dev_no_team.team_identifier, None);
        merge_designated_requirement(
            &mut dev_no_team,
            parse_designated_requirement_output(SAMPLE_DEV_ID_DR),
        );
        assert_eq!(dev_no_team.team_identifier.as_deref(), Some("ABCD123456"));
        assert!(matches!(
            dev_no_team.kind,
            MacosSigningKind::AppleDeveloperId { ref team_id, .. } if team_id == "ABCD123456"
        ));

        let adhoc = parse_codesign_dv_output(SAMPLE_ADHOC_DV);
        assert_eq!(adhoc.kind, MacosSigningKind::AdHoc);

        let local = parse_codesign_dv_output(SAMPLE_LOCAL_CERT_DV);
        assert_eq!(
            local.kind,
            MacosSigningKind::LocalPersistentCert {
                common_name: "Clustivo Local Code Signing".to_owned(),
                sha1_fingerprint: None,
            }
        );

        let unsigned = parse_codesign_dv_output(SAMPLE_UNSIGNED_DV);
        assert_eq!(unsigned.kind, MacosSigningKind::Unsigned);

        let sec_out = "\
  1) 0123456789abcdef0123456789abcdef01234567 \"Clustivo Local Code Signing\"
  2) FEDCBA9876543210FEDCBA9876543210FEDCBA98 \"Developer ID Application: Era OSS Inc. (ABCD123456)\"
     2 valid identities found
";
        let ids = parse_security_identities(sec_out);
        assert_eq!(ids.len(), 2);
        assert_eq!(
            ids[0],
            (
                "0123456789ABCDEF0123456789ABCDEF01234567".to_owned(),
                "Clustivo Local Code Signing".to_owned()
            )
        );
    }

    #[test]
    fn anti_downgrade_guard_blocks_all_developer_id_downgrades_and_team_mismatches() {
        let dev_a = parse_codesign_dv_output(SAMPLE_DEV_ID_DV);
        let dev_b = parse_codesign_dv_output(&SAMPLE_DEV_ID_DV.replace("ABCD123456", "ZZZZ999999"));
        let adhoc = parse_codesign_dv_output(SAMPLE_ADHOC_DV);
        let local = parse_codesign_dv_output(SAMPLE_LOCAL_CERT_DV);
        let unsigned = parse_codesign_dv_output(SAMPLE_UNSIGNED_DV);

        // Same team Developer ID -> KeepIncoming
        assert!(matches!(
            plan_update_signing_action(&dev_a, &dev_a, &[]),
            UpdateSigningPlan::KeepIncoming { warning: None, .. }
        ));

        // Different team Developer ID -> RefuseDowngrade
        assert!(matches!(
            plan_update_signing_action(&dev_a, &dev_b, &[]),
            UpdateSigningPlan::RefuseDowngrade { .. }
        ));

        // Developer ID -> AdHoc / Unsigned / LocalPersistentCert -> RefuseDowngrade
        for incoming in [&adhoc, &unsigned, &local] {
            let plan = plan_update_signing_action(&dev_a, incoming, &[]);
            assert!(
                matches!(plan, UpdateSigningPlan::RefuseDowngrade { .. }),
                "expected RefuseDowngrade for incoming {:?}, got {plan:?}",
                incoming.kind
            );
        }

        // AdHoc / LocalPersistentCert -> Developer ID is a valid upgrade!
        assert!(matches!(
            plan_update_signing_action(&adhoc, &dev_a, &[]),
            UpdateSigningPlan::KeepIncoming { warning: None, .. }
        ));
        assert!(matches!(
            plan_update_signing_action(&local, &dev_a, &[]),
            UpdateSigningPlan::KeepIncoming { warning: None, .. }
        ));
    }

    #[test]
    fn local_persistent_cert_plans_resign_when_keychain_identity_present_and_warns_when_missing() {
        let local = parse_codesign_dv_output(SAMPLE_LOCAL_CERT_DV);
        let adhoc = parse_codesign_dv_output(SAMPLE_ADHOC_DV);

        let identities = vec![(
            "0123456789ABCDEF0123456789ABCDEF01234567".to_owned(),
            "Clustivo Local Code Signing".to_owned(),
        )];
        let plan = plan_update_signing_action(&local, &adhoc, &identities);
        assert!(matches!(
            plan,
            UpdateSigningPlan::ResignWithLocalIdentity { ref identity, ref common_name, .. }
                if identity == "0123456789ABCDEF0123456789ABCDEF01234567"
                    && common_name == "Clustivo Local Code Signing"
        ));

        // Missing local cert in keychain -> KeepIncoming with explicit TCC warning
        let missing_plan = plan_update_signing_action(&local, &adhoc, &[]);
        assert!(matches!(
            missing_plan,
            UpdateSigningPlan::KeepIncoming {
                warning: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn prepare_and_finalize_orchestration_enforces_anti_downgrade_resign_and_lsregister() {
        let current = Path::new("/Applications/Clustivo.app");
        let staged = Path::new("/tmp/staged/Clustivo.app");

        // 1. Developer ID -> AdHoc fails closed before swap
        let deny_ops = MockSigningOps::new(SAMPLE_DEV_ID_DV, SAMPLE_ADHOC_DV);
        let err = prepare_staged_app_bundle_signing(current, staged, &deny_ops)
            .expect_err("must block Developer ID -> ad-hoc downgrade");
        assert!(err.message.contains("anti-downgrade"));

        // 2. Local cert -> AdHoc re-signs inside-out, verifies, clears quarantine, refreshes lsregister
        let mut resign_ops = MockSigningOps::new(SAMPLE_LOCAL_CERT_DV, SAMPLE_ADHOC_DV);
        resign_ops.local_identities.push((
            "0123456789ABCDEF0123456789ABCDEF01234567".to_owned(),
            "Clustivo Local Code Signing".to_owned(),
        ));
        let mut outcome = prepare_staged_app_bundle_signing(current, staged, &resign_ops)
            .expect("local cert re-sign succeeds");
        assert!(outcome.resigned);
        assert!(outcome.warning.is_none());

        finalize_swapped_app_bundle(current, &mut outcome, &resign_ops);
        assert!(outcome.verified_after_swap);
        assert!(outcome.launch_services_refreshed);
        let calls = resign_ops.calls.borrow();
        assert!(calls.iter().any(|c| c.starts_with("resign:")));
        assert!(calls.iter().any(|c| c.starts_with("xattr:")));
        assert!(calls.iter().any(|c| c.starts_with("lsregister:")));

        // 3. Tampered Developer ID incoming fails closed during verify
        let mut tampered_ops = MockSigningOps::new(SAMPLE_DEV_ID_DV, SAMPLE_DEV_ID_DV);
        tampered_ops.verify_ok = false;
        let err = prepare_staged_app_bundle_signing(current, staged, &tampered_ops)
            .expect_err("tampered incoming bundle must fail verification");
        assert!(err.message.contains("tampered"));
    }

    #[test]
    fn macos_signing_rejects_forged_developer_id_without_apple_root_ca_and_empty_team_id() {
        let real_dev = parse_codesign_dv_output(SAMPLE_DEV_ID_DV);
        let adhoc = parse_codesign_dv_output(SAMPLE_ADHOC_DV);
        let unsigned = parse_codesign_dv_output(SAMPLE_UNSIGNED_DV);

        // Forged self-signed certificate masquerading as Developer ID Application without Apple CA chain
        let forged_no_ca = parse_codesign_dv_output(
            "\
Executable=/tmp/Clustivo.app/Contents/MacOS/clustivo
Identifier=dev.clustivo.app
Authority=Developer ID Application: Spoofed Org (ABCD123456)
TeamIdentifier=not set
",
        );
        assert!(
            !matches!(forged_no_ca.kind, MacosSigningKind::AppleDeveloperId { .. }),
            "must not classify cert without Apple CA chain as AppleDeveloperId: {:?}",
            forged_no_ca.kind
        );
        assert!(matches!(
            plan_update_signing_action(&real_dev, &forged_no_ca, &[]),
            UpdateSigningPlan::RefuseDowngrade { .. }
        ));

        // Partial chain missing Apple Root CA or missing TeamIdentifier must not classify as AppleDeveloperId
        let missing_root = parse_codesign_dv_output(
            "\
Executable=/tmp/Clustivo.app/Contents/MacOS/clustivo
Identifier=dev.clustivo.app
Authority=Developer ID Application: Era OSS Inc. (ABCD123456)
Authority=Developer ID Certification Authority
TeamIdentifier=ABCD123456
",
        );
        assert!(!matches!(
            missing_root.kind,
            MacosSigningKind::AppleDeveloperId { .. }
        ));
        assert!(matches!(
            plan_update_signing_action(&real_dev, &missing_root, &[]),
            UpdateSigningPlan::RefuseDowngrade { .. }
        ));

        // Even a synthetic AppleDeveloperId with empty inc_team fails closed in plan_update_signing_action
        let empty_team_incoming = MacosCodeSignature {
            kind: MacosSigningKind::AppleDeveloperId {
                team_id: String::new(),
                authority: "Developer ID Application: Forged".to_owned(),
            },
            ..MacosCodeSignature::default()
        };
        assert!(matches!(
            plan_update_signing_action(&real_dev, &empty_team_incoming, &[]),
            UpdateSigningPlan::RefuseDowngrade { .. }
        ));

        // OtherSigned refuses downgrade to AdHoc as well as Unsigned
        let other_signed = MacosCodeSignature {
            kind: MacosSigningKind::OtherSigned {
                authority: "Apple Development: Dev (TEAM1)".to_owned(),
                team_id: Some("TEAM1".to_owned()),
            },
            ..MacosCodeSignature::default()
        };
        assert!(matches!(
            plan_update_signing_action(&other_signed, &adhoc, &[]),
            UpdateSigningPlan::RefuseDowngrade { .. }
        ));
        assert!(matches!(
            plan_update_signing_action(&other_signed, &unsigned, &[]),
            UpdateSigningPlan::RefuseDowngrade { .. }
        ));
    }

    #[test]
    fn collect_nested_signable_paths_detects_extensionless_macho_helpers() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("Clustivo.app");
        let helpers = app.join("Contents").join("Helpers");
        let macos = app.join("Contents").join("MacOS");
        let resources = app.join("Contents").join("Resources");
        std::fs::create_dir_all(&helpers).unwrap();
        std::fs::create_dir_all(&macos).unwrap();
        std::fs::create_dir_all(&resources).unwrap();

        let helper_64 = helpers.join("clustivo-helper");
        std::fs::write(&helper_64, [0xFE, 0xED, 0xFA, 0xCF, 0x00, 0x00]).unwrap();
        let helper_fat = helpers.join("clustivo-fat-helper");
        std::fs::write(&helper_fat, [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00]).unwrap();
        let plain_txt = resources.join("README");
        std::fs::write(&plain_txt, b"plain text file").unwrap();
        let main_exe = macos.join("clustivo");
        std::fs::write(&main_exe, [0xFE, 0xED, 0xFA, 0xCF, 0x00, 0x00]).unwrap();

        let collected = collect_nested_signable_paths(&app);
        assert!(collected.contains(&helper_64));
        assert!(collected.contains(&helper_fat));
        assert!(!collected.contains(&plain_txt));
        assert!(!collected.contains(&main_exe));
    }
}
