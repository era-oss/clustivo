//! Release pipeline, WiX MSI, icon asset, and packaging manifest contract tests (`F-17.7` / `COV-22`).
//!
//! Pure-`std` + `serde_json` so this suite compiles and passes under both default `rune-ui`
//! and `--no-default-features`.

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    match manifest_dir.parent().and_then(Path::parent) {
        Some(root) => root.to_path_buf(),
        None => panic!(
            "failed to resolve workspace root from {}",
            manifest_dir.display()
        ),
    }
}

fn read_repo_text(rel: &str) -> String {
    let path = repo_root().join(rel);
    match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) => panic!("failed to read {}: {err}", path.display()),
    }
}

fn read_repo_bytes(rel: &str) -> Vec<u8> {
    let path = repo_root().join(rel);
    match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) => panic!("failed to read {}: {err}", path.display()),
    }
}

fn extract_workspace_version(cargo_toml: &str) -> String {
    let mut in_workspace_pkg = false;
    for raw_line in cargo_toml.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_workspace_pkg = line == "[workspace.package]";
            continue;
        }
        if in_workspace_pkg && let Some(rest) = line.strip_prefix("version") {
            let trimmed = rest.trim_start();
            if let Some(after_eq) = trimmed.strip_prefix('=') {
                let value = after_eq.trim().trim_matches('"');
                if !value.is_empty() {
                    return value.to_string();
                }
            }
        }
    }
    panic!("missing [workspace.package] version in Cargo.toml");
}

fn extract_quoted_attr(xml: &str, attr: &str) -> Vec<String> {
    let mut values = Vec::new();
    for quote in ['\'', '"'] {
        let needle = format!("{attr}={quote}");
        let mut cursor = 0;
        while let Some(pos) = xml[cursor..].find(&needle) {
            let start = cursor + pos + needle.len();
            if let Some(end_rel) = xml[start..].find(quote) {
                values.push(xml[start..start + end_rel].to_string());
                cursor = start + end_rel + 1;
            } else {
                break;
            }
        }
    }
    values
}

fn has_dist_true_in_metadata(cargo_toml: &str) -> bool {
    let mut in_dist_section = false;
    for raw_line in cargo_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            in_dist_section = line == "[package.metadata.dist]";
            continue;
        }
        if in_dist_section && let Some(rest) = line.strip_prefix("dist") {
            let trimmed = rest.trim_start();
            if let Some(after_eq) = trimmed.strip_prefix('=')
                && after_eq.trim() == "true"
            {
                return true;
            }
        }
    }
    false
}

#[test]
fn version_parity_across_workspace_snap_and_packaging_manifests() {
    let cargo_toml = read_repo_text("Cargo.toml");
    let version = extract_workspace_version(&cargo_toml);
    let tag = format!("v{version}");
    assert_eq!(version, "0.2.0", "expected release version 0.2.0");

    let snapcraft = read_repo_text("snapcraft.yaml");
    assert!(
        snapcraft.contains(&format!("version: '{version}'"))
            || snapcraft.contains(&format!("version: \"{version}\"")),
        "snapcraft.yaml version must match {version}"
    );

    let info_plist = read_repo_text("packaging/macos/Info.plist");
    assert!(
        info_plist.contains(&format!(
            "<key>CFBundleShortVersionString</key>\n    <string>{version}</string>"
        )),
        "Info.plist CFBundleShortVersionString must match {version}"
    );
    assert!(
        info_plist.contains(&format!(
            "<key>CFBundleVersion</key>\n    <string>{version}</string>"
        )),
        "Info.plist CFBundleVersion must match {version}"
    );

    let cask = read_repo_text("packaging/macos/Casks/clustivo.rb");
    assert!(
        cask.contains(&format!("version \"{version}\"")),
        "Homebrew Cask version must match {version}"
    );

    let scoop_text = read_repo_text("packaging/windows/scoop/clustivo.json");
    let scoop_json: serde_json::Value = match serde_json::from_str(&scoop_text) {
        Ok(val) => val,
        Err(err) => panic!("invalid Scoop manifest JSON: {err}"),
    };
    assert_eq!(
        scoop_json.get("version").and_then(|v| v.as_str()),
        Some(version.as_str()),
        "Scoop version must match {version}"
    );
    for arch in ["64bit", "arm64"] {
        let url = scoop_json
            .pointer(&format!("/architecture/{arch}/url"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        assert!(
            url.contains(&format!("/releases/download/{tag}/")),
            "Scoop {arch} url must reference {tag}, got {url}"
        );
    }

    let winget_version = read_repo_text("packaging/windows/winget/Clustivo.Clustivo.yaml");
    assert!(
        winget_version.contains(&format!("PackageVersion: {version}")),
        "WinGet version manifest must match {version}"
    );

    let winget_installer =
        read_repo_text("packaging/windows/winget/Clustivo.Clustivo.installer.yaml");
    assert!(
        winget_installer.contains(&format!("PackageVersion: {version}")),
        "WinGet installer PackageVersion must match {version}"
    );
    assert_eq!(
        winget_installer
            .matches(&format!("DisplayVersion: {version}"))
            .count(),
        2,
        "WinGet installer DisplayVersion must match {version} for both x64 and arm64"
    );
    assert_eq!(
        winget_installer
            .matches(&format!("/releases/download/{tag}/"))
            .count(),
        2,
        "WinGet installer URLs must reference {tag} for both x64 and arm64"
    );

    let winget_locale =
        read_repo_text("packaging/windows/winget/Clustivo.Clustivo.locale.en-US.yaml");
    assert!(
        winget_locale.contains(&format!("PackageVersion: {version}")),
        "WinGet locale PackageVersion must match {version}"
    );
    assert!(
        winget_locale.contains(&format!("/releases/tag/{tag}")),
        "WinGet locale ReleaseNotesUrl must reference {tag}"
    );

    let metainfo = read_repo_text("packaging/linux/dev.clustivo.app.metainfo.xml");
    assert!(
        metainfo.contains(&format!("<release version=\"{version}\"")),
        "AppStream metainfo release version must match {version}"
    );

    let flatpak = read_repo_text("packaging/linux/flatpak/dev.clustivo.app.yml");
    assert!(
        flatpak.contains(&format!("/archive/refs/tags/{tag}.tar.gz")),
        "Flatpak source tarball must reference {tag}"
    );
    assert!(
        flatpak.contains(&format!("clustivo-{tag}-vendor.tar.xz")),
        "Flatpak vendored source tarball must reference {tag}"
    );
}

#[test]
fn dist_metadata_and_wix_upgrade_code_match_winget() {
    let gui_cargo = read_repo_text("crates/clustivo-gui/Cargo.toml");
    assert!(
        has_dist_true_in_metadata(&gui_cargo),
        "crates/clustivo-gui/Cargo.toml must set [package.metadata.dist] dist = true"
    );

    let dist_toml = read_repo_text("dist-workspace.toml");
    assert!(
        dist_toml.contains("cargo:crates/clustivo-gui"),
        "dist-workspace.toml must include clustivo-gui member"
    );
    assert!(
        dist_toml.contains("\"msi\""),
        "dist-workspace.toml must declare msi installer"
    );

    let wxs = read_repo_text("crates/clustivo-gui/wix/main.wxs");
    let wxs_upgrade_codes = extract_quoted_attr(&wxs, "UpgradeCode");
    assert_eq!(
        wxs_upgrade_codes.len(),
        1,
        "wix/main.wxs must declare exactly one UpgradeCode"
    );
    let wxs_code = &wxs_upgrade_codes[0];

    let winget_installer =
        read_repo_text("packaging/windows/winget/Clustivo.Clustivo.installer.yaml");
    let winget_codes: Vec<&str> = winget_installer
        .lines()
        .filter_map(|line| line.trim().strip_prefix("UpgradeCode:"))
        .map(|rest| rest.trim().trim_matches('"').trim_matches('\''))
        .collect();
    assert_eq!(
        winget_codes.len(),
        2,
        "WinGet installer must list UpgradeCode for both x64 and arm64"
    );
    for winget_code in winget_codes {
        assert_eq!(
            wxs_code, winget_code,
            "WiX UpgradeCode must match WinGet UpgradeCode verbatim"
        );
    }

    assert!(
        wxs.contains("Name='clustivo.exe'")
            && wxs.contains("$(var.CargoTargetBinDir)\\clustivo.exe"),
        "wix/main.wxs must install clustivo.exe from CargoTargetBinDir"
    );
    assert!(
        wxs.contains("assets\\icons\\clustivo.ico"),
        "wix/main.wxs must embed assets/icons/clustivo.ico"
    );
    assert!(
        wxs.contains("GPL-3.0-only"),
        "wix/main.wxs must include GPL-3.0-only license metadata"
    );
    assert!(
        wxs.contains("https://github.com/era-oss/clustivo"),
        "wix/main.wxs must reference canonical era-oss/clustivo repository URL"
    );
}

#[test]
fn windows_ico_asset_has_valid_multi_resolution_header() {
    let bytes = read_repo_bytes("assets/icons/clustivo.ico");
    assert!(bytes.len() >= 6 + 16, "clustivo.ico is too small");

    let reserved = u16::from_le_bytes([bytes[0], bytes[1]]);
    let ico_type = u16::from_le_bytes([bytes[2], bytes[3]]);
    let count = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    assert_eq!(reserved, 0, "ICO reserved field must be 0");
    assert_eq!(ico_type, 1, "ICO type field must be 1 (icon)");
    assert!(
        count >= 4,
        "clustivo.ico must contain multiple resolutions, found {count}"
    );

    let dir_end = 6 + count * 16;
    assert!(bytes.len() >= dir_end, "ICO directory truncated");

    let mut sizes = Vec::new();
    let mut ranges = Vec::new();
    for i in 0..count {
        let base = 6 + i * 16;
        let width = if bytes[base] == 0 {
            256_u32
        } else {
            u32::from(bytes[base])
        };
        let height = if bytes[base + 1] == 0 {
            256_u32
        } else {
            u32::from(bytes[base + 1])
        };
        assert_eq!(width, height, "ICO entry {i} must be square");
        let bytes_in_res = u32::from_le_bytes([
            bytes[base + 8],
            bytes[base + 9],
            bytes[base + 10],
            bytes[base + 11],
        ]) as usize;
        let offset = u32::from_le_bytes([
            bytes[base + 12],
            bytes[base + 13],
            bytes[base + 14],
            bytes[base + 15],
        ]) as usize;
        assert!(bytes_in_res > 0, "ICO entry {i} has empty image data");
        assert!(
            offset >= dir_end,
            "ICO entry {i} offset {offset} overlaps directory"
        );
        let end = match offset.checked_add(bytes_in_res) {
            Some(v) => v,
            None => panic!("ICO entry {i} offset + length overflow"),
        };
        assert!(
            end <= bytes.len(),
            "ICO entry {i} exceeds file length ({end} > {})",
            bytes.len()
        );
        assert_eq!(
            &bytes[offset..offset + 8],
            b"\x89PNG\r\n\x1a\n",
            "ICO entry {i} ({width}x{height}) must carry a valid PNG payload"
        );
        sizes.push(width);
        ranges.push((offset, end));
    }

    ranges.sort_unstable();
    for pair in ranges.windows(2) {
        assert!(
            pair[0].1 <= pair[1].0,
            "ICO image payloads must not overlap: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
    }

    for required in [16_u32, 32, 48, 256] {
        assert!(
            sizes.contains(&required),
            "clustivo.ico must include {required}x{required} resolution (found {sizes:?})"
        );
    }
}

#[test]
fn release_workflow_contract_invariants() {
    let release = read_repo_text(".github/workflows/release.yml");
    let desktop = read_repo_text("packaging/linux/dev.clustivo.app.desktop");

    assert!(
        desktop.contains("Icon=dev.clustivo.app"),
        "desktop entry must declare Icon=dev.clustivo.app"
    );
    assert!(
        release.contains("era-oss/clustivo"),
        "release.yml must reference canonical era-oss/clustivo repo"
    );
    assert!(
        release.contains("CLUSTIVO_RELEASE_MINISIGN_PUBKEY"),
        "release.yml must wire CLUSTIVO_RELEASE_MINISIGN_PUBKEY"
    );
    assert!(
        release.contains("SHA256SUMS.minisig") && release.contains("minisign -V"),
        "release.yml must generate and verify SHA256SUMS.minisig via minisign -V"
    );
    assert!(
        release.contains("$STAGE/AppDir/dev.clustivo.app.svg")
            && release.contains("$STAGE/AppDir/.DirIcon")
            && release.contains(
                "$STAGE/AppDir/usr/share/icons/hicolor/scalable/apps/dev.clustivo.app.svg"
            ),
        "release.yml must stage AppImage icons matching Icon=dev.clustivo.app"
    );
    assert!(
        release.contains("hdiutil create -volname \"Clustivo\" -srcfolder \"$STAGE/dmg-root\""),
        "release.yml must build macOS DMG from isolated $STAGE/dmg-root"
    );
    assert!(
        release
            .contains("shasum -a 256 \"$(basename \"$DMG\")\" > \"$(basename \"$DMG\").sha256\""),
        "release.yml must emit basename-only macOS .dmg.sha256 checksums"
    );
    assert!(
        release.contains("cyclone_dx_json_1_6") && release.contains("sbom.cdx.json"),
        "release.yml must generate CycloneDX SBOM artifact"
    );
    assert!(
        release.contains("${VAR_SIGNING_POLICY:-optional}"),
        "release.yml must default CLUSTIVO_SIGNING_POLICY to optional"
    );
    assert!(
        release.contains("target: aarch64-pc-windows-msvc\n            runner: windows-11-arm"),
        "release.yml must build aarch64-pc-windows-msvc on windows-11-arm"
    );
    assert!(
        release.contains("WIX_VERSION: \"wix3141rtm\"")
            && release.contains("WIX_BINARIES_SHA256:")
            && release.contains("candle.exe")
            && release.contains("Ensure WiX Toolset v3 (candle.exe) is available (Windows)"),
        "release.yml must install SHA-256 verified WiX v3 (candle.exe) when missing on Windows runners"
    );
    assert!(
        release.contains("skipping Phase 1 pre-build"),
        "release.yml must skip redundant Phase 1 cargo build when Windows signing secrets are unset"
    );

    for expected_artifact in [
        "clustivo-gui-${TAG}-aarch64-apple-darwin.dmg",
        "clustivo-gui-${TAG}-x86_64-apple-darwin.dmg",
        "clustivo-gui-${TAG}-aarch64-unknown-linux-gnu.AppImage",
        "clustivo-gui-${TAG}-x86_64-unknown-linux-gnu.AppImage",
        "clustivo-gui-aarch64-apple-darwin.tar.xz",
        "clustivo-gui-x86_64-apple-darwin.tar.xz",
        "clustivo-gui-aarch64-unknown-linux-gnu.tar.xz",
        "clustivo-gui-x86_64-unknown-linux-gnu.tar.xz",
        "clustivo-gui-aarch64-pc-windows-msvc.zip",
        "clustivo-gui-x86_64-pc-windows-msvc.zip",
        "clustivo-gui-aarch64-pc-windows-msvc.msi",
        "clustivo-gui-x86_64-pc-windows-msvc.msi",
        "clustivo-${TAG}-vendor.tar.xz",
        "clustivo-${TAG}-sbom.spdx.json",
        "clustivo-${TAG}-sbom.cdx.json",
    ] {
        assert!(
            release.contains(expected_artifact),
            "release.yml SHA256SUMS guard missing {expected_artifact}"
        );
    }
}

#[test]
fn snap_cask_ci_and_nextest_hygiene() {
    let snap = read_repo_text("snapcraft.yaml");
    for needle in [
        "dot-kube",
        "dot-ssh",
        "personal-files",
        "$HOME/.kube",
        "$HOME/.ssh",
        "1.100.1",
        "libvulkan1",
        "libgl1",
    ] {
        assert!(
            snap.contains(needle),
            "snapcraft.yaml missing required entry '{needle}'"
        );
    }

    let cask = read_repo_text("packaging/macos/Casks/clustivo.rb");
    for path in [
        "~/Library/Application Support/dev.clustivo.clustivo",
        "~/Library/Caches/dev.clustivo.clustivo",
        "~/Library/Application Support/dev.clustivo.app",
        "~/.config/clustivo",
    ] {
        assert!(
            cask.contains(path),
            "Homebrew Cask zap trash missing '{path}'"
        );
    }

    let ci = read_repo_text(".github/workflows/ci.yml");
    assert!(
        !ci.contains("CC_aarch64_apple_darwin"),
        "ci.yml macos-typecheck must not invoke broken zig cc aws-lc-sys cross-compile"
    );
    assert!(
        ci.contains("cargo check --locked --target aarch64-apple-darwin")
            && ci.contains("-p clustivo-types -p clustivo-analysis -p clustivo-i18n"),
        "ci.yml macos-typecheck must check pure-Rust crates"
    );

    let nextest = read_repo_text(".config/nextest.toml");
    assert!(
        nextest.contains("real_backend_e2e") && nextest.contains("fakekube_integration"),
        ".config/nextest.toml must reference actual E2E test binaries"
    );
    assert!(
        !nextest.contains("fakekube_e2e.rs"),
        ".config/nextest.toml must not reference obsolete fakekube_e2e.rs"
    );
    assert!(
        repo_root()
            .join("crates/clustivo-core/tests/real_backend_e2e.rs")
            .exists(),
        "real_backend_e2e.rs must exist"
    );
    assert!(
        repo_root()
            .join("crates/clustivo-k8s/tests/fakekube_integration.rs")
            .exists(),
        "fakekube_integration.rs must exist"
    );
}

#[test]
fn macos_icns_asset_has_valid_multi_resolution_png_chunks_and_ci_uses_it() {
    let bytes = read_repo_bytes("assets/icons/clustivo.icns");
    assert!(bytes.len() > 8, "clustivo.icns is too small");
    assert_eq!(&bytes[0..4], b"icns", "clustivo.icns magic must be 'icns'");
    let total_len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    assert_eq!(
        total_len,
        bytes.len(),
        "clustivo.icns header length mismatch"
    );

    let mut pos = 8usize;
    let mut tags = Vec::new();
    while pos + 8 <= bytes.len() {
        let tag = std::str::from_utf8(&bytes[pos..pos + 4]).unwrap_or("");
        let chunk_len = u32::from_be_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        assert!(chunk_len >= 8 && pos + chunk_len <= bytes.len());
        let payload = &bytes[pos + 8..pos + chunk_len];
        assert!(
            payload.starts_with(b"\x89PNG\r\n\x1a\n"),
            "ICNS chunk '{tag}' must contain PNG payload"
        );
        tags.push(tag.to_owned());
        pos += chunk_len;
    }
    assert_eq!(
        pos,
        bytes.len(),
        "ICNS chunks must tile the container exactly"
    );
    for required in ["ic07", "ic08", "ic09", "ic10"] {
        assert!(
            tags.iter().any(|t| t == required),
            "clustivo.icns missing required chunk {required} (found {tags:?})"
        );
    }

    let release_yml = read_repo_text(".github/workflows/release.yml");
    assert!(
        release_yml.contains("assets/icons/clustivo.icns"),
        "release.yml must package pre-built assets/icons/clustivo.icns directly (avoiding qlmanage inset)"
    );
}
