use std::path::Path;

use clustivo_platform::{
    discover_kubeconfig_permission_paths, format_display_path, inspect_kubeconfig_permissions,
    inspect_kubeconfig_permissions_with_home, is_kubeconfig_yaml_file,
};
use clustivo_types::KubeconfigPermissionStatus;

#[test]
fn format_display_path_shortens_home_prefix_cleanly() {
    let home = Path::new("/home/alice");
    assert_eq!(
        format_display_path(Path::new("/home/alice/.kube/config"), Some(home)),
        "~/.kube/config"
    );
    assert_eq!(format_display_path(home, Some(home)), "~");
    assert_eq!(
        format_display_path(Path::new("/home/alice2/.kube/config"), Some(home)),
        "/home/alice2/.kube/config"
    );
    assert_eq!(
        format_display_path(Path::new("/tmp/kubeconfig"), Some(home)),
        "/tmp/kubeconfig"
    );
    assert_eq!(
        format_display_path(Path::new("/home/alice/.kube/config"), None),
        "/home/alice/.kube/config"
    );
    assert_eq!(
        format_display_path(Path::new(r"/home/alice/.kube\config"), Some(home)),
        "~/.kube/config"
    );
    #[cfg(windows)]
    assert_eq!(
        format_display_path(
            Path::new(r"C:\Users\alice\.kube\config"),
            Some(Path::new(r"C:\Users\alice")),
        ),
        "~/.kube/config"
    );
}

#[test]
fn discover_kubeconfig_permission_paths_merges_and_deduplicates() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path();
    let kube_dir = home.join(".kube");
    std::fs::create_dir_all(kube_dir.join("cache")).expect("create cache dir");

    let cfg_default = kube_dir.join("config");
    let cfg_staging = kube_dir.join("staging.yaml");
    let cfg_extra = tmp.path().join("extra.kubeconfig");
    std::fs::write(&cfg_default, "").expect("write default config");
    std::fs::write(&cfg_staging, "").expect("write staging config");
    std::fs::write(kube_dir.join("cache").join("ignored.json"), "").expect("write cache file");
    std::fs::write(&cfg_extra, "").expect("write extra config");

    let sep = if cfg!(windows) { ";" } else { ":" };
    let env_val = format!("{}{sep}{}", cfg_default.display(), cfg_extra.display());

    let discovered = discover_kubeconfig_permission_paths(
        Some(&env_val),
        Some(home),
        &[cfg_default.clone(), cfg_staging.clone(), cfg_extra.clone()],
    );

    assert_eq!(discovered, vec![cfg_default, cfg_extra, cfg_staging]);
}

#[cfg(unix)]
mod unix_tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use clustivo_platform::classify_unix_mode;

    use super::*;

    #[allow(clippy::expect_used)]
    fn write_with_mode(path: &Path, mode: u32) {
        std::fs::write(path, "apiVersion: v1\nkind: Config\n").expect("write kubeconfig");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    #[test]
    fn skips_ds_store_non_yaml_and_non_config_manifests_in_kube_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path();
        let kube = home.join(".kube");
        std::fs::create_dir_all(kube.join("cache")).expect("mkdir cache");

        // Non-kubeconfig files that MUST be skipped.
        let ds_store = kube.join(".DS_Store");
        std::fs::write(&ds_store, b"\x00\x00\x00\x01Bud1").expect("write .DS_Store");
        std::fs::set_permissions(&ds_store, std::fs::Permissions::from_mode(0o644)).expect("chmod");

        let dot_hidden = kube.join(".switch_state");
        std::fs::write(&dot_hidden, "apiVersion: v1\nkind: Config\n").expect("write hidden");

        let notes_txt = kube.join("notes.txt");
        std::fs::write(&notes_txt, "remember to rotate certs").expect("write txt");

        let cache_json = kube.join("cluster.json");
        std::fs::write(&cache_json, r#"{"kind":"Config","apiVersion":"v1"}"#).expect("write json");

        let oidc_cache_json = kube.join("oidc-cache.json");
        std::fs::write(
            &oidc_cache_json,
            r#"{"token":"secret","expires_at":"2026-01-01T00:00:00Z"}"#,
        )
        .expect("write oidc cache json");

        let deploy_json = kube.join("deployment.json");
        std::fs::write(
            &deploy_json,
            r#"{"apiVersion":"apps/v1","kind":"Deployment","clusters":[]}"#,
        )
        .expect("write deployment json");

        let array_json = kube.join("list.json");
        std::fs::write(&array_json, r#"[{"name":"item"}]"#).expect("write array json");

        let json_kubeconfig = kube.join("kubeconfig.json");
        std::fs::write(
            &json_kubeconfig,
            r#"{"apiVersion":"v1","kind":"Config","clusters":[{"name":"dev"}],"contexts":[{"name":"dev"}],"current-context":"dev"}"#,
        )
        .expect("write json kubeconfig");
        std::fs::set_permissions(&json_kubeconfig, std::fs::Permissions::from_mode(0o644))
            .expect("chmod");

        let deploy_yaml = kube.join("deployment.yaml");
        std::fs::write(
            &deploy_yaml,
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n",
        )
        .expect("write deployment yaml");

        let misc_yaml = kube.join("misc.yaml");
        std::fs::write(&misc_yaml, "owner: alice\nenv: dev\n").expect("write misc yaml");

        let binary_no_ext = kube.join("kubecache");
        std::fs::write(&binary_no_ext, b"binary\x00payload").expect("write bin");

        // Valid kubeconfig YAML files that MUST be included.
        let cfg_default = kube.join("config");
        std::fs::write(
            &cfg_default,
            "apiVersion: v1\nkind: Config\ncurrent-context: dev\n",
        )
        .expect("write config");
        std::fs::set_permissions(&cfg_default, std::fs::Permissions::from_mode(0o644))
            .expect("chmod");

        let cfg_no_kind = kube.join("passiontech-k0s.yaml");
        std::fs::write(
            &cfg_no_kind,
            "clusters:\n  - name: nonprod\ncontexts:\n  - name: nonprod\nusers:\n  - name: u\n",
        )
        .expect("write no-kind kubeconfig");
        std::fs::set_permissions(&cfg_no_kind, std::fs::Permissions::from_mode(0o640))
            .expect("chmod");

        let cfg_partial = kube.join("partial.yml");
        std::fs::write(
            &cfg_partial,
            "---\napiVersion: v1\nclusters:\n  - name: c\n",
        )
        .expect("write partial");

        let cfg_quoted = kube.join("quoted.yaml");
        std::fs::write(
            &cfg_quoted,
            "\"apiVersion\": \"v1\"\n\"kind\": \"Config\"\n",
        )
        .expect("write quoted");

        // Valid kubeconfig whose multibyte UTF-8 comment crosses the 256 KiB sniff boundary.
        let cfg_utf8_boundary = kube.join("utf8-boundary.yaml");
        let mut utf8_bytes = b"apiVersion: v1\nkind: Config\n# ".to_vec();
        utf8_bytes.resize(256 * 1024 - 1, b'a');
        utf8_bytes.extend_from_slice("é".as_bytes());
        std::fs::write(&cfg_utf8_boundary, &utf8_bytes).expect("write utf8 boundary");

        assert!(!is_kubeconfig_yaml_file(&ds_store));
        assert!(!is_kubeconfig_yaml_file(&dot_hidden));
        assert!(!is_kubeconfig_yaml_file(&notes_txt));
        assert!(!is_kubeconfig_yaml_file(&cache_json));
        assert!(!is_kubeconfig_yaml_file(&oidc_cache_json));
        assert!(!is_kubeconfig_yaml_file(&deploy_json));
        assert!(!is_kubeconfig_yaml_file(&array_json));
        assert!(!is_kubeconfig_yaml_file(&deploy_yaml));
        assert!(!is_kubeconfig_yaml_file(&misc_yaml));
        assert!(!is_kubeconfig_yaml_file(&binary_no_ext));
        assert!(is_kubeconfig_yaml_file(&json_kubeconfig));
        assert!(is_kubeconfig_yaml_file(&cfg_default));
        assert!(is_kubeconfig_yaml_file(&cfg_no_kind));
        assert!(is_kubeconfig_yaml_file(&cfg_partial));
        assert!(is_kubeconfig_yaml_file(&cfg_quoted));
        assert!(is_kubeconfig_yaml_file(&cfg_utf8_boundary));

        let discovered = discover_kubeconfig_permission_paths(None, Some(home), &[]);
        assert_eq!(
            discovered,
            vec![
                cfg_default,
                json_kubeconfig,
                cfg_partial,
                cfg_no_kind,
                cfg_quoted,
                cfg_utf8_boundary,
            ]
        );
    }

    #[test]
    fn skips_fifo_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let tmp = tempfile::tempdir().expect("tempdir");
        let fifo_path = tmp.path().join("kubeconfig-pipe");
        let c_path = CString::new(fifo_path.as_os_str().as_bytes()).expect("cstr");
        // SAFETY: `c_path` is a valid NUL-terminated path in a freshly created tempdir.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo should succeed");

        assert!(!is_kubeconfig_yaml_file(&fifo_path));
        assert!(!is_kubeconfig_yaml_file(tmp.path()));
    }

    #[allow(clippy::expect_used)]
    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    }

    #[test]
    fn classifies_standard_and_permissive_modes_without_mutating_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path();
        let kube = home.join(".kube");
        std::fs::create_dir_all(&kube).expect("mkdir .kube");

        let f_0644 = kube.join("config-0644");
        let f_0640 = kube.join("config-0640");
        let f_0666 = kube.join("config-0666");
        let f_0600 = kube.join("config-0600");
        let f_0400 = kube.join("config-0400");

        write_with_mode(&f_0644, 0o644);
        write_with_mode(&f_0640, 0o640);
        write_with_mode(&f_0666, 0o666);
        write_with_mode(&f_0600, 0o600);
        write_with_mode(&f_0400, 0o400);

        let paths = vec![
            f_0644.clone(),
            f_0640.clone(),
            f_0666.clone(),
            f_0600.clone(),
            f_0400.clone(),
            f_0644.clone(), // duplicate must be deduplicated
        ];
        let findings = inspect_kubeconfig_permissions_with_home(&paths, Some(home));
        assert_eq!(findings.len(), 5);

        // 0644: world-readable + group-readable
        assert_eq!(
            findings[0].status,
            KubeconfigPermissionStatus::OverlyPermissive
        );
        assert_eq!(findings[0].mode_octal.as_deref(), Some("0644"));
        assert_eq!(findings[0].display_path, "~/.kube/config-0644");
        assert!(findings[0].reasons.contains(&"world-readable".to_owned()));
        assert!(findings[0].reasons.contains(&"group-readable".to_owned()));
        assert_eq!(
            findings[0].remediation_command.as_deref(),
            Some("chmod 600 ~/.kube/config-0644")
        );

        // 0640: group-readable only
        assert_eq!(
            findings[1].status,
            KubeconfigPermissionStatus::OverlyPermissive
        );
        assert_eq!(findings[1].mode_octal.as_deref(), Some("0640"));
        assert_eq!(findings[1].reasons, vec!["group-readable".to_owned()]);
        assert_eq!(
            findings[1].remediation_command.as_deref(),
            Some("chmod 600 ~/.kube/config-0640")
        );

        // 0666: world-writable + world-readable + group-writable + group-readable
        assert_eq!(
            findings[2].status,
            KubeconfigPermissionStatus::OverlyPermissive
        );
        assert_eq!(findings[2].mode_octal.as_deref(), Some("0666"));
        assert_eq!(
            findings[2].reasons,
            vec![
                "world-writable".to_owned(),
                "world-readable".to_owned(),
                "group-writable".to_owned(),
                "group-readable".to_owned(),
            ]
        );

        // 0600 & 0400: Ok
        assert_eq!(findings[3].status, KubeconfigPermissionStatus::Ok);
        assert_eq!(findings[3].mode_octal.as_deref(), Some("0600"));
        assert!(findings[3].reasons.is_empty());
        assert_eq!(findings[3].remediation_command, None);

        assert_eq!(findings[4].status, KubeconfigPermissionStatus::Ok);
        assert_eq!(findings[4].mode_octal.as_deref(), Some("0400"));
        assert!(findings[4].reasons.is_empty());
        assert_eq!(findings[4].remediation_command, None);

        // Verify zero silent mutation occurred on disk.
        assert_eq!(mode_of(&f_0644), 0o644);
        assert_eq!(mode_of(&f_0640), 0o640);
        assert_eq!(mode_of(&f_0666), 0o666);
        assert_eq!(mode_of(&f_0600), 0o600);
        assert_eq!(mode_of(&f_0400), 0o400);
    }

    #[test]
    fn quotes_paths_with_spaces_and_guards_leading_dash_paths() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path();
        let spaced = home.join(".kube").join("my cluster config");
        std::fs::create_dir_all(spaced.parent().expect("parent")).expect("mkdir");
        write_with_mode(&spaced, 0o644);

        let findings =
            inspect_kubeconfig_permissions_with_home(std::slice::from_ref(&spaced), Some(home));
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].display_path,
            "~/.kube/my cluster config".to_owned()
        );
        // Must quote the full path rather than single-quoting '~/' (which breaks tilde expansion).
        let expected_cmd = format!("chmod 600 '{}'", spaced.display());
        assert_eq!(findings[0].remediation_command, Some(expected_cmd));

        let leading_dash = classify_unix_mode(Path::new("-evil/kubeconfig"), 0o644, Some(home));
        assert_eq!(
            leading_dash.status,
            KubeconfigPermissionStatus::OverlyPermissive
        );
        assert_eq!(
            leading_dash.remediation_command.as_deref(),
            Some("chmod 600 -- '-evil/kubeconfig'")
        );

        let group_write = classify_unix_mode(Path::new("/tmp/gw"), 0o620, None);
        assert_eq!(group_write.reasons, vec!["group-writable".to_owned()]);
    }

    #[test]
    fn follows_symlinks_and_reports_broken_symlink_unreadable() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path();
        let kube = home.join(".kube");
        std::fs::create_dir_all(&kube).expect("mkdir .kube");

        let safe_target = tmp.path().join("safe-0600");
        let loose_target = tmp.path().join("loose-0644");
        let missing_target = tmp.path().join("does-not-exist");
        write_with_mode(&safe_target, 0o600);
        write_with_mode(&loose_target, 0o644);

        let link_safe = kube.join("link-safe");
        let link_loose = kube.join("link-loose");
        let link_broken = kube.join("link-broken");
        let dir_link = kube.join("link-dir");
        let sub_dir = tmp.path().join("some-dir");
        std::fs::create_dir_all(&sub_dir).expect("mkdir sub_dir");

        symlink(&safe_target, &link_safe).expect("symlink safe");
        symlink(&loose_target, &link_loose).expect("symlink loose");
        symlink(&missing_target, &link_broken).expect("symlink broken");
        symlink(&sub_dir, &dir_link).expect("symlink dir");

        // Discovery keeps broken symlink so it surfaces as Unreadable, and skips dir symlink.
        let discovered = discover_kubeconfig_permission_paths(None, Some(home), &[]);
        assert_eq!(
            discovered,
            vec![link_broken.clone(), link_loose.clone(), link_safe.clone()]
        );

        let findings = inspect_kubeconfig_permissions_with_home(&discovered, Some(home));
        assert_eq!(findings.len(), 3);

        assert_eq!(findings[0].status, KubeconfigPermissionStatus::Unreadable);
        assert_eq!(findings[0].mode_octal, None);

        assert_eq!(
            findings[1].status,
            KubeconfigPermissionStatus::OverlyPermissive
        );
        assert_eq!(findings[1].mode_octal.as_deref(), Some("0644"));
        assert!(findings[1].reasons.contains(&"world-readable".to_owned()));

        // Symlink itself has 0777 mode bits, but target is 0600 -> must be Ok!
        assert_eq!(findings[2].status, KubeconfigPermissionStatus::Ok);
        assert_eq!(findings[2].mode_octal.as_deref(), Some("0600"));

        // Smoke-check default wrapper (uses OS HOME).
        let default_findings = inspect_kubeconfig_permissions(std::slice::from_ref(&safe_target));
        assert_eq!(default_findings.len(), 1);
        assert_eq!(default_findings[0].status, KubeconfigPermissionStatus::Ok);
    }
}

#[cfg(windows)]
#[test]
fn windows_returns_not_applicable() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg = tmp.path().join("config");
    std::fs::write(&cfg, "apiVersion: v1\n").expect("write");

    let findings = inspect_kubeconfig_permissions_with_home(&[cfg], Some(tmp.path()));
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].status,
        KubeconfigPermissionStatus::NotApplicable
    );
    assert_eq!(findings[0].mode_octal, None);
    assert!(findings[0].reasons.is_empty());
    assert_eq!(findings[0].remediation_command, None);
}
