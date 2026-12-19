//! Layer 0.5 cross-platform auto-updater primitives (`F-17`):
//! - [`origin`]: 14-origin install-method & package-manager detection
//! - [`crypto`]: pure-Rust Ed25519/Minisign verification, streaming SHA-256, safe archive extraction, binary magic checks
//! - [`http`]: hardened pure-Rust `ureq` + `rustls-platform-verifier` HTTP client with DNS-rebinding-proof SSRF & redirect host pinning
//! - [`plist`]: pure-Rust XML + binary (`bplist00`) plist parser for macOS `Info.plist` & `hdiutil`
//! - [`trampoline`]: pure-Rust post-exit handoff manifest (`0o600`), 3-OS atomic swap, 3s crash-rollback watchdog, and lock retry

pub mod crypto;
pub mod http;
pub mod origin;
pub mod plist;
pub mod trampoline;
