//! Fuel-metered, WASI-less sandboxed WebAssembly runtime (`F-15.4`, `F-22.4`).
//!
//! Uses pure-Rust [`wasmi`] (zero Cranelift/C/LLVM/Node.js/WASI bloat) to execute verified
//! `.wasm` extension modules under strict capability and resource bounds:
//! - No WASI, filesystem, network, clock, environment, or process host imports.
//! - Fuel metering (`DEFAULT_WASM_FUEL`) deterministically terminates infinite loops.
//! - `StoreLimits` caps linear memory (`64 MiB`), tables (`1`, `1024` elements), instances (`1`),
//!   and memories (`1`), trapping on grow failure.
//! - Host namespace `"clustivo"` exposes strictly read-only, bounds-checked functions:
//!   - `read_input_len() -> i32`
//!   - `read_input(ptr: i32, max_len: i32) -> i32`
//!   - `write_output(ptr: i32, len: i32) -> i32`
//!   - `has_capability(ptr: i32, len: i32) -> i32`
//! - Guest exports:
//!   - Optional `clustivo_abi_version() -> i32` (must return `1` when present)
//!   - Required for bytecode execution: `clustivo_run() -> i32` (returns `0` on success)
//!   - Exported linear memory `"memory"` when calling host buffer helpers.
//!
//! Modules that do **not** export `clustivo_run` return `Ok(None)` so declarative
//! `"clustivo.abi.v1"` custom-section extensions (`F-23.10`) remain 100% compatible.

use std::collections::VecDeque;
use std::sync::{LazyLock, Mutex as StdMutex};
use std::time::Instant;

use clustivo_platform::updater::crypto::sha256_hex;
use clustivo_types::AppError;
use serde_json::{Value, json};
use wasmi::{
    Caller, Config, Engine, Extern, Linker, Module, Store, StoreLimits, StoreLimitsBuilder,
};

use crate::safety::SafetyGuard;
use crate::wasm_abi::{CLUSTIVO_WASM_ABI_VERSION, WasmCapability};

/// Default per-call instruction fuel budget (terminates infinite loops deterministically).
pub const DEFAULT_WASM_FUEL: u64 = 5_000_000;

/// Maximum guest linear memory allowed inside the sandbox (`64 MiB`).
pub const MAX_WASM_MEMORY_BYTES: usize = 64 * 1024 * 1024;

/// Maximum table elements permitted inside a sandboxed module.
pub const MAX_WASM_TABLE_ELEMENTS: usize = 1024;

/// Maximum UTF-8 capability string accepted by `clustivo.has_capability`.
const MAX_CAPABILITY_NAME_BYTES: usize = 128;

/// Export name for the guest bytecode entrypoint.
pub const WASM_RUN_EXPORT: &str = "clustivo_run";

/// Optional export name declaring the guest's ABI version.
pub const WASM_ABI_VERSION_EXPORT: &str = "clustivo_abi_version";

/// Exported linear memory name inspected by host buffer helpers.
pub const WASM_MEMORY_EXPORT: &str = "memory";

/// Bounded configuration for executing a single sandboxed WASM call.
#[derive(Clone, Debug)]
pub struct WasmSandboxExecOptions {
    pub extension_id: String,
    pub active_capability: WasmCapability,
    pub granted_capabilities: Vec<WasmCapability>,
    /// Already `SafetyGuard`-redacted UTF-8 JSON input bytes (`<= 64 KiB`).
    pub redacted_input_json: String,
    pub max_output_bytes: usize,
    pub max_fuel: u64,
    pub max_memory_bytes: usize,
}

/// Outcome of executing a sandboxed `.wasm` module exporting `clustivo_run`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmSandboxOutcome {
    pub output_json: String,
    pub fuel_consumed: u64,
    pub duration_ms: u64,
}

struct WasmHostState {
    input: Vec<u8>,
    output: Option<Vec<u8>>,
    max_output_bytes: usize,
    active_capability: WasmCapability,
    granted_capabilities: Vec<WasmCapability>,
    limits: StoreLimits,
}

/// Maximum compiled `wasmi::Module` entries retained in the process-wide cache.
const MAX_CACHED_WASM_MODULES: usize = 16;

fn shared_wasm_engine() -> &'static Engine {
    static ENGINE: LazyLock<Engine> = LazyLock::new(|| {
        let mut cfg = Config::default();
        cfg.consume_fuel(true);
        Engine::new(&cfg)
    });
    &ENGINE
}

fn compile_module_cached(engine: &Engine, wasm_bytes: &[u8]) -> Result<Module, AppError> {
    static MODULE_CACHE: LazyLock<StdMutex<VecDeque<(String, Module)>>> =
        LazyLock::new(|| StdMutex::new(VecDeque::new()));
    let key = sha256_hex(wasm_bytes);
    if let Ok(cache) = MODULE_CACHE.lock()
        && let Some((_, module)) = cache.iter().find(|(k, _)| k == &key)
    {
        return Ok(module.clone());
    }
    let module = Module::new(engine, wasm_bytes)
        .map_err(|e| AppError::validation(format!("invalid WASM module bytecode: {e}")))?;
    if let Ok(mut cache) = MODULE_CACHE.lock()
        && !cache.iter().any(|(k, _)| k == &key)
    {
        if cache.len() >= MAX_CACHED_WASM_MODULES {
            drop(cache.pop_front());
        }
        cache.push_back((key, module.clone()));
    }
    Ok(module)
}

/// Executes `wasm_bytes` inside a fuel-metered, WASI-less `wasmi` sandbox if the module exports
/// `clustivo_run`. Returns `Ok(None)` when the module has no `clustivo_run` export (declarative
/// `"clustivo.abi.v1"` custom-section modules).
pub fn execute_wasm_sandbox(
    wasm_bytes: &[u8],
    opts: &WasmSandboxExecOptions,
) -> Result<Option<WasmSandboxOutcome>, AppError> {
    let started = Instant::now();
    let engine = shared_wasm_engine();

    let module = compile_module_cached(engine, wasm_bytes)?;

    // Fast path for declarative `"clustivo.abi.v1"` modules without executable entrypoint.
    if module.get_export(WASM_RUN_EXPORT).is_none() {
        return Ok(None);
    }

    let limits = StoreLimitsBuilder::new()
        .memory_size(opts.max_memory_bytes)
        .table_elements(MAX_WASM_TABLE_ELEMENTS)
        .instances(1)
        .tables(1)
        .memories(1)
        .trap_on_grow_failure(true)
        .build();

    let host_state = WasmHostState {
        input: opts.redacted_input_json.as_bytes().to_vec(),
        output: None,
        max_output_bytes: opts.max_output_bytes,
        active_capability: opts.active_capability,
        granted_capabilities: opts.granted_capabilities.clone(),
        limits,
    };

    let mut store = Store::new(engine, host_state);
    store.limiter(|s| &mut s.limits);
    store
        .set_fuel(opts.max_fuel)
        .map_err(|e| AppError::internal(format!("failed setting WASM fuel budget: {e}")))?;

    let mut linker: Linker<WasmHostState> = Linker::new(engine);
    register_readonly_host_imports(&mut linker)?;

    // Rejects any unapproved import (such as WASI filesystem/net/env/process) automatically.
    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .map_err(|e| {
            AppError::validation(format!(
                "WASM extension `{}` failed sandboxed instantiation: {e}",
                opts.extension_id
            ))
        })?;

    if let Some(abi_fn) = instance
        .get_export(&store, WASM_ABI_VERSION_EXPORT)
        .and_then(Extern::into_func)
    {
        let typed = abi_fn.typed::<(), i32>(&store).map_err(|e| {
            AppError::validation(format!(
                "WASM extension `{}` has invalid `{WASM_ABI_VERSION_EXPORT}` signature: {e}",
                opts.extension_id
            ))
        })?;
        let ver = typed.call(&mut store, ()).map_err(|e| {
            AppError::validation(format!(
                "WASM extension `{}` failed `{WASM_ABI_VERSION_EXPORT}` call: {e}",
                opts.extension_id
            ))
        })?;
        if ver != i32::try_from(CLUSTIVO_WASM_ABI_VERSION).unwrap_or(1) {
            return Err(AppError::validation(format!(
                "WASM extension `{}` reported unsupported ABI version {ver} (expected {CLUSTIVO_WASM_ABI_VERSION})",
                opts.extension_id
            )));
        }
    }

    let run_fn = instance
        .get_typed_func::<(), i32>(&store, WASM_RUN_EXPORT)
        .map_err(|e| {
            AppError::validation(format!(
                "WASM extension `{}` `{WASM_RUN_EXPORT}` must have signature `() -> i32`: {e}",
                opts.extension_id
            ))
        })?;

    let rc = run_fn.call(&mut store, ()).map_err(|e| {
        AppError::validation(format!(
            "WASM extension `{}` trapped during execution (fuel/memory/bounds limit or guest trap): {e}",
            opts.extension_id
        ))
    })?;
    if rc != 0 {
        return Err(AppError::validation(format!(
            "WASM extension `{}` returned non-zero error code {rc}",
            opts.extension_id
        )));
    }

    let remaining_fuel = store.get_fuel().unwrap_or(0);
    let fuel_consumed = opts.max_fuel.saturating_sub(remaining_fuel);

    let output_value = match store.data_mut().output.take() {
        Some(bytes) => {
            if bytes.len() > opts.max_output_bytes {
                return Err(AppError::validation(format!(
                    "WASM extension `{}` output exceeded {} byte cap",
                    opts.extension_id, opts.max_output_bytes
                )));
            }
            let text = String::from_utf8(bytes).map_err(|e| {
                AppError::validation(format!(
                    "WASM extension `{}` wrote invalid UTF-8 output: {e}",
                    opts.extension_id
                ))
            })?;
            let redacted = SafetyGuard::redact_text_secrets(&text);
            let parsed: Value = serde_json::from_str(&redacted).map_err(|e| {
                AppError::validation(format!(
                    "WASM extension `{}` wrote invalid JSON output: {e}",
                    opts.extension_id
                ))
            })?;
            parsed
        }
        None => json!({
            "abi": "v1",
            "extension_id": opts.extension_id,
            "capability": opts.active_capability.as_str(),
            "status": "completed_empty",
            "execution_mode": "wasmi_sandbox",
        }),
    };

    let output_json = match output_value {
        Value::Object(mut map) => {
            map.entry("execution_mode".to_owned())
                .or_insert_with(|| Value::String("wasmi_sandbox".to_owned()));
            map.entry("fuel_consumed".to_owned())
                .or_insert_with(|| Value::from(fuel_consumed));
            serde_json::to_string(&Value::Object(map))?
        }
        other => serde_json::to_string(&other)?,
    };
    let safe_output = SafetyGuard::redact_text_secrets(&output_json);
    if safe_output.len() > opts.max_output_bytes {
        return Err(AppError::validation(format!(
            "WASM extension `{}` output exceeded {} byte cap",
            opts.extension_id, opts.max_output_bytes
        )));
    }

    Ok(Some(WasmSandboxOutcome {
        output_json: safe_output,
        fuel_consumed,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
    }))
}

fn register_readonly_host_imports(linker: &mut Linker<WasmHostState>) -> Result<(), AppError> {
    linker
        .func_wrap(
            "clustivo",
            "read_input_len",
            |caller: Caller<'_, WasmHostState>| -> i32 {
                i32::try_from(caller.data().input.len()).unwrap_or(0)
            },
        )
        .map_err(|e| AppError::internal(format!("failed binding clustivo.read_input_len: {e}")))?;

    linker
        .func_wrap(
            "clustivo",
            "read_input",
            |mut caller: Caller<'_, WasmHostState>, ptr: i32, max_len: i32| -> i32 {
                let (Ok(offset), Ok(limit)) = (usize::try_from(ptr), usize::try_from(max_len))
                else {
                    return -1;
                };
                let Some(mem) = caller
                    .get_export(WASM_MEMORY_EXPORT)
                    .and_then(Extern::into_memory)
                else {
                    return -1;
                };
                let to_copy = limit.min(caller.data().input.len());
                if offset.checked_add(to_copy).is_none() {
                    return -1;
                }
                let buf = caller.data().input[..to_copy].to_vec();
                if mem.write(&mut caller, offset, &buf).is_err() {
                    return -1;
                }
                i32::try_from(to_copy).unwrap_or(-1)
            },
        )
        .map_err(|e| AppError::internal(format!("failed binding clustivo.read_input: {e}")))?;

    linker
        .func_wrap(
            "clustivo",
            "write_output",
            |mut caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| -> i32 {
                let (Ok(offset), Ok(count)) = (usize::try_from(ptr), usize::try_from(len)) else {
                    return -1;
                };
                if count > caller.data().max_output_bytes || offset.checked_add(count).is_none() {
                    return -1;
                }
                let Some(mem) = caller
                    .get_export(WASM_MEMORY_EXPORT)
                    .and_then(Extern::into_memory)
                else {
                    return -1;
                };
                let mut buf = vec![0u8; count];
                if mem.read(&caller, offset, &mut buf).is_err() {
                    return -1;
                }
                caller.data_mut().output = Some(buf);
                i32::try_from(count).unwrap_or(-1)
            },
        )
        .map_err(|e| AppError::internal(format!("failed binding clustivo.write_output: {e}")))?;

    linker
        .func_wrap(
            "clustivo",
            "has_capability",
            |caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| -> i32 {
                let (Ok(offset), Ok(count)) = (usize::try_from(ptr), usize::try_from(len)) else {
                    return 0;
                };
                if count > MAX_CAPABILITY_NAME_BYTES || offset.checked_add(count).is_none() {
                    return 0;
                }
                let Some(mem) = caller
                    .get_export(WASM_MEMORY_EXPORT)
                    .and_then(Extern::into_memory)
                else {
                    return 0;
                };
                let mut buf = vec![0u8; count];
                if mem.read(&caller, offset, &mut buf).is_err() {
                    return 0;
                }
                let Ok(name) = std::str::from_utf8(&buf) else {
                    return 0;
                };
                let Ok(cap) = WasmCapability::parse(name) else {
                    return 0;
                };
                let state = caller.data();
                i32::from(
                    cap == state.active_capability && state.granted_capabilities.contains(&cap),
                )
            },
        )
        .map_err(|e| AppError::internal(format!("failed binding clustivo.has_capability: {e}")))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_vec_u32(out: &mut Vec<u8>, mut val: usize) {
        loop {
            let mut b = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                b |= 0x80;
            }
            out.push(b);
            if val == 0 {
                break;
            }
        }
    }

    fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
        out.push(id);
        push_vec_u32(out, payload.len());
        out.extend_from_slice(payload);
    }

    fn push_name(out: &mut Vec<u8>, name: &str) {
        push_vec_u32(out, name.len());
        out.extend_from_slice(name.as_bytes());
    }

    fn default_opts(input: &str) -> WasmSandboxExecOptions {
        WasmSandboxExecOptions {
            extension_id: "acme.test".to_owned(),
            active_capability: WasmCapability::CustomColumn,
            granted_capabilities: vec![WasmCapability::CustomColumn],
            redacted_input_json: input.to_owned(),
            max_output_bytes: 256 * 1024,
            max_fuel: DEFAULT_WASM_FUEL,
            max_memory_bytes: MAX_WASM_MEMORY_BYTES,
        }
    }

    /// Encodes a real `.wasm` module exporting `memory` and `clustivo_run() -> i32` that copies
    /// the redacted host input JSON into memory offset `0` and writes it straight back via
    /// `clustivo.write_output(0, n)`, returning `0`.
    fn build_echo_wasm() -> Vec<u8> {
        let mut m = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

        // Type section (1):
        // type 0: () -> i32  (read_input_len, clustivo_run)
        // type 1: (i32, i32) -> i32 (read_input, write_output)
        let types = [
            0x02, // 2 types
            0x60, 0x00, 0x01, 0x7f, // () -> i32
            0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f, // (i32, i32) -> i32
        ];
        push_section(&mut m, 1, &types);

        // Import section (2): read_input_len (fn 0), read_input (fn 1), write_output (fn 2)
        let mut imports = vec![0x03];
        push_name(&mut imports, "clustivo");
        push_name(&mut imports, "read_input_len");
        imports.extend_from_slice(&[0x00, 0x00]); // func, type 0
        push_name(&mut imports, "clustivo");
        push_name(&mut imports, "read_input");
        imports.extend_from_slice(&[0x00, 0x01]); // func, type 1
        push_name(&mut imports, "clustivo");
        push_name(&mut imports, "write_output");
        imports.extend_from_slice(&[0x00, 0x01]); // func, type 1
        push_section(&mut m, 2, &imports);

        // Function section (3): fn 3 = clustivo_run (type 0)
        push_section(&mut m, 3, &[0x01, 0x00]);

        // Memory section (5): 1 memory, min 2 pages (128 KiB)
        push_section(&mut m, 5, &[0x01, 0x00, 0x02]);

        // Export section (7): memory (mem 0), clustivo_run (fn 3)
        let mut exports = vec![0x02];
        push_name(&mut exports, "memory");
        exports.extend_from_slice(&[0x02, 0x00]);
        push_name(&mut exports, "clustivo_run");
        exports.extend_from_slice(&[0x00, 0x03]);
        push_section(&mut m, 7, &exports);

        // Code section (10):
        // local 0: i32 (len)
        // len = read_input_len()
        // len = read_input(0, len)
        // drop(write_output(0, len))
        // return 0
        let body = [
            0x01, 0x01, 0x7f, // 1 local decl: 1 x i32
            0x10, 0x00, // call read_input_len
            0x21, 0x00, // local.set 0
            0x41, 0x00, // i32.const 0
            0x20, 0x00, // local.get 0
            0x10, 0x01, // call read_input
            0x21, 0x00, // local.set 0
            0x41, 0x00, // i32.const 0
            0x20, 0x00, // local.get 0
            0x10, 0x02, // call write_output
            0x1a, // drop
            0x41, 0x00, // i32.const 0
            0x0b, // end
        ];
        let mut code = vec![0x01];
        push_vec_u32(&mut code, body.len());
        code.extend_from_slice(&body);
        push_section(&mut m, 10, &code);
        m
    }

    fn build_infinite_loop_wasm() -> Vec<u8> {
        let mut m = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        push_section(&mut m, 1, &[0x01, 0x60, 0x00, 0x01, 0x7f]);
        push_section(&mut m, 3, &[0x01, 0x00]);
        let mut exports = vec![0x01];
        push_name(&mut exports, "clustivo_run");
        exports.extend_from_slice(&[0x00, 0x00]);
        push_section(&mut m, 7, &exports);
        // loop { br 0 }
        let body = [0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00, 0x0b];
        let mut code = vec![0x01];
        push_vec_u32(&mut code, body.len());
        code.extend_from_slice(&body);
        push_section(&mut m, 10, &code);
        m
    }

    fn build_memory_bomb_wasm() -> Vec<u8> {
        let mut m = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        push_section(&mut m, 1, &[0x01, 0x60, 0x00, 0x01, 0x7f]);
        push_section(&mut m, 3, &[0x01, 0x00]);
        // min 1 page; clustivo_run calls memory.grow(2048 pages = 128 MiB)
        push_section(&mut m, 5, &[0x01, 0x00, 0x01]);
        let mut exports = vec![0x02];
        push_name(&mut exports, "memory");
        exports.extend_from_slice(&[0x02, 0x00]);
        push_name(&mut exports, "clustivo_run");
        exports.extend_from_slice(&[0x00, 0x00]);
        push_section(&mut m, 7, &exports);
        // i32.const 2048; memory.grow 0; drop; i32.const 0
        let body = [0x00, 0x41, 0x80, 0x10, 0x40, 0x00, 0x1a, 0x41, 0x00, 0x0b];
        let mut code = vec![0x01];
        push_vec_u32(&mut code, body.len());
        code.extend_from_slice(&body);
        push_section(&mut m, 10, &code);
        m
    }

    fn build_disallowed_wasi_import_wasm() -> Vec<u8> {
        let mut m = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        push_section(&mut m, 1, &[0x01, 0x60, 0x00, 0x01, 0x7f]);
        let mut imports = vec![0x01];
        push_name(&mut imports, "wasi_snapshot_preview1");
        push_name(&mut imports, "fd_write");
        imports.extend_from_slice(&[0x00, 0x00]);
        push_section(&mut m, 2, &imports);
        push_section(&mut m, 3, &[0x01, 0x00]);
        let mut exports = vec![0x01];
        push_name(&mut exports, "clustivo_run");
        exports.extend_from_slice(&[0x00, 0x01]);
        push_section(&mut m, 7, &exports);
        let body = [0x00, 0x41, 0x00, 0x0b];
        let mut code = vec![0x01];
        push_vec_u32(&mut code, body.len());
        code.extend_from_slice(&body);
        push_section(&mut m, 10, &code);
        m
    }

    #[test]
    fn wasmi_sandbox_executes_echo_module_and_tracks_fuel() {
        let wasm = build_echo_wasm();
        let outcome = execute_wasm_sandbox(&wasm, &default_opts(r#"{"team":"platform"}"#))
            .expect("echo wasm should execute")
            .expect("should execute bytecode entrypoint");
        assert!(outcome.fuel_consumed > 0);
        let parsed: Value = serde_json::from_str(&outcome.output_json).unwrap();
        assert_eq!(parsed["team"].as_str(), Some("platform"));
        assert_eq!(parsed["execution_mode"].as_str(), Some("wasmi_sandbox"));
    }

    #[test]
    fn wasmi_sandbox_terminates_infinite_loop_via_fuel() {
        let wasm = build_infinite_loop_wasm();
        let mut opts = default_opts("{}");
        opts.max_fuel = 10_000;
        let err = execute_wasm_sandbox(&wasm, &opts).unwrap_err();
        assert!(err.message.contains("trapped during execution"));
    }

    #[test]
    fn wasmi_sandbox_blocks_memory_bomb_and_wasi_imports() {
        let mem_err =
            execute_wasm_sandbox(&build_memory_bomb_wasm(), &default_opts("{}")).unwrap_err();
        assert!(mem_err.message.contains("trapped during execution"));

        let wasi_err =
            execute_wasm_sandbox(&build_disallowed_wasi_import_wasm(), &default_opts("{}"))
                .unwrap_err();
        assert!(wasi_err.message.contains("instantiation"));
    }

    #[test]
    fn wasmi_sandbox_returns_none_for_declarative_header_only_module() {
        let minimal = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let res = execute_wasm_sandbox(&minimal, &default_opts("{}")).unwrap();
        assert!(res.is_none());
    }
}
