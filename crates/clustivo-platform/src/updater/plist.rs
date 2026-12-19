//! Minimal pure-Rust XML and binary (`bplist00`) plist key/string extractor used for
//! macOS `Info.plist` (`CFBundleIdentifier`) and `hdiutil attach -plist` (`mount-point`)
//! without shelling out to `plutil`.

use std::path::Path;

/// Extracts every string value paired with `key` in either an XML plist or binary `bplist00`.
#[must_use]
pub fn plist_string_values_bytes(bytes: &[u8], key: &str) -> Vec<String> {
    if bytes.starts_with(b"bplist00") {
        parse_bplist_strings_for_key(bytes, key)
    } else {
        parse_xml_plist_strings_for_key(&String::from_utf8_lossy(bytes), key)
    }
}

/// Extracts the first non-empty string value for `key` from a plist file (max 1 MiB, non-symlink).
#[must_use]
pub fn read_plist_string_from_file(path: &Path, key: &str) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > 1024 * 1024 {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    plist_string_values_bytes(&bytes, key)
        .into_iter()
        .map(|s| s.trim().to_owned())
        .find(|s| !s.is_empty())
}

fn unescape_xml_entities(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn parse_xml_plist_strings_for_key(xml: &str, key: &str) -> Vec<String> {
    let mut results = Vec::new();
    let needle = format!("<key>{key}</key>");
    let mut cursor = xml;
    while let Some(idx) = cursor.find(&needle) {
        let after_key = &cursor[idx + needle.len()..];
        let trimmed = after_key.trim_start();
        if let Some(rest) = trimmed.strip_prefix("<string>")
            && let Some(end) = rest.find("</string>")
        {
            results.push(unescape_xml_entities(&rest[..end]));
            cursor = &rest[end + "</string>".len()..];
            continue;
        }
        cursor = after_key;
    }
    results
}

#[derive(Debug, Clone)]
enum BplistObject {
    String(String),
    Array(Vec<usize>),
    Dict(Vec<(usize, usize)>),
    Other,
}

fn read_be_uint(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    let mut val: u64 = 0;
    for &b in bytes {
        val = (val << 8) | u64::from(b);
    }
    usize::try_from(val).ok()
}

fn parse_bplist_count(bytes: &[u8], pos: &mut usize, low_nibble: u8) -> Option<usize> {
    if low_nibble != 0x0f {
        return Some(usize::from(low_nibble));
    }
    let marker = *bytes.get(*pos)?;
    *pos += 1;
    if (marker & 0xf0) != 0x10 {
        return None;
    }
    let byte_len = 1usize.checked_shl(u32::from(marker & 0x0f))?;
    let slice = bytes.get(*pos..(*pos).checked_add(byte_len)?)?;
    *pos += byte_len;
    read_be_uint(slice)
}

fn parse_bplist_object(bytes: &[u8], offset: usize, obj_ref_size: usize) -> Option<BplistObject> {
    let marker = *bytes.get(offset)?;
    let kind = marker & 0xf0;
    let info = marker & 0x0f;
    let mut pos = offset + 1;
    match kind {
        0x50 => {
            let count = parse_bplist_count(bytes, &mut pos, info)?;
            let slice = bytes.get(pos..pos.checked_add(count)?)?;
            Some(BplistObject::String(
                String::from_utf8_lossy(slice).into_owned(),
            ))
        }
        0x60 => {
            let count = parse_bplist_count(bytes, &mut pos, info)?;
            let byte_len = count.checked_mul(2)?;
            let slice = bytes.get(pos..pos.checked_add(byte_len)?)?;
            let units: Vec<u16> = slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            Some(BplistObject::String(String::from_utf16_lossy(&units)))
        }
        0xa0 | 0xc0 => {
            let count = parse_bplist_count(bytes, &mut pos, info)?;
            let mut refs = Vec::with_capacity(count.min(4096));
            for _ in 0..count {
                let slice = bytes.get(pos..pos.checked_add(obj_ref_size)?)?;
                pos += obj_ref_size;
                refs.push(read_be_uint(slice)?);
            }
            Some(BplistObject::Array(refs))
        }
        0xd0 => {
            let count = parse_bplist_count(bytes, &mut pos, info)?;
            let key_bytes = count.checked_mul(obj_ref_size)?;
            let val_start = pos.checked_add(key_bytes)?;
            let _val_end = val_start.checked_add(key_bytes)?;
            let mut pairs = Vec::with_capacity(count.min(4096));
            for i in 0..count {
                let k_off = pos + i * obj_ref_size;
                let v_off = val_start + i * obj_ref_size;
                let k_ref = read_be_uint(bytes.get(k_off..k_off + obj_ref_size)?)?;
                let v_ref = read_be_uint(bytes.get(v_off..v_off + obj_ref_size)?)?;
                pairs.push((k_ref, v_ref));
            }
            Some(BplistObject::Dict(pairs))
        }
        _ => Some(BplistObject::Other),
    }
}

fn parse_bplist_strings_for_key(bytes: &[u8], target_key: &str) -> Vec<String> {
    if bytes.len() < 40 || !bytes.starts_with(b"bplist00") {
        return Vec::new();
    }
    let trailer = &bytes[bytes.len() - 32..];
    let offset_int_size = usize::from(trailer[6]);
    let obj_ref_size = usize::from(trailer[7]);
    if !(1..=8).contains(&offset_int_size) || !(1..=8).contains(&obj_ref_size) {
        return Vec::new();
    }
    let Some(num_objects) = read_be_uint(&trailer[8..16]) else {
        return Vec::new();
    };
    let Some(top_object) = read_be_uint(&trailer[16..24]) else {
        return Vec::new();
    };
    let Some(offset_table_offset) = read_be_uint(&trailer[24..32]) else {
        return Vec::new();
    };
    if num_objects == 0 || num_objects > 65_536 || top_object >= num_objects {
        return Vec::new();
    }
    let Some(table_bytes) = num_objects.checked_mul(offset_int_size) else {
        return Vec::new();
    };
    let Some(table_end) = offset_table_offset.checked_add(table_bytes) else {
        return Vec::new();
    };
    if table_end > bytes.len() - 32 {
        return Vec::new();
    }

    let mut offsets = Vec::with_capacity(num_objects);
    for i in 0..num_objects {
        let start = offset_table_offset + i * offset_int_size;
        let Some(off) = read_be_uint(&bytes[start..start + offset_int_size]) else {
            return Vec::new();
        };
        offsets.push(off);
    }

    let mut objects = Vec::with_capacity(num_objects);
    for &off in &offsets {
        objects.push(parse_bplist_object(bytes, off, obj_ref_size).unwrap_or(BplistObject::Other));
    }

    let mut out = Vec::new();
    let mut visited = vec![false; num_objects];
    let mut stack = vec![top_object];
    while let Some(idx) = stack.pop() {
        if idx >= num_objects || visited[idx] {
            continue;
        }
        visited[idx] = true;
        match &objects[idx] {
            BplistObject::Array(children) => {
                for &child in children.iter().rev() {
                    stack.push(child);
                }
            }
            BplistObject::Dict(pairs) => {
                for &(k_ref, v_ref) in pairs {
                    if let Some(BplistObject::String(k)) = objects.get(k_ref)
                        && k == target_key
                        && let Some(BplistObject::String(v)) = objects.get(v_ref)
                    {
                        out.push(v.clone());
                    }
                    stack.push(v_ref);
                }
            }
            BplistObject::String(_) | BplistObject::Other => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xml_plist_bundle_id_and_mount_point() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>dev.clustivo.app</string>
    <key>mount-point</key>
    <string>/Volumes/Clustivo &amp; Tools</string>
</dict>
</plist>"#;
        assert_eq!(
            plist_string_values_bytes(xml.as_bytes(), "CFBundleIdentifier"),
            vec!["dev.clustivo.app"]
        );
        assert_eq!(
            plist_string_values_bytes(xml.as_bytes(), "mount-point"),
            vec!["/Volumes/Clustivo & Tools"]
        );
    }

    #[test]
    fn parses_minimal_bplist00_dict() {
        // Construct a valid bplist00 with { "CFBundleIdentifier": "dev.clustivo.app" }
        let mut buf = b"bplist00".to_vec();
        let off0 = buf.len(); // dict (1 entry: key 1 -> val 2)
        buf.extend_from_slice(&[0xd1, 0x01, 0x02]);
        let off1 = buf.len(); // ASCII string "CFBundleIdentifier" (18 bytes)
        buf.extend_from_slice(&[0x5f, 0x10, 18]);
        buf.extend_from_slice(b"CFBundleIdentifier");
        let off2 = buf.len(); // ASCII string "dev.clustivo.app" (16 bytes)
        buf.extend_from_slice(&[0x5f, 0x10, 16]);
        buf.extend_from_slice(b"dev.clustivo.app");

        let offset_table_offset = buf.len() as u64;
        buf.push(off0 as u8);
        buf.push(off1 as u8);
        buf.push(off2 as u8);

        // 32-byte trailer
        let mut trailer = [0u8; 32];
        trailer[6] = 1; // offset_int_size
        trailer[7] = 1; // obj_ref_size
        trailer[8..16].copy_from_slice(&3u64.to_be_bytes());
        trailer[16..24].copy_from_slice(&0u64.to_be_bytes());
        trailer[24..32].copy_from_slice(&offset_table_offset.to_be_bytes());
        buf.extend_from_slice(&trailer);

        assert_eq!(
            plist_string_values_bytes(&buf, "CFBundleIdentifier"),
            vec!["dev.clustivo.app"]
        );
    }
}
