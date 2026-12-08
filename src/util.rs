use crate::win;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::c_void;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn is_admin() -> bool {
    unsafe { win::IsUserAnAdmin() != 0 }
}

pub fn elevate() {
    if let Ok(exe) = std::env::current_exe() {
        let op = wide("runas");
        let file = wide(&exe.to_string_lossy());
        unsafe {
            win::ShellExecuteW(std::ptr::null_mut::<c_void>(), op.as_ptr(), file.as_ptr(), std::ptr::null(), std::ptr::null(), 1);
        }
    }
}

/// Буквы фиксированных дисков: ["C", "D", ...]
pub fn fixed_drives() -> Vec<String> {
    let mask = unsafe { win::GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26 {
        if mask & (1 << i) != 0 {
            let letter = (b'A' + i as u8) as char;
            let root = wide(&format!("{}:\\", letter));
            let t = unsafe { win::GetDriveTypeW(root.as_ptr()) };
            if t == 3 {
                out.push(letter.to_string());
            }
        }
    }
    out
}

pub fn normalize(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Токены из бинарных данных: классы, строки константного пула, пути пакетов.
/// Храним и вариант с подчёркиваниями, и склеенный (kill_aura -> killaura).
pub fn collect_tokens(bytes: &[u8], set: &mut HashSet<String>) {
    let mut cur = String::new();
    for &b in bytes {
        let c = b as char;
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            if cur.len() < 96 {
                cur.push(c.to_ascii_lowercase());
            }
        } else {
            if cur.len() >= 3 {
                set.insert(cur.clone());
                if cur.contains('_') || cur.contains('-') {
                    let stripped: String = cur.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
                    if stripped.len() >= 3 {
                        set.insert(stripped);
                    }
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= 3 {
        set.insert(cur.clone());
        if cur.contains('_') || cur.contains('-') {
            let stripped: String = cur.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            if stripped.len() >= 3 {
                set.insert(stripped);
            }
        }
    }
}

pub fn sha256_file(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(hex(&h.finalize()))
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn filetime_to_unix(ft: u64) -> i64 {
    if ft == 0 {
        return 0;
    }
    (ft / 10_000_000) as i64 - 11_644_473_600
}

pub fn ts_str(unix: i64) -> String {
    use chrono::TimeZone;
    match chrono::Local.timestamp_opt(unix, 0).single() {
        Some(t) => t.format("%Y-%m-%d %H:%M:%S").to_string(),
        None => String::new(),
    }
}

pub fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn fmt_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} ГБ", bytes as f64 / 1024.0 / 1024.0 / 1024.0)
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} МБ", bytes as f64 / 1024.0 / 1024.0)
    } else if bytes >= 1024 {
        format!("{:.0} КБ", bytes as f64 / 1024.0)
    } else {
        format!("{} Б", bytes)
    }
}

pub fn home() -> PathBuf {
    PathBuf::from(std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\".into()))
}

pub fn appdata() -> PathBuf {
    PathBuf::from(std::env::var("APPDATA").unwrap_or_else(|_| home().join("AppData\\Roaming").to_string_lossy().to_string()))
}

pub fn localappdata() -> PathBuf {
    PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_else(|_| home().join("AppData\\Local").to_string_lossy().to_string()))
}

pub fn desktop() -> PathBuf {
    home().join("Desktop")
}

pub fn temp_dir() -> PathBuf {
    PathBuf::from(std::env::var("TEMP").unwrap_or_else(|_| "C:\\Windows\\Temp".into()))
}

/// Извлекает читаемые http(s)-ссылки из байтов.
pub fn extract_urls(bytes: &[u8], out: &mut Vec<String>) {
    let mut i = 0;
    while i + 4 < bytes.len() {
        if bytes[i] == b'h' && (bytes[i..].starts_with(b"http://") || bytes[i..].starts_with(b"https://")) {
            let start = i;
            let mut end = i;
            while end < bytes.len() && end - start < 240 {
                let b = bytes[end];
                if b.is_ascii_whitespace() || b == b'"' || b == b'\'' || b == b'>' || b == b'<' || b == b')' || b == 0 {
                    break;
                }
                end += 1;
            }
            if end > start + 10 {
                let s = String::from_utf8_lossy(&bytes[start..end]).to_string();
                if !out.iter().any(|u| u == &s) && out.len() < 8 {
                    out.push(s);
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
}

pub fn read_limited(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > limit {
        return None;
    }
    std::fs::read(path).ok()
}
