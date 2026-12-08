use crate::signatures;
use crate::util;
use crate::win;
use std::collections::HashSet;
use std::ffi::c_void;
use std::path::{Path, PathBuf};

fn u32_at(b: &[u8], off: usize) -> u32 {
    if off + 4 > b.len() { return 0; }
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn u16_at(b: &[u8], off: usize) -> u16 {
    if off + 2 > b.len() { return 0; }
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u64_at(b: &[u8], off: usize) -> u64 {
    if off + 8 > b.len() { return 0; }
    u64::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7]])
}
fn i64_at(b: &[u8], off: usize) -> i64 {
    u64_at(b, off) as i64
}

#[derive(Clone, Debug)]
pub struct RecentEvent {
    pub name: String,
    pub parent: Option<String>,
    pub ts: i64,
    pub deleted: bool,
}

fn interesting_ext(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        ".jar", ".exe", ".dll", ".ahk", ".bat", ".cmd", ".ps1", ".py", ".zip", ".rar", ".7z",
        ".json", ".toml", ".cfg", ".txt", ".lua", ".vbs", ".msi", ".scr",
    ]
    .iter()
    .any(|e| n.ends_with(e))
}

fn resolve_path(vol: win::Handle, frn: u64, cache: &mut std::collections::HashMap<u64, Option<String>>) -> Option<String> {
    if let Some(v) = cache.get(&frn) {
        return v.clone();
    }
    let desc = win::FileIdDescriptor { dw_size: 24, ty: 0, id: frn as i64, pad: [0; 8] };
    let h = unsafe {
        win::OpenFileById(vol, &desc, 0x80, 0x1 | 0x2 | 0x4, std::ptr::null_mut(), 0x0200_0000)
    };
    let mut res = None;
    if !h.is_null() && h != win::INVALID_HANDLE_VALUE {
        let mut buf = vec![0u16; 2048];
        let n = unsafe { win::GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) };
        if n > 0 && (n as usize) < buf.len() {
            let s = String::from_utf16_lossy(&buf[..n as usize]);
            res = Some(s.trim_start_matches("\\\\?\\").to_string());
        }
        unsafe { win::CloseHandle(h) };
    }
    cache.insert(frn, res.clone());
    res
}

/// Читает журнал USN тома и возвращает недавние удаления/переименования
/// файлов, которые могут относиться к читам. Требуются права администратора.
pub fn usn_recent(volume: &str, since: i64, max_events: usize) -> Result<Vec<RecentEvent>, String> {
    let dev = util::wide(&format!("\\\\.\\{}:", volume));
    let vol = unsafe {
        win::CreateFileW(dev.as_ptr(), 0x8000_0000, 0x1 | 0x2, std::ptr::null_mut(), 3, 0, std::ptr::null_mut())
    };
    if vol == win::INVALID_HANDLE_VALUE || vol.is_null() {
        return Err("нет доступа к тому (нужны права администратора)".into());
    }

    // FSCTL_QUERY_USN_JOURNAL
    let mut qj = vec![0u8; 128];
    let mut ret = 0u32;
    let ok = unsafe {
        win::DeviceIoControl(
            vol,
            0x0009_00F4,
            std::ptr::null(),
            0,
            qj.as_mut_ptr() as *mut c_void,
            qj.len() as u32,
            &mut ret,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || ret < 56 {
        unsafe { win::CloseHandle(vol) };
        return Err("журнал USN недоступен (нужны права администратора)".into());
    }
    let journal_id = u64_at(&qj, 0);
    let first_usn = i64_at(&qj, 8);
    let next_usn = i64_at(&qj, 16);

    let mut start = first_usn;
    let mut events: Vec<RecentEvent> = Vec::new();
    let mut cache: std::collections::HashMap<u64, Option<String>> = std::collections::HashMap::new();
    let mut out = vec![0u8; 4 * 1024 * 1024];
    let mut reads = 0usize;
    let mut total_bytes = 0usize;
    const REASON_DELETE: u32 = 0x0000_0200;
    const REASON_RENAME_NEW: u32 = 0x0000_2000;

    while reads < 300 && total_bytes < 96 * 1024 * 1024 {
        reads += 1;
        let mut input = Vec::with_capacity(40);
        input.extend_from_slice(&start.to_le_bytes());
        input.extend_from_slice(&(REASON_DELETE | REASON_RENAME_NEW).to_le_bytes());
        input.extend_from_slice(&0u32.to_le_bytes());
        input.extend_from_slice(&0u64.to_le_bytes());
        input.extend_from_slice(&0u64.to_le_bytes());
        input.extend_from_slice(&journal_id.to_le_bytes());

        let mut got = 0u32;
        let ok = unsafe {
            win::DeviceIoControl(
                vol,
                0x0009_00BB,
                input.as_ptr() as *const c_void,
                input.len() as u32,
                out.as_mut_ptr() as *mut c_void,
                out.len() as u32,
                &mut got,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || got <= 8 {
            break;
        }
        total_bytes += got as usize;
        let next = i64_at(&out, 0);
        let mut off = 8usize;
        while off + 60 <= got as usize {
            let len = u32_at(&out, off) as usize;
            if len < 60 || off + len > got as usize {
                break;
            }
            let major = u16_at(&out, off + 4);
            if major >= 2 {
                let frn = u64_at(&out, off + 8);
                let parent = u64_at(&out, off + 16);
                let ts = util::filetime_to_unix(u64_at(&out, off + 32));
                let reason = u32_at(&out, off + 40);
                let name_len = u16_at(&out, off + 56) as usize;
                let name_off = u16_at(&out, off + 58) as usize;
                if off + name_off + name_len <= got as usize && ts >= since {
                    let mut utf16 = Vec::with_capacity(name_len / 2);
                    let mut p = off + name_off;
                    while p + 1 < off + name_off + name_len {
                        utf16.push(u16::from_le_bytes([out[p], out[p + 1]]));
                        p += 2;
                    }
                    let name = String::from_utf16_lossy(&utf16);
                    let suspicious = signatures::is_suspicious_filename(&name).is_some();
                    if !name.is_empty() && (suspicious || interesting_ext(&name)) {
                        let deleted = reason & REASON_DELETE != 0;
                        let parent_path = resolve_path(vol, parent, &mut cache);
                        events.push(RecentEvent {
                            name,
                            parent: parent_path,
                            ts,
                            deleted,
                        });
                        let _ = frn;
                    }
                }
            }
            off += len;
        }
        if next <= start || next > next_usn {
            break;
        }
        start = next;
    }

    unsafe { win::CloseHandle(vol) };
    events.sort_by(|a, b| b.ts.cmp(&a.ts));
    events.truncate(max_events);
    Ok(events)
}

#[derive(Clone, Debug)]
pub struct DeletedItem {
    pub orig_path: String,
    pub name: String,
    pub deleted_ts: i64,
    pub size: u64,
    pub r_path: Option<PathBuf>,
}

/// Элементы корзины на всех фиксированных дисках (только удалённые после `since`).
pub fn recycle_bin_since(since: i64) -> Vec<DeletedItem> {
    let mut out = Vec::new();
    for drive in util::fixed_drives() {
        let base = PathBuf::from(format!("{}:\\$Recycle.Bin", drive));
        let dirs = match std::fs::read_dir(&base) {
            Ok(d) => d,
            Err(_) => continue,
        };
        for sid in dirs.flatten() {
            let sid_path = sid.path();
            if !sid_path.is_dir() {
                continue;
            }
            if let Ok(files) = std::fs::read_dir(&sid_path) {
                for f in files.flatten() {
                    let p = f.path();
                    let fname = f.file_name().to_string_lossy().to_string();
                    if !fname.starts_with("$I") {
                        continue;
                    }
                    if let Some(item) = parse_recycle_item(&p, &sid_path, since) {
                        out.push(item);
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| b.deleted_ts.cmp(&a.deleted_ts));
    out
}

fn parse_recycle_item(p: &Path, dir: &Path, since: i64) -> Option<DeletedItem> {
    let data = std::fs::read(p).ok()?;
    if data.len() < 28 {
        return None;
    }
    let version = u64_at(&data, 0);
    let size = u64_at(&data, 8);
    let ft = u64_at(&data, 16);
    let ts = util::filetime_to_unix(ft);
    if ts < since {
        return None;
    }
    let name: String;
    if version >= 2 {
        let nchars = u32_at(&data, 24) as usize;
        let start = 28usize;
        let end = (start + nchars * 2).min(data.len());
        let mut u16s = Vec::new();
        let mut i = start;
        while i + 1 < end {
            u16s.push(u16::from_le_bytes([data[i], data[i + 1]]));
            i += 2;
        }
        name = String::from_utf16_lossy(&u16s).trim_end_matches('\0').to_string();
    } else {
        let start = 24usize;
        let end = (start + 520).min(data.len());
        let mut u16s = Vec::new();
        let mut i = start;
        while i + 1 < end {
            let ch = u16::from_le_bytes([data[i], data[i + 1]]);
            if ch == 0 {
                break;
            }
            u16s.push(ch);
            i += 2;
        }
        name = String::from_utf16_lossy(&u16s);
    }
    if name.is_empty() {
        return None;
    }
    let r_name = format!("$R{}", &p.file_name()?.to_string_lossy()[2..]);
    let r_path = dir.join(r_name);
    let base = name.rsplit('\\').next().unwrap_or(&name).to_string();
    Some(DeletedItem {
        orig_path: name,
        name: base,
        deleted_ts: ts,
        size,
        r_path: if r_path.exists() { Some(r_path) } else { None },
    })
}

#[derive(Clone, Debug, Default)]
pub struct MemHits {
    pub clients: Vec<String>,
    pub strong: Vec<String>,
    pub weak: Vec<String>,
    pub bytes: u64,
    pub error: Option<String>,
}

/// Сканирует память Java-процесса на строки/классы чит-клиентов.
/// Видит клиент даже если его файл удалён или переименован.
pub fn scan_process_memory(pid: u32, budget_bytes: u64) -> MemHits {
    let mut hits = MemHits::default();
    let h = unsafe { win::OpenProcess(0x0410, 0, pid) };
    if h.is_null() || h == win::INVALID_HANDLE_VALUE {
        hits.error = Some("нет доступа к памяти (запустите игру от администратора или без античита)".into());
        return hits;
    }
    let mut addr = 0usize;
    let mut chunk = vec![0u8; 4 * 1024 * 1024];
    let mut set: HashSet<String> = HashSet::new();
    let mut reads = 0usize;
    const MAX_ADDR: usize = 0x0000_7FFF_FFFF_FFFF;
    while addr < MAX_ADDR && hits.bytes < budget_bytes {
        let mut mbi = win::MemoryBasicInformation::default();
        let q = unsafe {
            win::VirtualQueryEx(h, addr as *const c_void, &mut mbi, std::mem::size_of::<win::MemoryBasicInformation>())
        };
        if q == 0 {
            break;
        }
        let size = mbi.region_size;
        if size == 0 {
            break;
        }
        let committed = mbi.state == 0x1000;
        let noaccess = mbi.protect & 0x01 != 0 || mbi.protect & 0x100 != 0;
        let readable = matches!(mbi.protect & 0xFF, 0x02 | 0x04 | 0x20 | 0x40 | 0x80 | 0x08);
        if committed && !noaccess && readable {
            let mut off = 0usize;
            while off < size && hits.bytes < budget_bytes {
                let want = (size - off).min(chunk.len());
                let mut read = 0usize;
                let ok = unsafe {
                    win::ReadProcessMemory(
                        h,
                        (addr + off) as *const c_void,
                        chunk.as_mut_ptr() as *mut c_void,
                        want,
                        &mut read,
                    )
                };
                if ok != 0 && read > 0 {
                    hits.bytes += read as u64;
                    set.clear();
                    util::collect_tokens(&chunk[..read], &mut set);
                    for c in signatures::CLIENTS {
                        if c.tokens.iter().any(|t| set.contains(*t)) {
                            if !hits.clients.iter().any(|x| x == c.name) {
                                hits.clients.push(c.name.to_string());
                            }
                        }
                    }
                    let m = signatures::module_hits(&set);
                    for s in m.strong {
                        if !hits.strong.contains(&s) {
                            hits.strong.push(s);
                        }
                    }
                    for w in m.weak {
                        if !hits.weak.contains(&w) {
                            hits.weak.push(w);
                        }
                    }
                }
                off += want;
                reads += 1;
                if reads > 4000 {
                    break;
                }
            }
        }
        addr = addr.saturating_add(size);
        if reads > 4000 {
            break;
        }
    }
    unsafe { win::CloseHandle(h) };
    hits.clients.sort();
    hits.strong.sort();
    hits.weak.sort();
    hits
}
