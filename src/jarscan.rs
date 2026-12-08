use crate::model::{Finding, Sev};
use crate::signatures::{self, CLIENTS};
use crate::util;
use std::collections::HashSet;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default)]
pub struct JarAnalysis {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: Option<String>,
    pub mod_id: Option<String>,
    pub mod_name: Option<String>,
    pub loader: Option<String>,
    pub entries: usize,
    pub classes: usize,
    pub obfuscation: f32,
    pub clients: Vec<String>,
    pub strong: Vec<String>,
    pub weak: Vec<String>,
    pub urls: Vec<String>,
    pub natives: Vec<String>,
    pub nested: usize,
    pub flags: Vec<String>,
    pub findings: Vec<Finding>,
    pub error: Option<String>,
}

const MAX_ENTRIES: usize = 40_000;
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

impl JarAnalysis {
    /// Сколько найдено однозначно читерских модулей (killaura, aimbot и т.п.).
    pub fn high_conf(&self) -> usize {
        self.strong
            .iter()
            .filter(|m| signatures::HIGH_CONF_MODULES.contains(&m.as_str()))
            .count()
    }
}
const MAX_ENTRY_BYTES: usize = 8 * 1024 * 1024;

fn text_entry(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".class")
        || n.ends_with(".json")
        || n.ends_with(".toml")
        || n.ends_with(".mf")
        || n.ends_with(".txt")
        || n.ends_with(".xml")
        || n.ends_with(".properties")
        || n.ends_with(".cfg")
        || n.ends_with(".yml")
        || n.ends_with(".yaml")
        || n.ends_with(".ini")
        || n.ends_with(".js")
        || n.ends_with(".mcmeta")
}

fn parse_fabric(bytes: &[u8]) -> (Option<String>, Option<String>) {
    let v: serde_json::Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(_) => return (None, None),
    };
    (
        v.get("id").and_then(|x| x.as_str()).map(|s| s.to_string()),
        v.get("name").and_then(|x| x.as_str()).map(|s| s.to_string()),
    )
}

fn quoted_after(line: &str, key: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let pos = lower.find(key)?;
    let rest = &line[pos + key.len()..];
    let rest = rest.trim_start_matches(|c: char| c == '=' || c.is_whitespace() || c == '"' || c == '\'');
    let end = rest.find(|c: char| c == '"' || c == '\'' || c == ',' || c.is_whitespace()).unwrap_or(rest.len());
    if end == 0 {
        None
    } else {
        Some(rest[..end].to_string())
    }
}

fn parse_forge(bytes: &[u8]) -> (Option<String>, Option<String>) {
    let text = String::from_utf8_lossy(bytes);
    let mut id = None;
    let mut name = None;
    for line in text.lines().take(400) {
        let l = line.trim();
        if id.is_none() && l.to_ascii_lowercase().starts_with("modid") {
            id = quoted_after(l, "modid");
        }
        if name.is_none() && (l.to_ascii_lowercase().starts_with("displayname") || l.to_ascii_lowercase().starts_with("name")) {
            name = quoted_after(l, "displayname").or_else(|| quoted_after(l, "name"));
        }
        if id.is_some() && name.is_some() {
            break;
        }
    }
    (id, name)
}

fn is_short_class(entry: &str) -> bool {
    let stem = entry.rsplit('/').next().unwrap_or(entry).trim_end_matches(".class");
    stem.chars().filter(|c| c.is_ascii_alphanumeric()).count() <= 2
}

/// Полный статический анализ JAR: содержимое, а не имя файла.
pub fn analyze_jar(path: &Path) -> JarAnalysis {
    let mut a = JarAnalysis {
        path: path.to_path_buf(),
        ..Default::default()
    };
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            a.error = Some(format!("нет доступа: {}", e));
            return a;
        }
    };
    a.size = meta.len();
    if a.size > 300 * 1024 * 1024 {
        a.error = Some("файл больше 300 МБ, пропущен".into());
        return a;
    }
    a.sha256 = util::sha256_file(path);

    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            a.error = Some(format!("не открывается: {}", e));
            return a;
        }
    };
    let mut zip = match zip::ZipArchive::new(file) {
        Ok(z) => z,
        Err(e) => {
            a.error = Some(format!("не JAR/ZIP: {}", e));
            return a;
        }
    };

    let mut tokens: HashSet<String> = HashSet::new();
    let mut urls: Vec<String> = Vec::new();
    let mut natives: Vec<String> = Vec::new();
    let mut flags: Vec<String> = Vec::new();
    let mut total = 0usize;
    let mut classes = 0usize;
    let mut short_classes = 0usize;
    let mut nested = 0usize;
    let mut fabric: Option<(Option<String>, Option<String>)> = None;
    let mut forge: Option<(Option<String>, Option<String>)> = None;
    let mut mods_toml = false;
    let mut manifest = String::new();
    let mut server_plugin = false;

    // Токены из имени файла тоже учитываем: переименованный jar не спрячет содержимое,
    // но имя помогает отличить известный клиент.
    {
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        util::collect_tokens(stem.as_bytes(), &mut tokens);
    }

    for i in 0..zip.len().min(MAX_ENTRIES) {
        let mut entry = match zip.by_index(i) {
            Ok(e) => e,
            Err(_) => continue,
        };
        if entry.is_dir() {
            continue;
        }
        a.entries += 1;
        let name = entry.name().map(|s| s.to_string()).unwrap_or_default();
        let lower = name.to_ascii_lowercase();
        util::collect_tokens(lower.as_bytes(), &mut tokens);

        if lower.ends_with(".class") {
            classes += 1;
            if is_short_class(&lower) {
                short_classes += 1;
            }
        }
        if lower == "plugin.yml" || lower == "paper-plugin.yml" || lower == "bungee.yml" {
            server_plugin = true;
        }
        if lower.ends_with(".dll") || lower.ends_with(".so") || lower.ends_with(".dylib") {
            natives.push(name.clone());
        }
        if lower.ends_with(".jar") && nested < 8 && entry.size() > 0 && entry.size() < 40 * 1024 * 1024 {
            let mut buf = Vec::with_capacity(entry.size() as usize);
            if entry.read_to_end(&mut buf).is_ok() {
                nested += 1;
                scan_nested(&buf, &mut tokens, &mut natives, &mut flags);
            }
            continue;
        }

        if lower == "fabric.mod.json" || lower == "quilt.mod.json" {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf).ok();
            fabric = Some(parse_fabric(&buf));
            util::collect_tokens(&buf, &mut tokens);
            continue;
        }
        if lower.ends_with("mods.toml") || lower == "meta-inf/neoforge.mods.toml" {
            mods_toml = true;
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf).ok();
            forge = Some(parse_forge(&buf));
            util::collect_tokens(&buf, &mut tokens);
            continue;
        }
        if lower == "meta-inf/manifest.mf" {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf).ok();
            manifest = String::from_utf8_lossy(&buf).to_string();
            util::collect_tokens(&buf, &mut tokens);
            continue;
        }
        if lower == "mcmod.info" {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf).ok();
            let (id, nm) = parse_fabric(&buf);
            if forge.is_none() {
                forge = Some((id, nm));
            }
            util::collect_tokens(&buf, &mut tokens);
            continue;
        }

        if text_entry(&lower) && total < MAX_TOTAL_BYTES {
            let mut buf = Vec::new();
            let want = entry.size().min(MAX_ENTRY_BYTES as u64) as usize;
            let mut limited = entry.take(MAX_ENTRY_BYTES as u64);
            if limited.read_to_end(&mut buf).is_ok() {
                total += buf.len();
                util::collect_tokens(&buf, &mut tokens);
                util::extract_urls(&buf, &mut urls);
                let _ = want;
            }
        }
    }

    a.entries = a.entries.max(zip.len());
    a.classes = classes;
    a.obfuscation = if classes >= 30 {
        short_classes as f32 / classes as f32
    } else {
        0.0
    };
    a.nested = nested;

    if let Some((id, name)) = fabric.as_ref() {
        a.loader = Some("Fabric".into());
        a.mod_id = id.clone();
        a.mod_name = name.clone();
    }
    if mods_toml || manifest.to_ascii_lowercase().contains("fml") {
        a.loader = Some("Forge/NeoForge".into());
        if let Some((id, name)) = forge.as_ref() {
            if a.mod_id.is_none() {
                a.mod_id = id.clone();
            }
            if a.mod_name.is_none() {
                a.mod_name = name.clone();
            }
        }
    }
    if a.loader.is_none() && !manifest.is_empty() {
        a.loader = Some("Java".into());
    }
    if a.mod_name.is_none() {
        for line in manifest.lines() {
            let l = line.to_ascii_lowercase();
            if l.starts_with("implementation-title:") || l.starts_with("name:") {
                if let Some((_, v)) = line.split_once(':') {
                    let v = v.trim();
                    if !v.is_empty() {
                        a.mod_name = Some(v.to_string());
                    }
                }
                break;
            }
        }
    }

    // Поиск клиентов. Одиночный токен в байткоде слишком слаб: в обычных библиотеках
    // встречаются одноимённые идентификаторы (например поле zeroDay в Kotlin stdlib).
    // Поэтому принимаем совпадение только если это имя файла / mod_id / название,
    // два разных токена клиента или один длинный токен (>= 8 символов).
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let mod_text = format!(
        "{} {}",
        a.mod_id.clone().unwrap_or_default(),
        a.mod_name.clone().unwrap_or_default()
    );
    let name_matched = signatures::client_in_name(stem);
    let mut matched_clients: Vec<&'static signatures::ClientSig> = Vec::new();
    for c in CLIENTS {
        let hits = c.tokens.iter().filter(|t| tokens.contains(**t)).count();
        let long_hit = c.tokens.iter().any(|t| t.len() >= 8 && tokens.contains(*t));
        let by_name = name_matched.map(|m| m.name == c.name).unwrap_or(false)
            || signatures::clients_in_text(&mod_text).iter().any(|n| n.name == c.name);
        if by_name || hits >= 2 || long_hit {
            matched_clients.push(c);
        }
    }
    if matched_clients.is_empty() {
        if let Some(c) = name_matched {
            matched_clients.push(c);
        }
    }
    a.clients = matched_clients.iter().map(|c| c.name.to_string()).collect();
    for c in &matched_clients {
        if tokens.iter().any(|t| c.tokens.contains(&t.as_str())) {
            flags.push(format!("в коде найдены сигнатуры {}", c.name));
        }
    }

    let hits = signatures::module_hits(&tokens);
    a.strong = hits.strong.clone();
    a.weak = hits.weak.clone();
    a.urls = urls.clone();
    a.natives = natives.clone();
    a.flags = flags.clone();

    if tokens.contains("java/lang/runtime") && tokens.contains("exec") {
        flags.push("вызов Runtime.exec (запуск процессов)".into());
    }
    if tokens.contains("base64") && (a.mod_id.is_none() || a.obfuscation > 0.35) {
        flags.push("Base64 (возможная зашифрованная нагрузка)".into());
    }
    if (tokens.contains("classloader") || tokens.contains("defineclass")) && a.mod_id.is_none() {
        flags.push("динамическая загрузка классов".into());
    }
    if tokens.contains("javaagent") {
        flags.push("упоминание javaagent".into());
    }
    if tokens.contains("jnativehook") || tokens.contains("jkeyboard") || tokens.contains("jmouse") {
        flags.push("глобальный перехват клавиатуры/мыши (JNativeHook)".into());
    }
    if a.mod_id.is_none() && natives.iter().any(|n| n.to_ascii_lowercase().ends_with(".dll")) {
        flags.push("нативная DLL внутри JAR".into());
    }
    if !urls.is_empty() {
        flags.push(format!("ссылки в коде: {}", urls.iter().take(3).cloned().collect::<Vec<_>>().join(", ")));
    }
    if a.obfuscation > 0.40 && a.mod_id.is_none() {
        flags.push(format!("сильная обфускация: {:.0}% коротких классов", a.obfuscation * 100.0));
    }
    a.flags = flags;

    let hash_note = a.sha256.clone().unwrap_or_else(|| "—".into());
    let path_str = Some(path.to_string_lossy().to_string());

    if !matched_clients.is_empty() {
        let names = a.clients.join(", ");
        let mut detail = String::new();
        for c in &matched_clients {
            detail.push_str(&format!("{}: {}.\n", c.name, c.note));
        }
        if !a.strong.is_empty() {
            detail.push_str(&format!("Модули читов в коде: {}.\n", a.strong.join(", ")));
        }
        if let Some(id) = &a.mod_id {
            detail.push_str(&format!("ID мода: {}.\n", id));
        }
        detail.push_str(&format!(
            "Размер: {}, классов: {}, записей: {}. SHA-256: {}",
            util::fmt_size(a.size),
            a.classes,
            a.entries,
            hash_note
        ));
        a.findings.push(Finding::new(
            Sev::Critical,
            "Моды",
            format!("Чит-клиент/чит-мод: {}", names),
            path_str.clone(),
            detail,
        ));
    } else if a.high_conf() >= 4 || (a.high_conf() >= 3 && a.strong.len() >= 8) {
        a.findings.push(Finding::new(
            Sev::High,
            "Моды",
            format!("JAR содержит набор читерских модулей ({})", a.strong.len()),
            path_str.clone(),
            format!(
                "Модули: {}.\nID мода: {}.\nРазмер: {}, классов: {}. SHA-256: {}\nЕсли это обычный мод — проверьте, откуда он скачан.",
                a.strong.join(", "),
                a.mod_id.clone().unwrap_or_else(|| "нет".into()),
                util::fmt_size(a.size),
                a.classes,
                hash_note
            ),
        ));
    } else if (a.high_conf() >= 3 && (a.strong.len() >= 4 || a.weak.len() >= 8))
        || a.strong.len() >= 10
    {
        a.findings.push(Finding::new(
            Sev::Medium,
            "Моды",
            "JAR содержит подозрительные названия модулей",
            path_str.clone(),
            format!(
                "Сильные сигнатуры: {}.\nСлабые: {}.\nID мода: {}.\nSHA-256: {}\nСамо по себе не доказывает чит: нужно смотреть весь список находок.",
                if a.strong.is_empty() { "нет".to_string() } else { a.strong.join(", ") },
                if a.weak.is_empty() { "нет".to_string() } else { a.weak.iter().take(12).cloned().collect::<Vec<_>>().join(", ") },
                a.mod_id.clone().unwrap_or_else(|| "нет".into()),
                hash_note
            ),
        ));
    }

    let exec_risk = tokens.contains("java/lang/runtime") && tokens.contains("exec") && a.mod_id.is_none();
    let input_hook =
        tokens.contains("jnativehook") || tokens.contains("jkeyboard") || tokens.contains("jmouse");
    let agent = tokens.contains("javaagent") && a.mod_id.is_none();
    if !server_plugin
        && (exec_risk || input_hook || agent)
    {
        a.findings.push(Finding::new(
            Sev::High,
            "Моды",
            "Подозрительный код в JAR (перехват ввода / запуск процессов)",
            path_str.clone(),
            format!("Признаки: {}.", a.flags.join("; ")),
        ));
    } else if !server_plugin && a.mod_id.is_none() && a.flags.iter().any(|f| f.contains("нативная DLL")) {
        a.findings.push(Finding::new(
            Sev::Medium,
            "Моды",
            "JAR содержит нативную библиотеку",
            path_str.clone(),
            format!("Файлы: {}.", natives.join(", ")),
        ));
    }

    a
}

fn scan_nested(buf: &[u8], tokens: &mut HashSet<String>, natives: &mut Vec<String>, flags: &mut Vec<String>) {
    let cursor = Cursor::new(buf);
    let mut zip = match zip::ZipArchive::new(cursor) {
        Ok(z) => z,
        Err(_) => {
            util::collect_tokens(buf, tokens);
            return;
        }
    };
    if !flags.iter().any(|f| f.contains("вложенный JAR")) {
        flags.push("вложенный JAR внутри JAR".into());
    }
    for i in 0..zip.len().min(4000) {
        let mut e = match zip.by_index(i) {
            Ok(e) => e,
            Err(_) => continue,
        };
        if e.is_dir() {
            continue;
        }
        let name = e.name().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        util::collect_tokens(name.as_bytes(), tokens);
        if name.ends_with(".dll") || name.ends_with(".so") {
            natives.push(e.name().map(|s| s.to_string()).unwrap_or_default());
            continue;
        }
        if text_entry(&name) {
            let mut b = Vec::new();
            if e.take(512 * 1024).read_to_end(&mut b).is_ok() {
                util::collect_tokens(&b, tokens);
            }
        }
    }
}
