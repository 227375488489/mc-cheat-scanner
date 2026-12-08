use crate::forensics;
use crate::jarscan;
use crate::model::{Finding, Msg, ScanOptions, Sev, Stats};
use crate::signatures;
use crate::util;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use walkdir::WalkDir;

const STAGES: usize = 9;

#[derive(Clone)]
struct Ctx {
    tx: std::sync::mpsc::Sender<Msg>,
    cancel: Arc<AtomicBool>,
    opts: ScanOptions,
    admin: bool,
}

impl Ctx {
    fn log(&self, s: impl Into<String>) {
        let _ = self.tx.send(Msg::Log(s.into()));
    }
    fn finding(&self, f: Finding) {
        let _ = self.tx.send(Msg::Finding(f));
    }
    fn stage(&self, i: usize, name: &str) {
        let _ = self.tx.send(Msg::Stage(name.to_string()));
        let _ = self.tx.send(Msg::Progress(i as f32 / STAGES as f32, name.to_string()));
    }
    fn prog(&self, frac: f32, text: impl Into<String>) {
        let _ = self.tx.send(Msg::Progress(frac.clamp(0.0, 1.0), text.into()));
    }
    fn stopped(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

pub fn run_scan(tx: std::sync::mpsc::Sender<Msg>, opts: ScanOptions, cancel: Arc<AtomicBool>) {
    let started = Instant::now();
    let ctx = Ctx { tx, cancel, opts: opts.clone(), admin: util::is_admin() };
    let mut stats = Stats::default();

    ctx.log(format!(
        "Сканер запущен. Права администратора: {}. Глубокий режим: {}. Окно удалённых файлов: {} мин.",
        if ctx.admin { "да" } else { "нет" },
        if opts.deep { "да" } else { "нет" },
        opts.window_min
    ));
    if !ctx.admin {
        ctx.log("Без прав администратора недоступны: журнал USN, Prefetch, память Java. Запустите от имени администратора для полной проверки.");
    }

    // --- 1. Установки Minecraft и задачи ---
    ctx.stage(0, "Поиск установок Minecraft, модов и настроек");
    let (mut mc_dirs, java_procs) = discover(ctx.clone(), opts.deep);
    mc_dirs.sort();
    mc_dirs.dedup();
    stats.roots = mc_dirs.len();
    ctx.log(format!("Найдено установок/папок Minecraft: {}", mc_dirs.len()));
    for d in &mc_dirs {
        ctx.log(format!("  вЂў {}", d.display()));
    }

    let mut jar_tasks: Vec<PathBuf> = Vec::new();
    let mut log_tasks: Vec<PathBuf> = Vec::new();
    let mut seen_jars: HashSet<String> = HashSet::new();

    for d in &mc_dirs {
        inspect_instance(&ctx, d, &mut jar_tasks, &mut log_tasks, &mut seen_jars, &mut stats);
        if ctx.stopped() {
            break;
        }
    }

    // --- 4 (часть): обычные файлы пользователя ---
    ctx.stage(3, "Проверка папок пользователя (Downloads, Desktop, Temp, AppData)");
    scan_artifacts(&ctx, &mut jar_tasks, &mut seen_jars, &mut stats);

    // --- 2. Анализ JAR ---
    ctx.stage(1, "Анализ JAR-файлов по содержимому");
    if jar_tasks.len() > 600 {
        jar_tasks.truncate(600);
        ctx.log("Слишком много JAR (600+), проанализированы первые 600.");
    }
    stats.jars = jar_tasks.len();
    let installed: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let done = Arc::new(AtomicUsize::new(0));
    let total = jar_tasks.len().max(1);
    let txs = Mutex::new(ctx.tx.clone());
    jar_tasks.par_iter().for_each(|p| {
        if ctx.stopped() {
            return;
        }
        let a = jarscan::analyze_jar(p);
        for f in &a.findings {
            let _ = txs.lock().unwrap().send(Msg::Finding(f.clone()));
        }
        if a.error.is_some() {
            let _ = txs.lock().unwrap().send(Msg::Log(format!("JAR: {} вЂ” {}", p.display(), a.error.clone().unwrap())));
        }
        if let Some(id) = &a.mod_id {
            installed.lock().unwrap().insert(util::normalize(id));
        }
        let n = done.fetch_add(1, Ordering::Relaxed) + 1;
        if n % 10 == 0 || n == total {
            let _ = txs
                .lock()
                .unwrap()
                .send(Msg::Progress(0.12 + 0.30 * (n as f32 / total as f32), format!("JAR: {}/{}", n, total)));
        }
    });
    let installed = installed.lock().unwrap().clone();

    // --- 3. Логи ---
    ctx.stage(2, "Чтение логов игры (в т.ч. удалённые моды)");
    log_tasks.sort();
    log_tasks.dedup();
    for (i, lp) in log_tasks.iter().enumerate() {
        if ctx.stopped() {
            break;
        }
        analyze_log(&ctx, lp, &installed);
        if i % 5 == 0 {
            ctx.prog(0.42 + 0.08 * (i as f32 / log_tasks.len().max(1) as f32), format!("Логи: {}/{}", i + 1, log_tasks.len()));
        }
    }

    // --- 5. Корзина ---
    ctx.stage(4, "Проверка корзины");
    let since = chrono::Local::now().timestamp() - opts.window_min.max(1) * 60;
    let items = forensics::recycle_bin_since(since);
    ctx.log(format!("В корзине удалено за период: {} объектов.", items.len()));
    check_recycle(&ctx, items, &mut stats);

    // --- 6. USN журнал ---
    ctx.stage(5, "Журнал USN: недавно удалённые и переименованные файлы");
    check_usn(&ctx, since, &mut stats);

    // --- 7. Процессы и память ---
    ctx.stage(6, "Проверка процессов и памяти Java");
    check_processes(&ctx, &java_procs, &mut stats);

    // --- 8. Prefetch / Recent ---
    ctx.stage(7, "Prefetch и недавние файлы");
    check_prefetch(&ctx, &mut stats);
    check_recent(&ctx);

    // --- 9. Реестр ---
    ctx.stage(8, "Автозапуск и установленные программы");
    check_registry(&ctx);

    stats.seconds = started.elapsed().as_secs_f32();
    ctx.log(format!(
        "Готово за {:.1} с. JAR: {}, файлов просмотрено: {}, папок: {}, ошибок доступа: {}.",
        stats.seconds, stats.jars, stats.files, stats.dirs, stats.errors
    ));
    let _ = ctx.tx.send(Msg::Progress(1.0, "Готово".into()));
    let _ = ctx.tx.send(Msg::Done(stats));
}

// ---------------------------------------------------------------- discovery

fn prune(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "windows"
            | "$recycle.bin"
            | "system volume information"
            | "node_modules"
            | ".git"
            | "winsxs"
            | "driverstore"
            | "windowsapps"
            | "packages"
            | "service worker"
            | "code cache"
            | "gpucache"
            | "cache"
            | "cache2"
            | "target"
            | "site-packages"
            | ".gradle"
            | ".rustup"
            | ".cargo"
    )
}

fn known_dirs() -> Vec<PathBuf> {
    let a = util::appdata();
    let l = util::localappdata();
    let h = util::home();
    let mut v = vec![
        a.join(".minecraft"),
        h.join(".minecraft"),
        a.join("PrismLauncher").join("instances"),
        a.join("MultiMC").join("instances"),
        a.join("com.modrinth.theseus").join("profiles"),
        a.join("ModrinthApp").join("profiles"),
        a.join("gdlauncher_next").join("instances"),
        a.join("ATLauncher").join("instances"),
        a.join(".technic").join("modpacks"),
        a.join(".feather"),
        a.join("Badlion Client"),
        h.join(".lunarclient"),
        h.join("curseforge").join("minecraft").join("Instances"),
        h.join("Documents").join("Curse").join("Minecraft").join("Instances"),
        h.join("Documents").join("MultiMC").join("instances"),
        l.join("Programs").join("PrismLauncher").join("instances"),
        a.join(".tlauncher"),
    ];
    v.retain(|p| p.exists());
    v
}

fn add_dir(out: &mut Vec<PathBuf>, p: &Path) {
    let s = p.to_string_lossy().to_string();
    if !out.iter().any(|x| x.to_string_lossy() == s) {
        out.push(p.to_path_buf());
    }
}

fn collect_from_base(base: &Path, out: &mut Vec<PathBuf>, depth: usize, budget: &mut usize) {
    if !base.exists() {
        return;
    }
    for e in WalkDir::new(base)
        .max_depth(depth)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !e.file_name().to_string_lossy().is_empty() && !prune(&e.file_name().to_string_lossy()))
        .flatten()
    {
        *budget = (*budget).saturating_sub(1);
        if *budget == 0 {
            return;
        }
        if !e.file_type().is_dir() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_ascii_lowercase();
        let p = e.path();
        if name == "mods" {
            if let Some(parent) = p.parent() {
                add_dir(out, parent);
            }
        } else if name == ".minecraft" || name == "minecraft" {
            add_dir(out, p);
        } else if name == "instances" || name == "profiles" || name == "modpacks" {
            let lower = p.to_string_lossy().to_ascii_lowercase();
            let launcher = [
                "minecraft", "prism", "multimc", "modrinth", "gdlauncher", "atlauncher",
                "technic", "curseforge", "feather", "lunar", "tlauncher",
            ]
            .iter()
            .any(|k| lower.contains(k));
            if launcher {
                if let Ok(rd) = std::fs::read_dir(p) {
                    for inst in rd.flatten() {
                        if inst.path().is_dir() {
                            add_dir(out, &inst.path());
                        }
                    }
                }
            }
        }
    }
}

fn discover(ctx: Ctx, deep: bool) -> (Vec<PathBuf>, Vec<(u32, String)>) {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for b in known_dirs() {
        add_dir(&mut dirs, &b);
        let mut budget = 60_000usize;
        collect_from_base(&b, &mut dirs, 5, &mut budget);
    }

    let mut budget = 120_000usize;
    for base in [util::home(), util::appdata(), util::localappdata()] {
        collect_from_base(&base, &mut dirs, 4, &mut budget);
    }

    if deep {
        ctx.log("Глубокий режим: поиск .minecraft/mods на всех дисках (может занять несколько минут).");
        for d in util::fixed_drives() {
            let root = PathBuf::from(format!("{}:\\", d));
            let mut budget = 250_000usize;
            collect_from_base(&root, &mut dirs, 5, &mut budget);
            if ctx.stopped() {
                break;
            }
        }
    }

    // Папки gameDir из запущенных Java-процессов.
    let java_procs = quick_processes(&ctx);
    for (cmd) in java_procs.iter().map(|(_, c)| c) {
        if let Some(gd) = extract_gamedir(cmd) {
            let p = PathBuf::from(gd);
            if p.exists() {
                add_dir(&mut dirs, &p);
            }
        }
    }

    (dirs, java_procs)
}

fn extract_gamedir(cmd: &str) -> Option<String> {
    let lower = cmd.to_ascii_lowercase();
    for key in ["--gamedir ", "-dgameDir=", "--game-dir "] {
        if let Some(pos) = lower.find(&key.to_ascii_lowercase()) {
            let rest = &cmd[pos + key.len()..];
            let val = if let Some(stripped) = rest.trim_start().strip_prefix('"') {
                stripped.split('"').next().unwrap_or("")
            } else {
                rest.split_whitespace().next().unwrap_or("")
            };
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn quick_processes(ctx: &Ctx) -> Vec<(u32, String)> {
    let mut sys = match sysinfo::System::new_all() {
        Ok(s) => s,
        Err(e) => {
            ctx.log(format!("Не удалось получить список процессов: {}", e));
            return Vec::new();
        }
    };
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    let mut out = Vec::new();
    for (pid, p) in sys.processes() {
        let name = p.name().to_string_lossy().to_ascii_lowercase();
        if name.contains("java") {
            let cmd: Vec<String> = p.cmd().iter().map(|s| s.to_string_lossy().to_string()).collect();
            out.push((pid.as_u32(), cmd.join(" ")));
        }
    }
    if !out.is_empty() {
        ctx.log(format!("Запущено Java-процессов: {}", out.len()));
    }
    out
}

// ---------------------------------------------------------------- instance

fn inspect_instance(
    ctx: &Ctx,
    dir: &Path,
    jar_tasks: &mut Vec<PathBuf>,
    log_tasks: &mut Vec<PathBuf>,
    seen_jars: &mut HashSet<String>,
    stats: &mut Stats,
) {
    let mods = dir.join("mods");
    if mods.is_dir() {
        if let Ok(rd) = std::fs::read_dir(&mods) {
            for f in rd.flatten() {
                let p = f.path();
                let name = f.file_name().to_string_lossy().to_string();
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".jar") {
                    let key = util::normalize(&p.to_string_lossy());
                    if seen_jars.insert(key) {
                        jar_tasks.push(p);
                    }
                } else if lower.ends_with(".dll") || lower.ends_with(".exe") {
                    let sev = if signatures::is_suspicious_filename(&name).is_some() { Sev::High } else { Sev::Medium };
                    ctx.finding(Finding::new(
                        sev,
                        "Моды",
                        format!("Исполняемый файл в папке mods: {}", name),
                        Some(p.to_string_lossy().to_string()),
                        "В mods должны быть только JAR-моды. EXE/DLL там появляются при внедрении или маскировке читов.",
                    ));
                }
            }
        }
    }

    // Папки настроек чит-клиентов
    let mut check_dirs = vec![dir.to_path_buf()];
    for sub in ["config", ".config", "settings"] {
        let p = dir.join(sub);
        if p.is_dir() {
            check_dirs.push(p);
        }
    }
    for base in check_dirs {
        if let Ok(rd) = std::fs::read_dir(&base) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if e.path().is_dir() {
                    if let Some(client) = signatures::config_dir_match(&name) {
                        ctx.finding(Finding::new(
                            Sev::High,
                            "Настройки",
                            format!("Папка настроек чит-клиента: {} ({})", client, name),
                            Some(e.path().to_string_lossy().to_string()),
                            "Такие папки создают чит-клиенты при первом запуске. Даже если сам клиент удалён, настройки остаются.",
                        ));
                    }
                } else if let Some(sig) = signatures::is_suspicious_filename(&name) {
                    if name.to_ascii_lowercase().ends_with(".json")
                        || name.to_ascii_lowercase().ends_with(".cfg")
                        || name.to_ascii_lowercase().ends_with(".txt")
                    {
                        ctx.finding(Finding::new(
                            Sev::Medium,
                            "Настройки",
                            format!("Файл настроек с именем чита: {}", name),
                            Some(e.path().to_string_lossy().to_string()),
                            format!("Совпадение с сигнатурой: {}.", sig),
                        ));
                    }
                }
            }
        }
    }

    // Версии
    let versions = dir.join("versions");
    if versions.is_dir() {
        if let Ok(rd) = std::fs::read_dir(&versions) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                let path = e.path();
                if let Some(c) = signatures::client_in_name(&name) {
                    ctx.finding(Finding::new(
                        Sev::High,
                        "Версии",
                        format!("Профиль версии с именем чит-клиента: {}", name),
                        Some(path.to_string_lossy().to_string()),
                        format!("Похоже на {}: {}.", c.name, c.note),
                    ));
                }
                let json = path.join(format!("{}.json", name));
                if let Some(txt) = util::read_limited(&json, 4 * 1024 * 1024) {
                    let t = String::from_utf8_lossy(&txt);
                    if t.to_ascii_lowercase().contains("-javaagent") {
                        if let Some(line) = t.lines().find(|l| l.to_ascii_lowercase().contains("-javaagent")) {
                            ctx.finding(Finding::new(
                                Sev::High,
                                "Версии",
                                "В профиле версии прописан -javaagent",
                                Some(json.to_string_lossy().to_string()),
                                format!("Фрагмент: {}", line.trim()),
                            ));
                        }
                    }
                    for c in signatures::clients_in_text(&t) {
                        ctx.finding(Finding::new(
                            Sev::High,
                            "Версии",
                            format!("В профиле версии упомянут {}: {}", c.name, json.display()),
                            Some(json.to_string_lossy().to_string()),
                            c.note,
                        ));
                    }
                }
            }
        }
    }

    // Ресурспаки X-Ray
    let rp = dir.join("resourcepacks");
    if rp.is_dir() {
        if let Ok(rd) = std::fs::read_dir(&rp) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                let ln = util::normalize(&n);
                if ln.contains("xray") || ln.contains("x-ray") || ln.contains("wallhack") || ln.contains("cheat") {
                    ctx.finding(Finding::new(
                        Sev::Medium,
                        "Ресурспаки",
                        format!("X-Ray/чит-ресурспак: {}", n),
                        Some(e.path().to_string_lossy().to_string()),
                        "Ресурспак может делать блоки прозрачными (X-Ray).",
                    ));
                }
            }
        }
    }
    let options = dir.join("options.txt");
    if let Some(txt) = util::read_limited(&options, 1024 * 1024) {
        let t = String::from_utf8_lossy(&txt);
        for line in t.lines() {
            if line.starts_with("resourcePacks:") {
                let ln = util::normalize(line);
                if ln.contains("xray") || ln.contains("x-ray") {
                    ctx.finding(Finding::new(
                        Sev::Medium,
                        "Ресурспаки",
                        "Включён X-Ray ресурспак",
                        Some(options.to_string_lossy().to_string()),
                        format!("Строка настроек: {}", line.trim()),
                    ));
                }
            }
        }
    }

    // Логи
    let logs = dir.join("logs");
    if logs.is_dir() {
        if let Ok(rd) = std::fs::read_dir(&logs) {
            let mut files: Vec<_> = rd
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    let n = p.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
                    n.ends_with(".log") || n.ends_with(".log.gz")
                })
                .collect();
            files.sort_by_key(|p| std::fs::metadata(p).and_then(|m| m.modified()).ok());
            files.reverse();
            for p in files.into_iter().take(25) {
                log_tasks.push(p);
            }
        }
    }

    // launcher_profiles.json: имена профилей
    let lp = dir.join("launcher_profiles.json");
    if let Some(data) = util::read_limited(&lp, 8 * 1024 * 1024) {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&data) {
            if let Some(profs) = v.get("profiles").and_then(|x| x.as_object()) {
                for (name, _) in profs {
                    if let Some(c) = signatures::client_in_name(name) {
                        ctx.finding(Finding::new(
                            Sev::High,
                            "Профили",
                            format!("Профиль лаунчера с именем чита: {}", name),
                            Some(lp.to_string_lossy().to_string()),
                            format!("Похоже на {}.", c.name),
                        ));
                    }
                }
            }
        }
    }

    stats.dirs += 1;
}

// ---------------------------------------------------------------- artifacts

fn artifact_roots() -> Vec<(PathBuf, usize)> {
    vec![
        (util::desktop(), 4),
        (util::home().join("Downloads"), 5),
        (util::temp_dir(), 4),
        (util::appdata(), 3),
        (util::localappdata(), 3),
        (util::home().join("Documents"), 3),
        (util::home().join("Videos"), 3),
    ]
}

fn scan_artifacts(ctx: &Ctx, jar_tasks: &mut Vec<PathBuf>, seen_jars: &mut HashSet<String>, stats: &mut Stats) {
    let mut budget = 220_000usize;
    for (root, depth) in artifact_roots() {
        if !root.exists() || ctx.stopped() {
            continue;
        }
        for e in WalkDir::new(&root)
            .max_depth(depth)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !prune(&e.file_name().to_string_lossy()))
            .flatten()
        {
            budget = budget.saturating_sub(1);
            if budget == 0 {
                ctx.log("Достигнут лимит просмотра файлов в пользовательских папках.");
                return;
            }
            let name = e.file_name().to_string_lossy().to_string();
            let p = e.path();
            let lower = name.to_ascii_lowercase();
            let is_dir = e.file_type().is_dir();

            if is_dir {
                if let Some(sig) = signatures::is_suspicious_filename(&name) {
                    ctx.finding(Finding::new(
                        Sev::Medium,
                        "Файлы",
                        format!("Папка с именем чита/инструмента: {}", name),
                        Some(p.to_string_lossy().to_string()),
                        format!("Совпадение: {}.", sig),
                    ));
                }
                continue;
            }
            stats.files += 1;

            if lower.ends_with(".jar") {
                let key = util::normalize(&p.to_string_lossy());
                if seen_jars.insert(key) {
                    jar_tasks.push(p.to_path_buf());
                }
                if let Some(c) = signatures::client_in_name(&name) {
                    ctx.finding(Finding::new(
                        Sev::High,
                        "Файлы",
                        format!("JAR чит-клиента вне папки mods: {}", name),
                        Some(p.to_string_lossy().to_string()),
                        format!("Похоже на {}. Файл будет проверен по содержимому.", c.name),
                    ));
                }
                continue;
            }

            if let Some(sig) = signatures::is_suspicious_filename(&name) {
                let sev = if lower.ends_with(".exe") || lower.ends_with(".dll") || lower.ends_with(".ahk") {
                    Sev::High
                } else {
                    Sev::Medium
                };
                ctx.finding(Finding::new(
                    sev,
                    "Файлы",
                    format!("Файл с подозрительным именем: {}", name),
                    Some(p.to_string_lossy().to_string()),
                    format!("Совпадение с сигнатурой: {}.", sig),
                ));
            }

            if lower.ends_with(".ahk") {
                if let Some(data) = util::read_limited(p, 2 * 1024 * 1024) {
                    let t = String::from_utf8_lossy(&data).to_ascii_lowercase();
                    let clicks = ["click", "send {", "mouse", "loop", "sleep"].iter().filter(|k| t.contains(**k)).count();
                    if clicks >= 3 {
                        ctx.finding(Finding::new(
                            Sev::Medium,
                            "Макросы",
                            format!("Скрипт AutoHotkey с автокликом: {}", name),
                            Some(p.to_string_lossy().to_string()),
                            "Скрипт содержит команды кликов/циклов. Может использоваться как автокликер.",
                        ));
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------- logs

fn analyze_log(ctx: &Ctx, path: &Path, installed: &HashSet<String>) {
    let raw = match util::read_limited(path, 64 * 1024 * 1024) {
        Some(r) => r,
        None => return,
    };
    let bytes = if path.to_string_lossy().to_ascii_lowercase().ends_with(".gz") {
        let mut d = flate2::read::GzDecoder::new(&raw[..]);
        let mut out = Vec::new();
        if d.take(32 * 1024 * 1024).read_to_end(&mut out).is_err() {
            return;
        }
        out
    } else {
        raw
    };
    let text = String::from_utf8_lossy(&bytes);
    let lower = text.to_ascii_lowercase();

    let clients = signatures::clients_in_text(&text);
    if !clients.is_empty() {
        let names: Vec<&str> = clients.iter().map(|c| c.name).collect();
        let mut ev = Vec::new();
        for c in &clients {
            for line in text.lines() {
                let ln = util::normalize(line);
                if c.tokens.iter().any(|t| t.len() >= 6 && ln.contains(t)) {
                    ev.push(line.trim().chars().take(300).collect::<String>());
                    break;
                }
            }
        }
        ctx.finding(
            Finding::new(
                Sev::High,
                "Логи",
                format!("В логе игры упоминается чит-клиент: {}", names.join(", ")),
                Some(path.to_string_lossy().to_string()),
                format!(
                    "Лог хранит историю запусков. Упоминание клиента означает, что он загружался в игру.\n{}",
                    ev.join("\n")
                ),
            )
            .at(std::fs::metadata(path).ok().and_then(|m| m.modified().ok()).map(|t| util::ts_str(t.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)))),
        );
    }

    // Блок "Loading N mods:" в логах Fabric.
    if let Some(pos) = lower.find("loading ") {
        let tail = &lower[pos..];
        if let Some(mpos) = tail.find("mods:") {
            let block_start = pos + mpos + 5;
            let block: String = text.chars().skip(block_start).take(30_000).collect();
            let mut ids: Vec<String> = Vec::new();
            for line in block.lines() {
                let l = line.trim();
                if l.starts_with("- ") {
                    let id = l[2..].split_whitespace().next().unwrap_or("").to_string();
                    if !id.is_empty() {
                        ids.push(id);
                    }
                } else if !l.is_empty() && !l.starts_with('[') && !l.starts_with('\t') {
                    break;
                }
            }
            let mut missing: Vec<String> = Vec::new();
            for id in &ids {
                let n = util::normalize(id);
                if !n.is_empty() && !installed.contains(&n) {
                    if signatures::client_for_token(&n).is_some() || signatures::is_suspicious_filename(id).is_some() {
                        missing.push(id.clone());
                    }
                }
            }
            if !missing.is_empty() {
                ctx.finding(Finding::new(
                    Sev::High,
                    "Логи",
                    format!("Мод загружался, но файла больше нет: {}", missing.join(", ")),
                    Some(path.to_string_lossy().to_string()),
                    "По логу игра запускалась с этим модом, сейчас JAR отсутствует. Это типичный след удалённого чит-мода.",
                ));
            }
        }
    }

    // Автокликеры/макросы в логах
    for tool in signatures::TOOLS {
        if tool.token.len() >= 6 && lower.contains(tool.token) {
            ctx.finding(Finding::new(
                Sev::Low,
                "Логи",
                format!("В логе упомянут {}", tool.name),
                Some(path.to_string_lossy().to_string()),
                tool.note,
            ));
        }
    }
}

// ---------------------------------------------------------------- recycle / usn

fn check_recycle(ctx: &Ctx, items: Vec<forensics::DeletedItem>, stats: &mut Stats) {
    let mut count = 0usize;
    for it in items {
        if ctx.stopped() || count >= 400 {
            break;
        }
        let sig = signatures::is_suspicious_filename(&it.name);
        let orig_l = util::normalize(&it.orig_path);
        let in_mc = orig_l.contains("minecraft") || orig_l.contains("mods") || orig_l.contains("versions");
        if sig.is_none() && !in_mc {
            continue;
        }
        count += 1;
        let its = util::ts_str(it.deleted_ts);
        let mut sev = if sig.is_some() { Sev::High } else { Sev::Medium };
        let mut extra = String::new();

        // Содержимое удалённого файла (в $R) — самый надёжный след.
        if let Some(rp) = &it.r_path {
            if let Ok(meta) = std::fs::metadata(rp) {
                if meta.len() <= 200 * 1024 * 1024 && meta.len() > 0 {
                    if let Some(data) = util::read_limited(rp, 200 * 1024 * 1024) {
                        let mut set = HashSet::new();
                        util::collect_tokens(&data, &mut set);
                        let mut cl: Vec<&str> = Vec::new();
                        for c in signatures::CLIENTS {
                            if c.tokens.iter().any(|t| set.contains(*t)) {
                                cl.push(c.name);
                            }
                        }
                        let h = signatures::module_hits(&set);
                        if !cl.is_empty() {
                            sev = Sev::Critical;
                            extra = format!("\nВ содержимом удалённого файла найден чит-клиент: {}.", cl.join(", "));
                        } else if h.strong.len() >= 3 {
                            sev = Sev::High;
                            extra = format!("\nВ содержимом найдены читерские модули: {}.", h.strong.join(", "));
                        }
                    }
                }
            }
        }

        ctx.finding(
            Finding::new(
                sev,
                "Удалённые файлы",
                format!(
                    "В корзине: {}{}",
                    it.name,
                    sig.as_ref().map(|s| format!(" (сигнатура: {})", s)).unwrap_or_default()
                ),
                Some(it.orig_path.clone()),
                format!(
                    "Удалён: {}. Исходный путь: {}. Размер: {}.{}",
                    its,
                    it.orig_path,
                    util::fmt_size(it.size),
                    extra
                ),
            )
            .at(Some(its)),
        );
        stats.files += 1;
    }
    if count > 0 {
        ctx.log(format!("Подозрительных объектов в корзине: {}.", count));
    }
}

fn check_usn(ctx: &Ctx, since: i64, stats: &mut Stats) {
    if !ctx.admin {
        ctx.log("USN: пропущено, нужны права администратора.");
        return;
    }
    let mut reported = 0usize;
    for drive in util::fixed_drives() {
        if ctx.stopped() || reported >= 120 {
            break;
        }
        match forensics::usn_recent(&drive, since, 4000) {
            Ok(events) => {
                ctx.log(format!("USN {}: событий в окне: {}.", drive, events.len()));
                for ev in events {
                    if ctx.stopped() || reported >= 120 {
                        break;
                    }
                    let parent = ev.parent.clone().unwrap_or_default();
                    let pl = util::normalize(&parent);
                    if pl.contains("recyclebin") || pl.contains("systemvolumeinformation") {
                        continue;
                    }
                    let sig = signatures::is_suspicious_filename(&ev.name);
                    let in_mc = pl.contains("minecraft") || pl.contains("curseforge") || pl.contains("modrinth") || pl.contains("prism") || pl.contains("multimc") || pl.contains("technic");
                    let in_mods = parent.to_ascii_lowercase().contains("mods");
                    if sig.is_none() && !in_mc {
                        continue;
                    }
                    let ts = util::ts_str(ev.ts);
                    let what = if ev.deleted { "удалён" } else { "переименован/создан" };
                    let mut sev = if sig.is_some() && ev.deleted { Sev::High } else { Sev::Medium };
                    let mut detail = format!(
                        "Файл {} ({}). Папка: {}.",
                        what,
                        if ev.deleted { "удаление" } else { "новое имя" },
                        if parent.is_empty() { "не определена" } else { parent.as_str() }
                    );
                    if in_mods && !ev.deleted {
                        detail.push_str(" Файл в папке mods менял имя — возможная маскировка под обычный мод.");
                    }
                    if in_mods && ev.deleted {
                        detail.push_str(" Недавно удалён из mods — возможно, чтобы скрыть чит.");
                    }
                    if sig.is_none() {
                        sev = Sev::Medium;
                    }
                    ctx.finding(
                        Finding::new(
                            sev,
                            "Удалённые файлы",
                            format!("USN [{}]: {} вЂ” {}", drive, ev.name, what),
                            if parent.is_empty() { None } else { Some(format!("{}\\{}", parent, ev.name)) },
                            detail,
                        )
                        .at(Some(ts)),
                    );
                    reported += 1;
                    stats.files += 1;
                }
            }
            Err(e) => ctx.log(format!("USN {}: {}.", drive, e)),
        }
    }
}

// ---------------------------------------------------------------- processes

fn check_processes(ctx: &Ctx, java_procs: &[(u32, String)], stats: &mut Stats) {
    let mut sys = match sysinfo::System::new_all() {
        Ok(s) => s,
        Err(e) => {
            ctx.log(format!("Не удалось получить список процессов: {}", e));
            return;
        }
    };
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    let own = std::process::id();

    for (pid, p) in sys.processes() {
        if pid.as_u32() == own {
            continue;
        }
        let name = p.name().to_string_lossy().to_string();
        let exe = p.exe().map(|e| e.to_string_lossy().to_string()).unwrap_or_default();
        if let Some(c) = signatures::client_in_name(&name).or_else(|| signatures::client_in_name(&exe)) {
            ctx.finding(Finding::new(
                Sev::High,
                "Процессы",
                format!("Запущен процесс чит-клиента: {} ({})", name, c.name),
                Some(exe.clone()),
                format!("{} сейчас работает в системе. PID {}.", c.note, pid.as_u32()),
            ));
        } else if let Some(t) = signatures::tool_in_name(&name).or_else(|| signatures::tool_in_name(&exe)) {
            let sev = match t.severity_hint {
                0 => Sev::High,
                1 => Sev::Medium,
                _ => Sev::Info,
            };
            ctx.finding(Finding::new(
                sev,
                "Процессы",
                format!("Запущен {}: {}", t.name, name),
                Some(exe.clone()),
                format!("{} PID {}.", t.note, pid.as_u32()),
            ));
        }
    }

    // Java-процессы: командная строка и javaagent (только сама игра)
    for (pid, cmd) in java_procs {
        if ctx.stopped() {
            break;
        }
        let cmd_l = cmd.to_ascii_lowercase();
        if !cmd_l.contains("minecraft") && !cmd_l.contains("lwjgl") {
            continue;
        }
        let clients = signatures::clients_in_text(cmd);
        if !clients.is_empty() {
            let names: Vec<&str> = clients.iter().map(|c| c.name).collect();
            ctx.finding(Finding::new(
                Sev::High,
                "Процессы",
                format!("Чит-клиент в аргументах Java: {}", names.join(", ")),
                None,
                format!("PID {}: {}", pid, cmd.chars().take(600).collect::<String>()),
            ));
        }
        let lower = cmd.to_ascii_lowercase();
        if let Some(pos) = lower.find("-javaagent:") {
            let rest = &cmd[pos + 11..];
            let path = rest.trim_start_matches('"').split('"').next().unwrap_or(rest).split_whitespace().next().unwrap_or("");
            if !path.is_empty() && Path::new(path).exists() {
                let a = jarscan::analyze_jar(Path::new(path));
                let mut f = Finding::new(
                    if a.clients.is_empty() { Sev::High } else { Sev::Critical },
                    "Процессы",
                    "Java-агент подключён к игре",
                    Some(path.to_string()),
                    format!(
                        "Игра запущена с -javaagent. Агент может менять поведение игры без мода в mods.\nКлиенты в агенте: {}.\nМодули: {}.",
                        if a.clients.is_empty() { "не найдены".to_string() } else { a.clients.join(", ") },
                        if a.strong.is_empty() { "не найдены".to_string() } else { a.strong.join(", ") }
                    ),
                );
                if a.clients.is_empty() && a.strong.is_empty() {
                    f.sev = Sev::Medium;
                    f.detail.push_str("\nСодержимое не похоже на чит, но javaagent сам по себе подозрителен для обычной игры.");
                }
                ctx.finding(f);
            } else {
                ctx.finding(Finding::new(
                    Sev::Medium,
                    "Процессы",
                    "Игра запущена с -javaagent",
                    None,
                    format!("PID {}: аргумент javaagent найден, файл не открылся. {}", pid, cmd.chars().take(400).collect::<String>()),
                ));
            }
        }
        if ctx.opts.memory_scan {
            let budget = 900 * 1024 * 1024u64;
            ctx.log(format!("Сканирование памяти Java PID {}...", pid));
            ctx.prog(0.72, format!("Память Java PID {}", pid));
            let hits = forensics::scan_process_memory(*pid, budget);
            stats.memory_scanned_mb += hits.bytes / 1024 / 1024;
            if let Some(e) = &hits.error {
                ctx.log(format!("Память PID {}: {}", pid, e));
            } else if !hits.clients.is_empty() {
                let hc = hits
                    .strong
                    .iter()
                    .filter(|m| signatures::HIGH_CONF_MODULES.contains(&m.as_str()))
                    .count();
                ctx.finding(Finding::new(
                    if hc >= 3 { Sev::Critical } else { Sev::High },
                    "Память",
                    format!("В памяти Java найден чит-клиент: {}", hits.clients.join(", ")),
                    None,
                    format!(
                        "PID {}. Прочитано {} МБ. Клиент загружен в игру прямо сейчас, даже если файл удалён или переименован.\nМодули в памяти: {}.",
                        pid,
                        hits.bytes / 1024 / 1024,
                        if hits.strong.is_empty() { "не найдены".to_string() } else { hits.strong.join(", ") }
                    ),
                ));
            } else if hits
                .strong
                .iter()
                .filter(|m| signatures::HIGH_CONF_MODULES.contains(&m.as_str()))
                .count()
                >= 4
            {
                ctx.finding(Finding::new(
                    Sev::Medium,
                    "Память",
                    "В памяти Java найдены названия читерских модулей",
                    None,
                    format!("PID {}. Модули: {}. Возможно, это обычный мод с похожими терминами.", pid, hits.strong.join(", ")),
                ));
            } else {
                ctx.log(format!("Память PID {}: следов клиентов не найдено ({} МБ).", pid, hits.bytes / 1024 / 1024));
            }
        }
    }
}

// ---------------------------------------------------------------- prefetch / recent

fn check_prefetch(ctx: &Ctx, stats: &mut Stats) {
    let dir = PathBuf::from("C:\\Windows\\Prefetch");
    let rd = match std::fs::read_dir(&dir) {
        Ok(r) => r,
        Err(_) => {
            ctx.log("Prefetch: нет доступа (нужен администратор).");
            return;
        }
    };
    let mut found = 0;
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.to_ascii_lowercase().ends_with(".pf") {
            continue;
        }
        let base = name.trim_end_matches(".pf");
        let exe_part = base.split('-').next().unwrap_or(base);
        if let Some(sig) = signatures::is_suspicious_filename(exe_part) {
            found += 1;
            stats.files += 1;
            ctx.finding(Finding::new(
                Sev::High,
                "Prefetch",
                format!("Windows помнит запуск: {}", exe_part),
                Some(e.path().to_string_lossy().to_string()),
                format!("Сигнатура: {}. Prefetch создаётся при каждом запуске программы, даже если файл потом удалён.", sig),
            ));
        }
    }
    if found > 0 {
        ctx.log(format!("Prefetch: подозрительных запусков: {}.", found));
    }
}

fn check_recent(ctx: &Ctx) {
    let dir = util::appdata().join("Microsoft").join("Windows").join("Recent");
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.to_ascii_lowercase().ends_with(".lnk") {
                continue;
            }
            if let Some(sig) = signatures::is_suspicious_filename(&name) {
                ctx.finding(Finding::new(
                    Sev::Medium,
                    "Недавние файлы",
                    format!("В недавних файлах Windows: {}", name),
                    Some(e.path().to_string_lossy().to_string()),
                    format!("Совпадение: {}. Ярлык остаётся после удаления файла.", sig),
                ));
            }
        }
    }
}

// ---------------------------------------------------------------- registry

#[cfg(windows)]
fn check_registry(ctx: &Ctx) {
    use winreg::enums::*;
    use winreg::RegKey;

    let run_paths: [(&str, &str); 4] = [
        (r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
        (r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
        (r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
        (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU"),
    ];
    for (path, hive) in run_paths {
        let root = if hive == "HKCU" { RegKey::predef(HKEY_CURRENT_USER) } else { RegKey::predef(HKEY_LOCAL_MACHINE) };
        if let Ok(key) = root.open_subkey_with_flags(path, KEY_READ) {
            for (name, val) in key.enum_values().flatten() {
                let text = format!("{} {:?}", name, val);
                if let Some(sig) = signatures::is_suspicious_filename(&text) {
                    ctx.finding(Finding::new(
                        Sev::High,
                        "Реестр",
                        format!("Автозапуск с именем чита: {}", name),
                        Some(format!("{}\\{}", if hive == "HKCU" { "HKEY_CURRENT_USER" } else { "HKEY_LOCAL_MACHINE" }, path)),
                        format!("Значение: {:?}. Совпадение: {}.", val, sig),
                    ));
                }
            }
        }
    }

    let uninstall: [(&str, &str); 3] = [
        (r"Software\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM"),
        (r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM"),
        (r"Software\Microsoft\Windows\CurrentVersion\Uninstall", "HKCU"),
    ];
    for (path, hive) in uninstall {
        let root = if hive == "HKCU" { RegKey::predef(HKEY_CURRENT_USER) } else { RegKey::predef(HKEY_LOCAL_MACHINE) };
        if let Ok(key) = root.open_subkey_with_flags(path, KEY_READ) {
            for sub in key.enum_keys().flatten().take(3000) {
                if let Ok(k) = key.open_subkey(&sub) {
                    let dn: String = k.get_value("DisplayName").unwrap_or_default();
                    if dn.is_empty() {
                        continue;
                    }
                    if let Some(sig) = signatures::is_suspicious_filename(&dn) {
                        ctx.finding(Finding::new(
                            Sev::Medium,
                            "Реестр",
                            format!("Установленная программа: {}", dn),
                            Some(format!("{}\\{}\\{}", hive, path, sub)),
                            format!("Совпадение с сигнатурой: {}.", sig),
                        ));
                    }
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn check_registry(_ctx: &Ctx) {}

