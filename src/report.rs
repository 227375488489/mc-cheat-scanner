use crate::model::{verdict, Finding, Sev, Stats};
use crate::util;
use std::io::Write;
use std::path::{Path, PathBuf};

fn counts(f: &[Finding]) -> (usize, usize, usize, usize, usize) {
    let c = |s: Sev| f.iter().filter(|x| x.sev == s).count();
    (c(Sev::Critical), c(Sev::High), c(Sev::Medium), c(Sev::Low), c(Sev::Info))
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => {}
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

pub fn write_report(dir: &Path, findings: &[Finding], stats: &Stats) -> std::io::Result<Vec<PathBuf>> {
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by(|a, b| a.sev.cmp(&b.sev).then(a.title.cmp(&b.title)).then(a.path.cmp(&b.path)));
    let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S").to_string();
    let (worst, title, _) = verdict(findings);
    let (c, h, m, l, i) = counts(findings);

    let mut txt = String::new();
    txt.push_str("MC CheatScanner — отчёт о проверке\n");
    txt.push_str(&format!("Дата: {}\n", util::now_str()));
    txt.push_str(&format!("Вердикт: {} ({})\n", title, worst.label()));
    txt.push_str(&format!("Находок: {} — критичных: {}, высоких: {}, средних: {}, низких: {}, инфо: {}\n", findings.len(), c, h, m, l, i));
    txt.push_str(&format!(
        "Проверено: установок Minecraft — {}, JAR — {}, файлов — {}, папок — {}, прочитано памяти Java — {} МБ, время {:.1} с.\n",
        stats.roots, stats.jars, stats.files, stats.dirs, stats.memory_scanned_mb, stats.seconds
    ));
    txt.push_str("Отчёт фиксирует следы. Решение о наказании принимает человек.\n");
    txt.push_str("================================================================\n\n");
    for f in &sorted {
        txt.push_str(&format!("[{}] ({}) {}\n", f.sev.label(), f.category, f.title));
        if let Some(p) = &f.path {
            txt.push_str(&format!("Путь: {}\n", p));
        }
        if let Some(t) = &f.ts {
            txt.push_str(&format!("Время: {}\n", t));
        }
        for line in f.detail.lines() {
            txt.push_str(&format!("  {}\n", line));
        }
        txt.push_str("\n");
    }
    if sorted.is_empty() {
        txt.push_str("Следов не найдено.\n");
    }

    let mut json = String::new();
    json.push_str("{\n");
    json.push_str(&format!("  \"tool\": \"MC CheatScanner\",\n  \"version\": \"{}\",\n", env!("CARGO_PKG_VERSION")));
    json.push_str(&format!("  \"date\": \"{}\",\n", util::now_str()));
    json.push_str(&format!("  \"verdict\": \"{}\",\n", esc(title)));
    json.push_str(&format!(
        "  \"stats\": {{\"roots\": {}, \"jars\": {}, \"files\": {}, \"dirs\": {}, \"memory_mb\": {}, \"seconds\": {:.2}}},\n",
        stats.roots, stats.jars, stats.files, stats.dirs, stats.memory_scanned_mb, stats.seconds
    ));
    json.push_str("  \"findings\": [\n");
    for (idx, f) in sorted.iter().enumerate() {
        json.push_str("    {\n");
        json.push_str(&format!("      \"severity\": \"{}\",\n", f.sev.as_str()));
        json.push_str(&format!("      \"category\": \"{}\",\n", esc(f.category)));
        json.push_str(&format!("      \"title\": \"{}\",\n", esc(&f.title)));
        json.push_str(&format!("      \"path\": {},\n", f.path.as_ref().map(|p| format!("\"{}\"", esc(p))).unwrap_or_else(|| "null".into())));
        json.push_str(&format!("      \"time\": {},\n", f.ts.as_ref().map(|t| format!("\"{}\"", esc(t))).unwrap_or_else(|| "null".into())));
        json.push_str(&format!("      \"detail\": \"{}\"\n", esc(&f.detail)));
        json.push_str(if idx + 1 == sorted.len() { "    }\n" } else { "    },\n" });
    }
    json.push_str("  ]\n}\n");

    std::fs::create_dir_all(dir).ok();
    let txt_path = dir.join(format!("CheatScan_{}.txt", stamp));
    let json_path = dir.join(format!("CheatScan_{}.json", stamp));
    let mut f = std::fs::File::create(&txt_path)?;
    f.write_all(txt.as_bytes())?;
    let mut j = std::fs::File::create(&json_path)?;
    j.write_all(json.as_bytes())?;
    Ok(vec![txt_path, json_path])
}
