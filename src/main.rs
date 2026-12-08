#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]

mod forensics;
mod jarscan;
mod model;
mod report;
mod scan;
mod signatures;
mod util;
mod win;

use eframe::egui;
use model::{verdict, Finding, Msg, ScanOptions, Sev, Stats};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Instant;

const REPO_URL: &str = "https://github.com/227375488489/mc-cheat-scanner";

fn main() -> eframe::Result<()> {
    #[cfg(windows)]
    unsafe {
        win::SetConsoleOutputCP(65001);
    }
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return Ok(());
    }
    if let Some(pos) = args.iter().position(|a| a == "--jar") {
        if let Some(path) = args.get(pos + 1) {
            cli_jar(path);
            return Ok(());
        }
    }
    if args.iter().any(|a| a == "--cli") {
        cli_scan(&args);
        return Ok(());
    }

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 800.0])
            .with_min_inner_size([900.0, 600.0])
            .with_title("MC CheatScanner — проверка на читы Minecraft"),
        ..Default::default()
    };
    eframe::run_native(
        "MC CheatScanner",
        native_options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}

fn print_help() {
    println!("MC CheatScanner — сканер следов читов Minecraft Java (Windows)");
    println!();
    println!("Запуск без аргументов      — графическое окно");
    println!("  --cli [--deep] [--window N] [--no-memory]");
    println!("                             — проверка в консоли");
    println!("  --jar <путь к .jar>        — анализ одного JAR-файла");
    println!();
    println!("--window N — окно для удалённых файлов, минут (по умолчанию 60)");
    println!("--deep     — искать .minecraft и mods на всех дисках");
}

fn cli_jar(path: &str) {
    let p = std::path::Path::new(path);
    if !p.exists() {
        eprintln!("Файл не найден: {}", path);
        return;
    }
    let a = jarscan::analyze_jar(p);
    println!("JAR: {}", a.path.display());
    println!("Размер: {}, записей: {}, классов: {}", util::fmt_size(a.size), a.entries, a.classes);
    println!("SHA-256: {}", a.sha256.clone().unwrap_or_else(|| "вЂ”".into()));
    println!("Мод: {} (id: {})", a.mod_name.clone().unwrap_or_else(|| "—".into()), a.mod_id.clone().unwrap_or_else(|| "—".into()));
    println!("Загрузчик: {}", a.loader.clone().unwrap_or_else(|| "—".into()));
    println!("Обфускация: {:.0}% коротких классов", a.obfuscation * 100.0);
    if !a.clients.is_empty() {
        println!("ЧИТ-КЛИЕНТЫ: {}", a.clients.join(", "));
    }
    if !a.strong.is_empty() {
        println!("Сильные сигнатуры модулей: {}", a.strong.join(", "));
    }
    if !a.weak.is_empty() {
        println!("Слабые сигнатуры: {}", a.weak.iter().take(20).cloned().collect::<Vec<_>>().join(", "));
    }
    if !a.flags.is_empty() {
        println!("Признаки: {}", a.flags.join("; "));
    }
    if let Some(e) = &a.error {
        println!("Ошибка: {}", e);
    }
    println!();
    if a.findings.is_empty() {
        println!("Ничего критичного не найдено.");
    }
    for f in &a.findings {
        println!("[{}] {}", f.sev.label(), f.title);
        println!("{}", f.detail);
        println!();
    }
    let dir = std::env::temp_dir();
    let _ = report::write_report(&dir, &a.findings, &Stats::default());
}

fn cli_scan(args: &[String]) {
    let mut opts = ScanOptions::default();
    opts.deep = args.iter().any(|a| a == "--deep");
    opts.memory_scan = !args.iter().any(|a| a == "--no-memory");
    if let Some(pos) = args.iter().position(|a| a == "--window") {
        if let Some(v) = args.get(pos + 1).and_then(|s| s.parse::<i64>().ok()) {
            opts.window_min = v;
        }
    }
    println!(
        "Проверка: глубокий режим {}, окно удалённых файлов {} мин, память {}.",
        if opts.deep { "вкл" } else { "выкл" },
        opts.window_min,
        if opts.memory_scan { "вкл" } else { "выкл" }
    );
    let (tx, rx) = channel();
    let cancel = Arc::new(AtomicBool::new(false));
    std::thread::spawn(move || scan::run_scan(tx, opts, cancel));

    let mut findings: Vec<Finding> = Vec::new();
    let mut stats = Stats::default();
    let started = Instant::now();
    while let Ok(msg) = rx.recv() {
        match msg {
            Msg::Stage(s) => println!("\n== {} ==", s),
            Msg::Progress(_, _) => {}
            Msg::Log(l) => println!("  {}", l),
            Msg::Finding(f) => {
                println!("  [{}] ({}) {}", f.sev.label(), f.category, f.title);
                if let Some(p) = &f.path {
                    println!("      {}", p);
                }
                findings.push(f);
            }
            Msg::Done(s) => {
                stats = s;
                break;
            }
        }
    }
    findings.sort_by(|a, b| a.sev.cmp(&b.sev).then(a.title.cmp(&b.title)));
    findings.dedup_by(|a, b| a.title == b.title && a.path == b.path);
    let (_, title, _) = verdict(&findings);
    println!("\n================ РЕЗУЛЬТАТ ================");
    println!("Вердикт: {}", title);
    println!(
        "Находок: {} | JAR: {} | файлов: {} | папок: {} | память: {} МБ | {:.1} с",
        findings.len(), stats.jars, stats.files, stats.dirs, stats.memory_scanned_mb, started.elapsed().as_secs_f32()
    );
    for f in &findings {
        println!("[{}] ({}) {}", f.sev.label(), f.category, f.title);
        if let Some(p) = &f.path {
            println!("    {}", p);
        }
        for line in f.detail.lines() {
            println!("    {}", line);
        }
    }
    match report::write_report(&std::env::temp_dir(), &findings, &stats) {
        Ok(paths) => println!("\nОтчёт сохранён: {}", paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")),
        Err(e) => eprintln!("Не удалось сохранить отчёт: {}", e),
    }
}

// ------------------------------------------------------------------ GUI

#[derive(Default)]
struct App {
    findings: Vec<Finding>,
    logs: Vec<String>,
    stage: String,
    progress: f32,
    running: bool,
    done: bool,
    stats: Option<Stats>,
    rx: Option<Receiver<Msg>>,
    cancel: Arc<AtomicBool>,
    opts: ScanOptions,
    tab: usize,
    filter: i32,
    search: String,
    jar_path: String,
    jar_result: Option<jarscan::JarAnalysis>,
    jar_rx: Option<Receiver<jarscan::JarAnalysis>>,
    exported: Option<String>,
    admin: bool,
    started: Option<Instant>,
    show_about_methodology: bool,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = egui::Color32::from_rgb(20, 21, 25);
        visuals.window_fill = egui::Color32::from_rgb(26, 28, 33);
        visuals.faint_bg_color = egui::Color32::from_rgb(32, 34, 40);
        visuals.extreme_bg_color = egui::Color32::from_rgb(15, 16, 19);
        visuals.widgets.noninteractive.bg_fill = egui::Color32::from_rgb(30, 32, 38);
        visuals.hyperlink_color = egui::Color32::from_rgb(120, 180, 255);
        visuals.selection.bg_fill = egui::Color32::from_rgb(45, 90, 150);
        cc.egui_ctx.set_visuals(visuals);
        let mut style = (*cc.egui_ctx.style()).clone();
        style.text_styles.insert(egui::TextStyle::Body, egui::FontId::proportional(15.0));
        style.text_styles.insert(egui::TextStyle::Button, egui::FontId::proportional(15.0));
        style.text_styles.insert(egui::TextStyle::Heading, egui::FontId::proportional(22.0));
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        cc.egui_ctx.set_style(style);

        Self {
            cancel: Arc::new(AtomicBool::new(false)),
            opts: ScanOptions::default(),
            admin: util::is_admin(),
            tab: 0,
            ..Default::default()
        }
    }

    fn start(&mut self) {
        if self.running {
            return;
        }
        self.findings.clear();
        self.logs.clear();
        self.exported = None;
        self.stats = None;
        self.done = false;
        self.progress = 0.0;
        self.stage = "Запуск…".into();
        self.running = true;
        self.started = Some(Instant::now());
        self.cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = channel();
        self.rx = Some(rx);
        let opts = self.opts.clone();
        let cancel = self.cancel.clone();
        std::thread::spawn(move || scan::run_scan(tx, opts, cancel));
    }

    fn stop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.logs.push("Остановка по кнопке…".into());
    }

    fn check_jar(&mut self, path: PathBuf) {
        if self.jar_rx.is_some() {
            return;
        }
        self.jar_path = path.to_string_lossy().to_string();
        let (tx, rx) = channel();
        self.jar_rx = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(jarscan::analyze_jar(&path));
        });
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let mut msgs = Vec::new();
        if let Some(rx) = &self.rx {
            while let Ok(m) = rx.try_recv() {
                msgs.push(m);
            }
        }
        for m in msgs {
            match m {
                Msg::Stage(s) => self.stage = s,
                Msg::Progress(p, t) => {
                    self.progress = p;
                    if !t.is_empty() {
                        self.stage = t;
                    }
                }
                Msg::Finding(f) => self.findings.push(f),
                Msg::Log(l) => {
                    self.logs.push(l);
                    if self.logs.len() > 3000 {
                        self.logs.remove(0);
                    }
                }
                Msg::Done(s) => {
                    self.stats = Some(s);
                    self.running = false;
                    self.done = true;
                    self.stage = "Проверка завершена".into();
                    self.progress = 1.0;
                    self.rx = None;
                    self.findings.sort_by(|a, b| a.sev.cmp(&b.sev).then(a.title.cmp(&b.title)));
                    self.findings.dedup_by(|a, b| a.title == b.title && a.path == b.path);
                    if self.tab == 0 && !self.findings.is_empty() {
                        self.tab = 0;
                    }
                }
            }
        }
        let jar_res = self.jar_rx.as_ref().and_then(|rx| rx.try_recv().ok());
        if let Some(a) = jar_res {
            self.jar_result = Some(a);
            self.jar_rx = None;
        }
        if self.running {
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }
    }

    fn export(&mut self) {
        if self.findings.is_empty() && self.stats.is_none() {
            return;
        }
        let stats = self.stats.clone().unwrap_or_default();
        match report::write_report(&util::desktop(), &self.findings, &stats) {
            Ok(paths) => {
                let s = paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join("\n");
                self.exported = Some(s.clone());
                self.logs.push(format!("Отчёт сохранён:\n{}", s));
            }
            Err(e) => self.logs.push(format!("Не удалось сохранить отчёт: {}", e)),
        }
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("MC CheatScanner").size(26.0).strong().color(egui::Color32::from_rgb(235, 235, 240)));
            ui.label(egui::RichText::new(format!("v{}", env!("CARGO_PKG_VERSION"))).weak());
            ui.add_space(16.0);
            if self.running {
                if ui.add_sized([170.0, 36.0], egui::Button::new(egui::RichText::new("■  ОСТАНОВИТЬ").strong())).clicked() {
                    self.stop();
                }
            } else if ui
                .add_sized(
                    [200.0, 36.0],
                    egui::Button::new(egui::RichText::new("▶  НАЧАТЬ ПРОВЕРКУ").strong().size(16.0)),
                )
                .clicked()
            {
                self.start();
            }
            if self.done || !self.findings.is_empty() {
                if ui.add_sized([170.0, 36.0], egui::Button::new("💾 Сохранить отчёт")).clicked() {
                    self.export();
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    egui::RichText::new(if self.admin { "Права администратора: да" } else { "Права администратора: НЕТ" })
                        .small()
                        .color(if self.admin { egui::Color32::from_rgb(120, 200, 130) } else { egui::Color32::from_rgb(230, 160, 80) }),
                );
            });
        });

        if !self.admin {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Без админа недоступны журнал USN, Prefetch и память Java.").small().weak());
                if ui.small_button("Перезапустить от администратора").clicked() {
                    util::elevate();
                }
            });
        }

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut self.opts.deep, "Глубокое сканирование (все диски)");
            ui.separator();
            ui.label("Удалённые файлы за:");
            egui::ComboBox::from_id_salt("window")
                .selected_text(match self.opts.window_min {
                    0..=60 => "1 час",
                    61..=360 => "6 часов",
                    361..=1440 => "24 часа",
                    _ => "7 дней",
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.opts.window_min, 60, "1 час");
                    ui.selectable_value(&mut self.opts.window_min, 360, "6 часов");
                    ui.selectable_value(&mut self.opts.window_min, 1440, "24 часа");
                    ui.selectable_value(&mut self.opts.window_min, 10080, "7 дней");
                });
            ui.separator();
            ui.checkbox(&mut self.opts.memory_scan, "Сканировать память Java");
            if let Some(t) = self.started {
                if self.running {
                    ui.separator();
                    ui.label(egui::RichText::new(format!("{:.0} с", t.elapsed().as_secs_f32())).weak());
                }
            }
        });

        if self.running || self.done {
            ui.add_space(6.0);
            let pct = self.progress.clamp(0.0, 1.0);
            ui.add(
                egui::ProgressBar::new(pct)
                    .desired_width(ui.available_width())
                    .text(format!("{:.0}%  {}", pct * 100.0, self.stage)),
            );
        }
        ui.add_space(6.0);
    }

    fn verdict_banner(&self, ui: &mut egui::Ui) {
        if !self.done && self.findings.is_empty() {
            return;
        }
        let (sev, title, hint) = verdict(&self.findings);
        let (r, g, b) = sev.rgb();
        let color = egui::Color32::from_rgb(r, g, b);
        egui::Frame::new()
            .fill(egui::Color32::from_rgb(28, 30, 36))
            .inner_margin(egui::Margin::symmetric(14, 10))
            .corner_radius(egui::CornerRadius::same(8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(title).size(30.0).strong().color(color));
                    ui.add_space(10.0);
                    let c = |s: Sev| self.findings.iter().filter(|f| f.sev == s).count();
                    ui.label(
                        egui::RichText::new(format!(
                            "Критично: {}   Высоких: {}   Средних: {}   Всего: {}",
                            c(Sev::Critical),
                            c(Sev::High),
                            c(Sev::Medium),
                            self.findings.len()
                        ))
                        .color(egui::Color32::from_rgb(190, 194, 204)),
                    );
                });
                ui.label(egui::RichText::new(hint).weak());
                if let Some(s) = &self.stats {
                    ui.label(
                        egui::RichText::new(format!(
                            "Установок: {}  •  JAR: {}  •  Файлов: {}  •  Память Java: {} МБ  •  {:.1} с",
                            s.roots, s.jars, s.files, s.memory_scanned_mb, s.seconds
                        ))
                        .small()
                        .weak(),
                    );
                }
             });
        ui.add_space(6.0);
    }

    fn findings_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Фильтр:");
            egui::ComboBox::from_id_salt("sev")
                .selected_text(match self.filter {
                    1 => "Средние и выше",
                    2 => "Высокие и выше",
                    3 => "Только критичные",
                    _ => "Все",
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.filter, 0, "Все");
                    ui.selectable_value(&mut self.filter, 1, "Средние и выше");
                    ui.selectable_value(&mut self.filter, 2, "Высокие и выше");
                    ui.selectable_value(&mut self.filter, 3, "Только критичные");
                });
            ui.add_space(8.0);
            ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("Поиск по названию и пути").desired_width(280.0));
            ui.add_space(8.0);
            ui.label(egui::RichText::new(format!("Показано: {}", self.filtered().len())).weak());
        });
        ui.separator();

        if self.findings.is_empty() {
            ui.add_space(30.0);
            ui.vertical_centered(|ui| {
                if self.running {
                    ui.label(egui::RichText::new("Идёт проверка…").size(18.0));
                } else if self.done {
                    ui.label(egui::RichText::new("Следов читов не найдено").size(20.0).color(egui::Color32::from_rgb(120, 200, 130)));
                    ui.label(egui::RichText::new("Это не доказывает, что ПК чист: проверены только известные места и сигнатуры.").weak());
                } else {
                    ui.label(egui::RichText::new("Нажмите «Начать проверку»").size(18.0));
                    ui.label(egui::RichText::new("Сканер проверит .minecraft и другие лаунчеры, mods, логи, корзину, USN-журнал, процессы и память Java.").weak());
                }
            });
            return;
        }

        let list: Vec<Finding> = self.filtered();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for (i, f) in list.iter().enumerate() {
                let (r, g, b) = f.sev.rgb();
                let color = egui::Color32::from_rgb(r, g, b);
                let head = format!("{}  вЂў  {}  вЂ”  {}", f.sev.label(), f.category, f.title);
                egui::CollapsingHeader::new(egui::RichText::new(head).color(color).strong())
                    .id_salt((self.tab, i))
                    .show(ui, |ui| {
                        if let Some(p) = &f.path {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(egui::RichText::new(p).monospace().small());
                                if ui.small_button("Копировать").clicked() {
                                    ui.ctx().copy_text(p.clone());
                                }
                                if PathBuf::from(p).exists() && ui.small_button("Открыть папку").clicked() {
                                    let _ = std::process::Command::new("explorer").arg(format!("/select,{}", p)).spawn();
                                }
                            });
                        }
                        if let Some(t) = &f.ts {
                            ui.label(egui::RichText::new(format!("Время: {}", t)).small().weak());
                        }
                        ui.add_space(4.0);
                        for line in f.detail.lines() {
                            ui.label(line);
                        }
                    });
            }
        });
    }

    fn filtered(&self) -> Vec<Finding> {
        let min = match self.filter {
            1 => Some(Sev::Medium),
            2 => Some(Sev::High),
            3 => Some(Sev::Critical),
            _ => None,
        };
        let q = self.search.to_lowercase();
        self.findings
            .iter()
            .filter(|f| min.map(|m| f.sev <= m).unwrap_or(true))
            .filter(|f| {
                q.is_empty()
                    || f.title.to_lowercase().contains(&q)
                    || f.path.as_ref().map(|p| p.to_lowercase().contains(&q)).unwrap_or(false)
            })
            .cloned()
            .collect()
    }

    fn jar_tab(&mut self, ui: &mut egui::Ui) {
        ui.label(egui::RichText::new("Проверка отдельного JAR по содержимому").size(17.0).strong());
        ui.label(egui::RichText::new("Перетащите .jar в окно или вставьте путь. Анализируются классы, строки, пакеты, вложенные JAR, DLL, ссылки, обфускация.").weak());
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.jar_path).hint_text("C:\\...\\mods\\something.jar").desired_width(520.0));
            if ui.button("Проверить JAR").clicked() {
                let p = PathBuf::from(self.jar_path.trim());
                if p.is_file() {
                    self.check_jar(p);
                }
            }
            if self.jar_rx.is_some() {
                ui.spinner();
            }
        });
        if ui.button("Выбрать файл…").clicked() {
            if let Some(path) = rfd_pick() {
                self.check_jar(path);
            }
        }
        ui.add_space(8.0);
        if let Some(a) = &self.jar_result {
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new(format!("Мод: {}", a.mod_name.clone().unwrap_or_else(|| "—".into()))).strong());
                ui.label(egui::RichText::new(format!("id: {}", a.mod_id.clone().unwrap_or_else(|| "вЂ”".into()))).weak());
                ui.label(egui::RichText::new(format!("Загрузчик: {}", a.loader.clone().unwrap_or_else(|| "—".into()))).weak());
                ui.label(egui::RichText::new(format!("Размер: {}", util::fmt_size(a.size))).weak());
                ui.label(egui::RichText::new(format!("Классов: {}", a.classes)).weak());
            });
            ui.label(egui::RichText::new(format!("SHA-256: {}", a.sha256.clone().unwrap_or_else(|| "вЂ”".into()))).monospace().small());
            if let Some(e) = &a.error {
                ui.colored_label(egui::Color32::from_rgb(235, 160, 80), format!("Ошибка: {}", e));
            }
            if !a.clients.is_empty() {
                ui.colored_label(
                    egui::Color32::from_rgb(235, 64, 52),
                    format!("ЧИТ-КЛИЕНТ: {}", a.clients.join(", ")),
                );
            }
            if !a.strong.is_empty() {
                ui.colored_label(
                    egui::Color32::from_rgb(240, 136, 62),
                    format!("Модули читов: {}", a.strong.join(", ")),
                );
            }
            if !a.weak.is_empty() {
                ui.label(format!("Слабые сигнатуры: {}", a.weak.iter().take(25).cloned().collect::<Vec<_>>().join(", ")));
            }
            if a.obfuscation > 0.0 {
                ui.label(format!("Обфускация: {:.0}% коротких классов, вложенных JAR: {}", a.obfuscation * 100.0, a.nested));
            }
            if !a.flags.is_empty() {
                ui.label(egui::RichText::new(format!("Признаки: {}", a.flags.join("; "))).small());
            }
            if !a.urls.is_empty() {
                ui.label(egui::RichText::new(format!("Ссылки: {}", a.urls.join(", "))).small().weak());
            }
            ui.add_space(4.0);
            if a.findings.is_empty() {
                ui.colored_label(egui::Color32::from_rgb(120, 200, 130), "Критичных признаков не найдено.");
            }
            for f in &a.findings {
                let (r, g, b) = f.sev.rgb();
                ui.label(egui::RichText::new(format!("[{}] {}", f.sev.label(), f.title)).color(egui::Color32::from_rgb(r, g, b)).strong());
                for line in f.detail.lines() {
                    ui.label(line);
                }
            }
        }
    }

    fn log_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(format!("Строк журнала: {}", self.logs.len()));
            if ui.small_button("Очистить").clicked() {
                self.logs.clear();
            }
        });
        ui.separator();
        egui::ScrollArea::vertical().auto_shrink([false, false]).stick_to_bottom(true).show(ui, |ui| {
            for l in &self.logs {
                ui.label(egui::RichText::new(l).monospace().small());
            }
        });
    }

    fn about_tab(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.label(egui::RichText::new("Что проверяет сканер").size(18.0).strong());
            let items = [
                "Все установки Minecraft и лаунчеров: официальный, TLauncher, Prism, MultiMC, Modrinth, CurseForge, GDLauncher, ATLauncher, Technic, Lunar, Feather, Badlion.",
                "Папки mods и JAR по содержимому: пакеты и классы чит-клиентов, названия модулей (KillAura, Reach, XRay, Fly и т.д.), обфускация, вложенные JAR, DLL, Base64, Runtime.exec, динамическая загрузка классов, ссылки.",
                "Настройки и версии: папки конфигов чит-клиентов, профили версий, профили лаунчера, -javaagent.",
                "Логи игры: упоминания клиентов и моды, которые загружались, но были удалены (типичный след «самоудаления»).",
                "Корзина: удалённые файлы за выбранный период, включая чтение содержимого удалённого файла.",
                "Журнал USN NTFS: удаления и переименования файлов за период — видно, если чит переименовали или удалили перед проверкой.",
                "Процессы: запущенные клиенты, автокликеры, макро-инструменты, аргументы Java, javaagent-агенты.",
                "Память Java: строки и классы чит-клиентов прямо в запущенной игре — работает даже при удалённом или переименованном файле.",
                "Prefetch, Recent, реестр: следы запуска программ, автозапуск, установленные чит-клиенты.",
                "Файлы пользователя: Downloads, Desktop, Temp, AppData, X-Ray ресурспаки, AutoHotkey-скрипты.",
            ];
            for i in items {
                ui.label(format!("вЂў {}", i));
            }
            ui.add_space(10.0);
            ui.label(egui::RichText::new("Ограничения (честно)").size(16.0).strong());
            for i in [
                "Это не античит в реальном времени и не гарантия: сканер ищет известные следы и сигнатуры.",
                "Читы с полностью самописным кодом без известных строк, запущенные с другого ПК/флешки, могут не оставить следов.",
                "Без прав администратора недоступны USN-журнал, Prefetch и память Java.",
                "Находки — повод для ручной проверки, а не приговор. Ложные срабатывания возможны (например, обычный мод со словом Reach).",
                "Сканер только читает файлы и память, ничего не изменяет и не устанавливает.",
            ] {
                ui.label(format!("вЂў {}", i));
            }
            ui.add_space(10.0);
            ui.label(egui::RichText::new("База сигнатур").size(16.0).strong());
            ui.label(format!(
                "Клиентов: {}  •  сильных модулей: {}  •  слабых: {}  •  инструментов: {}. Обновляется вместе с программой.",
                signatures::CLIENTS.len(),
                signatures::STRONG_MODULES.len(),
                signatures::WEAK_MODULES.len(),
                signatures::TOOLS.len()
            ));
            ui.add_space(8.0);
            ui.label(egui::RichText::new("Консольный режим").size(16.0).strong());
            ui.label("CheatScanner.exe --cli --deep --window 1440 --no-memory  — проверка без окна и сохранение отчёта.");
            ui.label("CheatScanner.exe --jar <path>  — анализ одного JAR.");
            ui.add_space(8.0);
            ui.hyperlink_to("Исходный код на GitHub", REPO_URL);
            ui.label(egui::RichText::new("Отчёт не отправляется никуда: всё считается локально.").weak());
        });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let ctx = ctx.clone();
        self.poll(&ctx);

        // Drag & drop JAR
        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        if let Some(p) = dropped.into_iter().find(|p| p.to_string_lossy().to_ascii_lowercase().ends_with(".jar")) {
            self.tab = 1;
            self.check_jar(p);
        }

        egui::TopBottomPanel::top("header").show(&ctx, |ui| {
            self.header(ui);
        });

        egui::CentralPanel::default().show(&ctx, |ui| {
            self.verdict_banner(ui);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, 0, format!("Находки ({})", self.findings.len()));
                ui.selectable_value(&mut self.tab, 1, "Проверка JAR");
                ui.selectable_value(&mut self.tab, 2, format!("Журнал ({})", self.logs.len()));
                ui.selectable_value(&mut self.tab, 3, "О программе");
            });
            ui.separator();
            match self.tab {
                0 => self.findings_tab(ui),
                1 => self.jar_tab(ui),
                2 => self.log_tab(ui),
                _ => self.about_tab(ui),
            }
        });

        egui::TopBottomPanel::bottom("status").show(&ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(self.stage.clone()).small().weak());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(p) = &self.exported {
                        ui.label(egui::RichText::new(format!("Отчёт: {}", p.replace('\n', " | "))).small().weak());
                    }
                    ui.label(egui::RichText::new("Локально, без отправки данных").small().weak());
                });
            });
        });
    }
}

// Простой выбор файла без внешних крейтов: PowerShell OpenFileDialog.
fn rfd_pick() -> Option<PathBuf> {
    let script = r#"Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Filter = 'JAR files (*.jar)|*.jar|All files (*.*)|*.*'; if ($d.ShowDialog() -eq 'OK') { [Console]::Out.Write($d.FileName) }"#;
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-STA", "-Command", script])
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(PathBuf::from(s)) }
}

