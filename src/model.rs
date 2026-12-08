use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Sev {
    Critical = 0,
    High = 1,
    Medium = 2,
    Low = 3,
    Info = 4,
}

impl Sev {
    pub fn label(self) -> &'static str {
        match self {
            Sev::Critical => "КРИТИЧНО",
            Sev::High => "ВЫСОКИЙ",
            Sev::Medium => "СРЕДНИЙ",
            Sev::Low => "НИЗКИЙ",
            Sev::Info => "ИНФО",
        }
    }

    pub fn rgb(self) -> (u8, u8, u8) {
        match self {
            Sev::Critical => (235, 64, 52),
            Sev::High => (240, 136, 62),
            Sev::Medium => (233, 196, 75),
            Sev::Low => (110, 170, 235),
            Sev::Info => (140, 148, 160),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Sev::Critical => "critical",
            Sev::High => "high",
            Sev::Medium => "medium",
            Sev::Low => "low",
            Sev::Info => "info",
        }
    }
}

impl fmt::Display for Sev {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub sev: Sev,
    pub category: &'static str,
    pub title: String,
    pub path: Option<String>,
    pub detail: String,
    pub ts: Option<String>,
}

impl Finding {
    pub fn new(sev: Sev, category: &'static str, title: impl Into<String>, path: Option<String>, detail: impl Into<String>) -> Self {
        Self {
            sev,
            category,
            title: title.into(),
            path,
            detail: detail.into(),
            ts: None,
        }
    }

    pub fn at(mut self, ts: Option<String>) -> Self {
        self.ts = ts;
        self
    }
}

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub deep: bool,
    pub window_min: i64,
    pub memory_scan: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            deep: false,
            window_min: 60,
            memory_scan: true,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub files: usize,
    pub jars: usize,
    pub dirs: usize,
    pub seconds: f32,
    pub errors: usize,
    pub memory_scanned_mb: u64,
    pub roots: usize,
}

pub enum Msg {
    Stage(String),
    Progress(f32, String),
    Finding(Finding),
    Log(String),
    Done(Stats),
}

pub fn verdict(findings: &[Finding]) -> (Sev, &'static str, &'static str) {
    let worst = findings.iter().map(|f| f.sev).min().unwrap_or(Sev::Info);
    match worst {
        Sev::Critical => (Sev::Critical, "ЧИТЕР", "Найдены прямые следы чит-клиента или чит-мода."),
        Sev::High => (Sev::High, "ПОДОЗРИТЕЛЬНО", "Есть серьёзные признаки, нужна ручная проверка."),
        Sev::Medium => (Sev::Medium, "НИЗКИЙ РИСК", "Найдены слабые признаки, сами по себе не доказывают чит."),
        Sev::Low | Sev::Info => (Sev::Info, "ЧИСТО", "В проверенных местах следов не найдено."),
    }
}
