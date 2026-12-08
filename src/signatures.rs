use crate::util::normalize;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub struct ClientSig {
    pub name: &'static str,
    /// Нормализованные токены (только a-z0-9), встречающиеся в пакетах, классах, именах файлов.
    pub tokens: &'static [&'static str],
    pub note: &'static str,
}

pub const CLIENTS: &[ClientSig] = &[
    ClientSig { name: "Wurst", tokens: &["wurstclient", "wurst"], note: "Открытый чит-клиент Wurst" },
    ClientSig { name: "Meteor", tokens: &["meteorclient", "meteordevelopment"], note: "Чит-клиент Meteor (Fabric)" },
    ClientSig { name: "LiquidBounce", tokens: &["liquidbounce", "ccbluex"], note: "Чит-клиент LiquidBounce" },
    ClientSig { name: "Impact", tokens: &["impactclient"], note: "Чит-клиент Impact" },
    ClientSig { name: "Aristois", tokens: &["aristois"], note: "Чит-клиент Aristois" },
    ClientSig { name: "Future", tokens: &["futureclient"], note: "Платный чит-клиент Future" },
    ClientSig { name: "RusherHack", tokens: &["rusherhack", "rusherh4x"], note: "Платный чит-клиент RusherHack" },
    ClientSig { name: "Sigma", tokens: &["sigmaclient", "sigmajeans", "sigma5"], note: "Чит-клиент Sigma" },
    ClientSig { name: "Flux", tokens: &["fluxclient"], note: "Платный чит-клиент Flux" },
    ClientSig { name: "Novoline", tokens: &["novoline", "novoclient"], note: "Чит-клиент Novoline" },
    ClientSig { name: "Astolfo", tokens: &["astolfo"], note: "Платный чит-клиент Astolfo" },
    ClientSig { name: "Rise", tokens: &["riseclient", "rise6"], note: "Платный чит-клиент Rise" },
    ClientSig { name: "Tenacity", tokens: &["tenacityclient"], note: "Чит-клиент Tenacity" },
    ClientSig { name: "Vape", tokens: &["vapeclient", "vapev4", "vapelite", "vapev2", "vapev3"], note: "Платный чит Vape (V4/Lite)" },
    ClientSig { name: "Phobos", tokens: &["phobos"], note: "Чит-клиент Phobos" },
    ClientSig { name: "BleachHack", tokens: &["bleachhack"], note: "Чит-клиент BleachHack" },
    ClientSig { name: "Huzuni", tokens: &["huzuni"], note: "Чит-клиент Huzuni" },
    ClientSig { name: "KamiBlue", tokens: &["kamiblue", "kamiblueclient"], note: "Чит-клиент Kami Blue" },
    ClientSig { name: "SalHack", tokens: &["salhack"], note: "Чит-клиент SalHack" },
    ClientSig { name: "ForgeHax", tokens: &["forgehax"], note: "Чит-клиент ForgeHax" },
    ClientSig { name: "Lambda", tokens: &["lambdaclient"], note: "Чит-клиент Lambda" },
    ClientSig { name: "Seppuku", tokens: &["seppukuclient"], note: "Чит-клиент Seppuku" },
    ClientSig { name: "Moon", tokens: &["moonclient", "moonx"], note: "Платный чит Moon" },
    ClientSig { name: "Remix", tokens: &["remixclient"], note: "Чит-клиент Remix" },
    ClientSig { name: "FDP", tokens: &["fdpclient"], note: "Чит-клиент FDP" },
    ClientSig { name: "ZeroDay", tokens: &["zerodayclient", "zerodayhack"], note: "Чит-клиент ZeroDay" },
    ClientSig { name: "Pulsive", tokens: &["pulsiveclient"], note: "Чит-клиент Pulsive" },
    ClientSig { name: "Azura", tokens: &["azuraclient"], note: "Чит-клиент Azura" },
    ClientSig { name: "Jigsaw", tokens: &["jigsawclient"], note: "Чит-клиент Jigsaw" },
    ClientSig { name: "Wolfram", tokens: &["wolframclient"], note: "Чит-клиент Wolfram" },
    ClientSig { name: "SkillClient", tokens: &["skillclient"], note: "Чит-клиент SkillClient" },
    ClientSig { name: "Drip", tokens: &["dripclient", "driplite"], note: "Платный чит Drip" },
    ClientSig { name: "Entropy", tokens: &["entropyclient"], note: "Чит-клиент Entropy" },
    ClientSig { name: "Slinky", tokens: &["slinkyclient"], note: "Платный чит Slinky" },
    ClientSig { name: "Lime", tokens: &["limeclient"], note: "Чит-клиент Lime" },
    ClientSig { name: "Orbit", tokens: &["orbitclient"], note: "Платный чит Orbit" },
    ClientSig { name: "NightX", tokens: &["nightxclient"], note: "Чит-клиент NightX" },
    ClientSig { name: "Raven", tokens: &["ravenclient"], note: "Чит-клиент Raven" },
    ClientSig { name: "Inertia", tokens: &["inertiaclient"], note: "Чит-клиент Inertia" },
    ClientSig { name: "Hylex", tokens: &["hylexclient"], note: "Чит-клиент Hylex" },
    ClientSig { name: "Dope", tokens: &["dopeclient"], note: "Чит-клиент Dope" },
    ClientSig { name: "Xulu", tokens: &["xuluclient"], note: "Чит-клиент Xulu" },
    ClientSig { name: "Pandora", tokens: &["pandoraclient"], note: "Чит-клиент Pandora" },
    ClientSig { name: "Krypton", tokens: &["kryptonclient"], note: "Чит-клиент Krypton" },
    ClientSig { name: "Doomsday", tokens: &["doomsdayclient"], note: "Чит-клиент Doomsday" },
    ClientSig { name: "Exhibition", tokens: &["exhibitionclient"], note: "Чит-клиент Exhibition" },
];

/// Сильные сигнатуры читерских модулей: сами по себе почти не встречаются в легитимных модах.
pub const STRONG_MODULES: &[&str] = &[
    "killaura", "killauraV2", "aimbot", "aimassist", "autoclicker", "autotrigger", "triggerbot",
    "antiknockback", "antikb", "nofall", "noweb", "xray", "wallhack", "scaffold", "fastplace",
    "noslow", "cheststealer", "autotool", "nuker", "nametags", "freecam", "autototem", "autoarmor",
    "antiaim", "backtrack", "fakelag", "disabler", "multiaura", "autoblock", "autocrystal",
    "crystalaura", "surround", "holesnap", "burrow", "longjump", "highjump", "antivoid",
    "autoheal", "autopot", "bedaura", "tower", "fastbreak", "instamine", "autosign",
    "autorespawn", "antihunger", "nofall damage", "reachhack", "hitboxexpand", "velocityhack",
];

/// Однозначные читерские модули: такие имена почти не встречаются в обычном коде.
/// Нужны, чтобы не поднимать тревогу из-за слов вроде tower/surround/backtrack.
pub const HIGH_CONF_MODULES: &[&str] = &[
    "killaura", "killauraV2", "aimbot", "aimassist", "autoclicker", "autotrigger",
    "triggerbot", "antiknockback", "antikb", "nofall", "noweb", "xray", "wallhack",
    "cheststealer", "autototem", "autoarmor", "antiaim", "multiaura", "autocrystal",
    "crystalaura", "holesnap", "longjump", "highjump", "antivoid", "autopot", "bedaura",
    "autosign", "autorespawn", "antihunger", "reachhack", "hitboxexpand", "velocityhack",
    "fakelag", "disabler", "freecam", "nofall damage",
];

/// Слабые сигнатуры: встречаются и в обычных модах, важны в совокупности.
pub const WEAK_MODULES: &[&str] = &[
    "reach", "velocity", "esp", "tracers", "chams", "phase", "blink", "jesus", "spider",
    "timer", "speed", "fly", "hitbox", "criticals", "regen", "noclip", "bhop", "bunnyhop",
    "sprint", "fastmine", "noswing", "nodamage", "godmode", "antifire", "fullbright",
    "storageesp", "nametag", "trajectories",
];

/// Имена папок настроек чит-клиентов (точное совпадение с именем папки).
pub const CONFIG_DIRS: &[&str] = &[
    "meteorclient", "wurst", "liquidbounce", "impactclient", "aristois", "futureclient",
    "rusherhack", "sigmaclient", "fluxclient", "novoline", "astolfo", "riseclient",
    "tenacityclient", "vape", "phobos", "bleachhack", "huzuni", "kamiblue", "salhack",
    "forgehax", "lambdaclient", "seppukuclient", "moonclient", "remixclient", "fdpclient",
    "zerodayclient", "pulsiveclient", "azuraclient", "jigsawclient", "wolframclient",
    "skillclient", "dripclient", "entropyclient", "slinkyclient", "limeclient", "orbitclient",
    "nightxclient", "ravenclient", "inertiaclient", "hylexclient", "dopeclient", "xuluclient",
    "pandoraclient", "kryptonclient", "doomsdayclient", "exhibitionclient",
];

/// Инструменты, которые сами по себе не чит в игре, но часто используются для читов/макросов.
pub struct ToolSig {
    pub name: &'static str,
    pub token: &'static str,
    pub severity_hint: u8, // 0 = критично/высоко, 1 = средне, 2 = инфо
    pub note: &'static str,
}

pub const TOOLS: &[ToolSig] = &[
    ToolSig { name: "AutoClicker", token: "autoclicker", severity_hint: 0, note: "Программа автокликера" },
    ToolSig { name: "AutoClicker", token: "autoclickerexe", severity_hint: 0, note: "Программа автокликера" },
    ToolSig { name: "X-Mouse Button Control", token: "xmousebuttoncontrol", severity_hint: 1, note: "Переназначение кнопок мыши, часто для макросов" },
    ToolSig { name: "TinyTask", token: "tinytask", severity_hint: 1, note: "Запись и повтор действий" },
    ToolSig { name: "Jitbit Macro Recorder", token: "jitbitmacro", severity_hint: 1, note: "Макро-рекордер" },
    ToolSig { name: "Macro Recorder", token: "macrorecorder", severity_hint: 1, note: "Макро-рекордер" },
    ToolSig { name: "Cheat Engine", token: "cheatengine", severity_hint: 0, note: "Редактор памяти, не относится к Minecraft" },
    ToolSig { name: "AutoHotkey", token: "autohotkey", severity_hint: 2, note: "Скриптовый макрос-инструмент" },
    ToolSig { name: "x64dbg", token: "x64dbg", severity_hint: 2, note: "Отладчик" },
    ToolSig { name: "IDA", token: "idapro", severity_hint: 2, note: "Дизассемблер" },
    ToolSig { name: "Process Hacker", token: "processhacker", severity_hint: 2, note: "Инструмент анализа процессов" },
];

static TOKEN_CLIENT: OnceLock<HashMap<&'static str, usize>> = OnceLock::new();

fn token_map() -> &'static HashMap<&'static str, usize> {
    TOKEN_CLIENT.get_or_init(|| {
        let mut m = HashMap::new();
        for (i, c) in CLIENTS.iter().enumerate() {
            for t in c.tokens {
                m.insert(*t, i);
            }
        }
        m
    })
}

pub fn client_for_token(tok: &str) -> Option<&'static ClientSig> {
    token_map().get(tok).map(|i| &CLIENTS[*i])
}

pub fn client_in_name(name: &str) -> Option<&'static ClientSig> {
    let n = normalize(name);
    if n.len() < 4 {
        return None;
    }
    for c in CLIENTS {
        for t in c.tokens {
            if t.len() >= 6 && n.contains(t) {
                return Some(c);
            }
        }
    }
    // короткие, но однозначные токены
    for c in CLIENTS {
        for t in c.tokens {
            if (t.len() >= 4 && n == *t) || ((*t == "wurst" || *t == "vape") && n.contains(t)) {
                return Some(c);
            }
        }
    }
    None
}

pub fn tool_in_name(name: &str) -> Option<&'static ToolSig> {
    let n = normalize(name);
    if n.len() < 5 {
        return None;
    }
    TOOLS.iter().find(|t| n.contains(t.token) || n == t.token)
}

pub fn config_dir_match(dir: &str) -> Option<&'static str> {
    let n = normalize(dir);
    if CONFIG_DIRS.contains(&n.as_str()) {
        // возвращаем человекочитаемое имя по совпадению
        for c in CLIENTS {
            for t in c.tokens {
                if *t == n {
                    return Some(c.name);
                }
            }
        }
        return Some("чит-клиент");
    }
    None
}

#[derive(Default)]
pub struct ModuleHits {
    pub strong: Vec<String>,
    pub weak: Vec<String>,
}

pub fn module_hits(tokens: &HashSet<String>) -> ModuleHits {
    let mut out = ModuleHits::default();
    for m in STRONG_MODULES {
        let key = normalize(m);
        if !key.is_empty() && tokens.contains(&key) {
            out.strong.push((*m).to_string());
        }
    }
    for m in WEAK_MODULES {
        let key = normalize(m);
        if !key.is_empty() && tokens.contains(&key) && !out.weak.contains(&(*m).to_string()) {
            out.weak.push((*m).to_string());
        }
    }
    out.strong.sort();
    out.strong.dedup();
    out.weak.sort();
    out.weak.dedup();
    out
}

/// Ищет упоминания клиентов/инструментов внутри произвольного текста (лог, командная строка).
pub fn clients_in_text(text: &str) -> Vec<&'static ClientSig> {
    let n = normalize(text);
    let mut out = Vec::new();
    for c in CLIENTS {
        for t in c.tokens {
            if t.len() >= 6 && n.contains(t) {
                if !out.iter().any(|x: &&ClientSig| x.name == c.name) {
                    out.push(c);
                }
                break;
            }
        }
    }
    out
}

pub fn is_suspicious_filename(name: &str) -> Option<String> {
    if let Some(c) = client_in_name(name) {
        return Some(c.name.to_string());
    }
    if let Some(t) = tool_in_name(name) {
        return Some(t.name.to_string());
    }
    // Проверяем только файлы, где название модуля что-то значит. Текстуры, звуки,
    // картинки и прочие ассеты часто называются scaffold.png, timer.ogg и т.п.
    if let Some(ext) = std::path::Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
    {
        const RELEVANT: &[&str] = &[
            "exe", "dll", "jar", "ahk", "bat", "cmd", "ps1", "py", "zip", "rar", "7z", "cfg",
            "json", "toml", "txt", "lua", "vbs", "scr", "msi", "js", "java", "class", "dat",
            "yml", "yaml", "xml", "properties", "mf", "log", "gz",
        ];
        if !RELEVANT.contains(&ext.as_str()) {
            return None;
        }
    }
    let n = normalize(name);
    for m in STRONG_MODULES {
        let key = normalize(m);
        if key.len() >= 6 && n.contains(&key) {
            return Some(m.to_string());
        }
    }
    None
}
