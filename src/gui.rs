//! The window (egui). Everything heavy runs on a background thread, so the
//! window never freezes. The index can open in its own window with zoom.

use crate::crypto::Kdf;
use crate::index::{Dossier, Index, IndexFormat, KIND_LOOSE};
use crate::keys::{Creds, Shared};
use crate::ops::{self, EncryptOptions};
use crate::pack::{self, Depth, Job};
use crate::scratch::{self, TempCfg, TempMode};
use eframe::egui::{self, Color32, RichText, Sense};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};
use std::os::unix::fs::OpenOptionsExt;

#[path = "gui_extra.rs"]
mod extra;
use extra::{viewable, ViewKind, Viewer, VIEW_MAX};

// ------------------------------------------------------------------ colours

struct Pal {
    bg: Color32,
    panel: Color32,
    card: Color32,
    line: Color32,
    accent: Color32,
    on_accent: Color32,
    muted: Color32,
    warn: Color32,
    bad: Color32,
    good: Color32,
}

const DARK: Pal = Pal {
    bg: Color32::from_rgb(14, 16, 22),
    panel: Color32::from_rgb(20, 23, 31),
    card: Color32::from_rgb(28, 32, 42),
    line: Color32::from_rgb(44, 50, 64),
    accent: Color32::from_rgb(216, 190, 122),
    on_accent: Color32::from_rgb(24, 20, 10),
    muted: Color32::from_rgb(142, 148, 162),
    warn: Color32::from_rgb(234, 172, 92),
    bad: Color32::from_rgb(236, 108, 108),
    good: Color32::from_rgb(122, 202, 142),
};

const LIGHT: Pal = Pal {
    bg: Color32::from_rgb(244, 243, 239),
    panel: Color32::from_rgb(234, 232, 226),
    card: Color32::from_rgb(255, 255, 255),
    line: Color32::from_rgb(214, 210, 200),
    accent: Color32::from_rgb(146, 110, 28),
    on_accent: Color32::from_rgb(255, 255, 255),
    muted: Color32::from_rgb(98, 102, 112),
    warn: Color32::from_rgb(170, 104, 14),
    bad: Color32::from_rgb(186, 46, 46),
    good: Color32::from_rgb(34, 124, 66),
};

fn pal(ui: &egui::Ui) -> &'static Pal {
    if ui.visuals().dark_mode { &DARK } else { &LIGHT }
}

fn apply_theme(ctx: &egui::Context, dark: bool) {
    let p = if dark { &DARK } else { &LIGHT };
    let mut v = if dark { egui::Visuals::dark() } else { egui::Visuals::light() };
    v.panel_fill = p.bg;
    v.window_fill = p.panel;
    v.extreme_bg_color = if dark { Color32::from_rgb(10, 12, 16) } else { Color32::from_rgb(240, 238, 231) };
    v.faint_bg_color = if dark { Color32::from_rgb(24, 27, 36) } else { Color32::from_rgb(238, 236, 230) };
    v.selection.bg_fill = if dark { Color32::from_rgb(78, 66, 36) } else { Color32::from_rgb(240, 222, 170) };
    v.selection.stroke.color = p.accent;
    v.hyperlink_color = p.accent;
    v.window_rounding = 10.0.into();
    v.menu_rounding = 8.0.into();
    v.widgets.noninteractive.bg_stroke.color = p.line;
    for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
        w.rounding = 6.0.into();
    }
    ctx.set_visuals(v);
    let mut s = (*ctx.style()).clone();
    s.spacing.item_spacing = egui::vec2(8.0, 7.0);
    s.spacing.button_padding = egui::vec2(12.0, 6.0);
    s.spacing.interact_size.y = 26.0;
    use egui::{FontFamily, FontId, TextStyle};
    s.text_styles = [
        (TextStyle::Heading, FontId::new(21.0, FontFamily::Proportional)),
        (TextStyle::Body, FontId::new(14.5, FontFamily::Proportional)),
        (TextStyle::Button, FontId::new(14.5, FontFamily::Proportional)),
        (TextStyle::Small, FontId::new(12.0, FontFamily::Proportional)),
        (TextStyle::Monospace, FontId::new(13.5, FontFamily::Monospace)),
    ]
    .into();
    ctx.set_style(s);
}

fn icon() -> Option<egui::IconData> {
    let img = image::load_from_memory(include_bytes!("../assets/vault.png")).ok()?.to_rgba8();
    Some(egui::IconData { width: img.width(), height: img.height(), rgba: img.into_raw() })
}

pub fn run() -> anyhow::Result<()> {
    let mut vp = egui::ViewportBuilder::default()
        .with_inner_size([1120.0, 740.0])
        .with_min_inner_size([760.0, 520.0])
        .with_title("Vault")
        .with_app_id("vault");
    if let Some(i) = icon() {
        vp = vp.with_icon(Arc::new(i));
    }
    let opts = eframe::NativeOptions { viewport: vp, ..Default::default() };
    eframe::run_native("Vault", opts, Box::new(|cc| Box::new(App::new(cc)))).map_err(|e| anyhow::anyhow!("window: {e}"))
}

// ------------------------------------------------------------------ small widgets

fn hint(ui: &mut egui::Ui, t: impl Into<String>) {
    let c = pal(ui).muted;
    ui.label(RichText::new(t.into()).color(c).small());
}

fn title(ui: &mut egui::Ui, t: &str) {
    let c = pal(ui).accent;
    ui.label(RichText::new(t).heading().strong().color(c));
}

fn section(ui: &mut egui::Ui, t: &str) {
    ui.label(RichText::new(t).strong().size(ui.style().text_styles[&egui::TextStyle::Body].size * 1.08));
}

fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let p = pal(ui);
    egui::Frame::none()
        .fill(p.card)
        .stroke(egui::Stroke::new(1.0_f32, p.line))
        .rounding(10.0)
        .inner_margin(egui::Margin::same(14.0))
        .show(ui, |ui| {
            // Minus the 1 px stroke on each side, which egui does not subtract;
            // otherwise a scroll area grows a little every frame.
            ui.set_width((ui.available_width() - 2.0).max(0.0));
            add(ui)
        })
        .inner
}

fn badge(ui: &mut egui::Ui, t: &str, c: Color32) {
    egui::Frame::none()
        .fill(c.linear_multiply(0.16))
        .stroke(egui::Stroke::new(1.0_f32, c.linear_multiply(0.6)))
        .rounding(20.0)
        .inner_margin(egui::Margin::symmetric(7.0, 1.0))
        .show(ui, |ui| {
            ui.label(RichText::new(t).color(c).small());
        });
}

fn primary(ui: &mut egui::Ui, enabled: bool, t: &str) -> egui::Response {
    let p = pal(ui);
    let b = egui::Button::new(RichText::new(t).strong().color(if enabled { p.on_accent } else { p.muted }))
        .fill(if enabled { p.accent } else { p.card })
        .min_size(egui::vec2(0.0, 34.0));
    ui.add_enabled(enabled, b)
}

fn human(n: i64) -> String {
    let n = n as f64;
    if n < 1024.0 {
        format!("{n} B")
    } else if n < 1048576.0 {
        format!("{:.1} KB", n / 1024.0)
    } else if n < 1073741824.0 {
        format!("{:.1} MB", n / 1048576.0)
    } else {
        format!("{:.2} GB", n / 1073741824.0)
    }
}

fn initials(name: &str) -> String {
    name.split_whitespace().filter_map(|w| w.chars().find(|c| c.is_alphanumeric())).take(2).flat_map(char::to_uppercase).collect()
}

fn avatar(ui: &mut egui::Ui, tex: Option<egui::TextureId>, name: &str, size: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(size, size), Sense::click());
    let p = pal(ui);
    match tex {
        Some(t) => {
            egui::Image::new((t, rect.size())).rounding(size * 0.18).paint_at(ui, rect);
        }
        None => {
            ui.painter().rect_filled(rect, size * 0.18, p.accent.linear_multiply(0.18));
            ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, initials(name),
                              egui::FontId::proportional(size * 0.36), p.accent);
        }
    }
    resp
}

/// Rough strength of a new password: (bits, label, colour index 0..2).
fn strength(pw: &str) -> (u32, &'static str, u8) {
    if pw.is_empty() {
        return (0, "", 0);
    }
    let mut pool = 0u32;
    if pw.chars().any(|c| c.is_ascii_lowercase()) { pool += 26; }
    if pw.chars().any(|c| c.is_ascii_uppercase()) { pool += 26; }
    if pw.chars().any(|c| c.is_ascii_digit()) { pool += 10; }
    if pw.chars().any(|c| !c.is_ascii_alphanumeric()) { pool += 30; }
    let distinct = pw.chars().collect::<std::collections::HashSet<_>>().len() as f64;
    let len = (pw.chars().count() as f64).min(distinct * 2.0);
    let bits = (len * (pool.max(2) as f64).log2() * 0.8) as u32;
    match bits {
        0..=59 => (bits, "weak", 0),
        60..=89 => (bits, "good", 1),
        _ => (bits, "strong", 2),
    }
}

// ------------------------------------------------------------------ state

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Index,
    Encrypt,
    Restore,
    Maintenance,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    VaultDir,
    IndexFile,
    Source,
    Dest,
    AddToDossier,
    TempDir,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Vp {
    Main,
    Index,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Table,
    Cards,
}

/// Argon2id work factor for new files. The file records its own setting, so
/// any choice always opens again later.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyStrength {
    Lite,
    Standard,
    Paranoid,
}

impl KeyStrength {
    fn kdf(self) -> Kdf {
        match self {
            KeyStrength::Lite => Kdf::LITE,
            KeyStrength::Standard => Kdf::STANDARD,
            KeyStrength::Paranoid => Kdf::PARANOID,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            KeyStrength::Lite => "lite",
            KeyStrength::Standard => "standard",
            KeyStrength::Paranoid => "paranoid",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "lite" => Some(KeyStrength::Lite),
            "standard" => Some(KeyStrength::Standard),
            "paranoid" => Some(KeyStrength::Paranoid),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortCol {
    Name,
    Category,
    Files,
    Size,
    Updated,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum V1Choice {
    Auto,
    Standard,
    Paranoid,
}

impl V1Choice {
    fn order(self) -> Vec<Kdf> {
        match self {
            V1Choice::Auto => ops::v1_order(None),
            V1Choice::Standard => vec![Kdf::STANDARD],
            V1Choice::Paranoid => vec![Kdf::PARANOID],
        }
    }
}

struct Browser {
    target: Target,
    cwd: PathBuf,
    typed: String,
    entries: Vec<(String, bool)>,
    show_hidden: bool,
    error: Option<String>,
}

impl Browser {
    fn new(target: Target, start: &str) -> Browser {
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"));
        let mut cwd = PathBuf::from(start);
        if cwd.is_file() {
            cwd = cwd.parent().map(Path::to_path_buf).unwrap_or(home.clone());
        }
        if start.is_empty() || !cwd.is_dir() {
            cwd = home;
        }
        let typed = if target == Target::IndexFile {
            let p = Path::new(start);
            if p.is_file() { p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default() } else { "index.db".into() }
        } else {
            String::new()
        };
        let mut b = Browser { target, cwd, typed, entries: vec![], show_hidden: false, error: None };
        b.refresh();
        b
    }

    fn shows_files(&self) -> bool {
        matches!(self.target, Target::IndexFile | Target::AddToDossier)
    }

    fn refresh(&mut self) {
        self.entries.clear();
        self.error = None;
        match std::fs::read_dir(&self.cwd) {
            Ok(rd) => {
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().into_owned();
                    if !self.show_hidden && n.starts_with('.') {
                        continue;
                    }
                    let dir = e.path().is_dir();
                    if dir || self.shows_files() {
                        self.entries.push((n, dir));
                    }
                }
                self.entries.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.to_lowercase().cmp(&b.0.to_lowercase())));
            }
            Err(e) => self.error = Some(format!("Cannot open folder: {e}")),
        }
    }

    fn go(&mut self, p: PathBuf) {
        self.cwd = p;
        self.refresh();
    }
}

enum After {
    Nothing,
    Lock(String),
    Close,
}

#[derive(PartialEq, Eq)]
enum Kind {
    Open,
    Work,
    Save,
    Mirror,
}

struct Outcome {
    index: Option<Index>,
    result: Result<String, String>,
    contents: Option<(String, i64, Vec<(String, u64)>)>,
    /// Result of "check all files": true when every file passed.
    verified: Option<bool>,
    /// A file to show in the viewer.
    view: Option<(String, ViewKind, Zeroizing<Vec<u8>>)>,
    /// Passwords were changed: use these from now on.
    new_creds: Option<Shared>,
}

impl Outcome {
    fn new(index: Option<Index>, r: anyhow::Result<String>) -> Outcome {
        Outcome { index, result: r.map_err(|e| format!("{e:#}")), contents: None, verified: None, view: None, new_creds: None }
    }
}

enum Msg {
    Progress(usize, usize, String),
    Done(Outcome),
}

struct Task {
    kind: Kind,
    rx: Receiver<Msg>,
    cancel: Arc<AtomicBool>,
    done: usize,
    total: usize,
    text: String,
    after: After,
    vp: Vp,
    started: Instant,
}

#[derive(Default)]
struct Scan {
    files: Vec<PathBuf>,
    formats: HashMap<String, u8>,
}

enum PlanState {
    Idle,
    Loading(Receiver<Result<Vec<Job>, String>>, (String, Depth)),
    Ready((String, Depth), Result<Vec<Job>, String>),
}

pub struct App {
    // settings (saved, never passwords)
    vault_dir: String,
    index_path: String,
    dest: String,
    lock_minutes: u32,
    index_backups: usize,
    allow_external: bool,
    mirror_dir: String,
    mirror_auto: bool,
    mirror_due: bool,
    viewer: Option<Viewer>,
    opened: Vec<PathBuf>,
    rk: [Zeroizing<String>; 6],
    rk_confirm: bool,
    kit_t: u8,
    kit_n: u8,
    kit_lines: Option<Vec<Zeroizing<String>>>,
    recover_text: Zeroizing<String>,
    past: std::collections::HashSet<String>,
    only_past: bool,
    strength: KeyStrength,
    thumb_px: u32,
    temp: TempCfg,
    dark: bool,
    ui_scale: f32,
    zoom: f32,
    view: View,
    pop_out: bool,
    // unlock form
    pw1: Zeroizing<String>,
    pw2: Zeroizing<String>,
    pw3: Zeroizing<String>,
    pw1b: Zeroizing<String>,
    pw2b: Zeroizing<String>,
    pw3b: Zeroizing<String>,
    show_pw: bool,
    creating: bool,
    v1: V1Choice,
    show_advanced: bool,
    // session
    creds: Option<Shared>,
    pending_creds: Option<Shared>,
    index: Option<Index>,
    unlocked: bool,
    // data
    dossiers: Vec<Dossier>,
    categories: Vec<(Option<String>, i64)>,
    scan: Scan,
    scan_rx: Option<Receiver<Scan>>,
    data_gen: u64,
    filtered: Vec<usize>,
    filter_key: Option<(String, Option<Option<String>>, u64, SortCol, bool, bool)>,
    contents_cache: HashMap<String, Vec<(String, i64)>>,
    thumbs: HashMap<String, Option<egui::TextureHandle>>,
    // view state
    tab: Tab,
    index_window: bool,
    sel_cat: Option<Option<String>>,
    sel_dossier: Option<String>,
    search: String,
    sort: SortCol,
    sort_asc: bool,
    edit_for: Option<String>,
    edit_name: String,
    edit_cat: String,
    edit_labels: String,
    edit_note: String,
    move_filter: String,
    show_new: bool,
    new_name: String,
    new_cat: String,
    confirm_delete: Option<String>,
    delete_move_files: bool,
    add_for: Option<String>,
    // tabs
    source: String,
    depth: Depth,
    cat_override: String,
    labels: String,
    note: String,
    plan: PlanState,
    restore_scope: u8,
    confirm_convert: bool,
    db_size: Option<(usize, i64, i64)>,
    // misc
    browser: Option<(Browser, Vp)>,
    task: Option<Task>,
    status: Option<(u8, String)>,
    report: Option<(String, Vec<String>, Vp)>,
    last_activity: Instant,
    closing: bool,
    /// Set when the password fields' internal state must be removed from egui.
    wipe_ui: bool,
    /// "Check all files" passed in this session (needed before wiping old backups).
    verified_ok: bool,
    backups: Option<Vec<PathBuf>>,
    confirm_wipe: bool,
    /// Highest index save counter seen per index file (kept in settings,
    /// outside the vault folder): detects an older index put back.
    generations: HashMap<String, u64>,
    /// (seen before, found now) when the opened index is older than expected.
    rollback: Option<(u64, u64)>,
}

// status colour codes
const S_INFO: u8 = 0;
const S_GOOD: u8 = 1;
const S_WARN: u8 = 2;
const S_BAD: u8 = 3;

fn status_color(p: &Pal, c: u8) -> Color32 {
    match c {
        S_GOOD => p.good,
        S_WARN => p.warn,
        S_BAD => p.bad,
        _ => p.muted,
    }
}

/// Folder that holds the program itself (for an AppImage: the folder of the
/// .AppImage file, not the temporary mount).
fn program_dir() -> Option<PathBuf> {
    std::env::var_os("APPIMAGE").map(PathBuf::from).or_else(|| std::env::current_exe().ok())
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
}

const PORTABLE_FILE: &str = "vault-settings.txt";

/// Portable mode (for a live USB stick: Tails, Kali, any live system): when
/// `vault-settings.txt` sits next to the program, settings live there instead
/// of in the home folder, and paths inside that folder are stored relative to
/// it, so they still work when the stick is mounted somewhere else.
fn portable_base() -> Option<PathBuf> {
    program_dir().filter(|d| d.join(PORTABLE_FILE).is_file())
}

fn to_stored(path: &str) -> String {
    if let Some(b) = portable_base() {
        if let Ok(rel) = Path::new(path).strip_prefix(&b) {
            return format!("./{}", rel.display());
        }
    }
    path.to_string()
}

fn from_stored(v: &str) -> String {
    match (v.strip_prefix("./"), portable_base()) {
        (Some(rel), Some(b)) => b.join(rel).display().to_string(),
        _ => v.to_string(),
    }
}

fn settings_path(name: &str) -> Option<PathBuf> {
    if name == "settings.txt" {
        if let Some(b) = portable_base() {
            return Some(b.join(PORTABLE_FILE));
        }
    }
    let base = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("vault").join(name))
}

impl App {
    fn new(cc: &eframe::CreationContext) -> App {
        let mut a = App {
            vault_dir: String::new(),
            index_path: String::new(),
            dest: String::new(),
            lock_minutes: 10,
            index_backups: 3,
            allow_external: false,
            mirror_dir: String::new(),
            mirror_auto: false,
            mirror_due: false,
            viewer: None,
            opened: Vec::new(),
            rk: Default::default(),
            rk_confirm: false,
            kit_t: 2,
            kit_n: 3,
            kit_lines: None,
            recover_text: Default::default(),
            past: Default::default(),
            only_past: false,
            strength: KeyStrength::Lite,
            thumb_px: crate::thumbs::ThumbCfg::DEFAULT.px,
            temp: TempCfg::default(),
            dark: true,
            ui_scale: 1.0,
            zoom: 1.0,
            view: View::Table,
            pop_out: true,
            pw1: pw_buf(),
            pw2: pw_buf(),
            pw3: pw_buf(),
            pw1b: pw_buf(),
            pw2b: pw_buf(),
            pw3b: pw_buf(),
            show_pw: false,
            creating: false,
            v1: V1Choice::Auto,
            show_advanced: false,
            creds: None,
            pending_creds: None,
            index: None,
            unlocked: false,
            dossiers: vec![],
            categories: vec![],
            scan: Scan::default(),
            scan_rx: None,
            data_gen: 0,
            filtered: vec![],
            filter_key: None,
            contents_cache: HashMap::new(),
            thumbs: HashMap::new(),
            tab: Tab::Index,
            index_window: false,
            sel_cat: None,
            sel_dossier: None,
            search: String::new(),
            sort: SortCol::Category,
            sort_asc: true,
            edit_for: None,
            edit_name: String::new(),
            edit_cat: String::new(),
            edit_labels: String::new(),
            edit_note: String::new(),
            move_filter: String::new(),
            show_new: false,
            new_name: String::new(),
            new_cat: String::new(),
            confirm_delete: None,
            delete_move_files: false,
            add_for: None,
            source: String::new(),
            depth: Depth::CategoryPerson,
            cat_override: String::new(),
            labels: String::new(),
            note: String::new(),
            plan: PlanState::Idle,
            restore_scope: 0,
            confirm_convert: false,
            db_size: None,
            browser: None,
            task: None,
            status: None,
            report: None,
            last_activity: Instant::now(),
            closing: false,
            wipe_ui: false,
            verified_ok: false,
            backups: None,
            confirm_wipe: false,
            generations: HashMap::new(),
            rollback: None,
        };
        a.load_settings();
        apply_theme(&cc.egui_ctx, a.dark);
        cc.egui_ctx.options_mut(|o| o.zoom_with_keyboard = false);
        cc.egui_ctx.set_zoom_factor(a.ui_scale);
        let n = a.temp.cleanup_leftovers();
        if n > 0 {
            a.set_status(S_WARN, format!("Removed {n} leftover temporary file(s) from {} (from an earlier crash).", a.temp.dir.display()));
        }
        a
    }

    fn load_settings(&mut self) {
        // Current file name; fall back to the one used by 0.5.x.
        let text = settings_path("settings.txt").and_then(|p| std::fs::read_to_string(p).ok())
            .or_else(|| settings_path("instellingen.txt").and_then(|p| std::fs::read_to_string(p).ok()));
        let Some(t) = text else { return };
        for l in t.lines() {
            let Some((k, v)) = l.split_once('=') else { continue };
            match k {
                "vault_dir" | "kluismap" => self.vault_dir = from_stored(v),
                "index" => self.index_path = from_stored(v),
                "restore_dir" | "doelmap" => self.dest = from_stored(v),
                "lock_minutes" | "vergrendel_minuten" => self.lock_minutes = v.parse().unwrap_or(10).clamp(1, 120),
                "allow_external" => self.allow_external = v == "yes",
                "mirror_dir" => self.mirror_dir = from_stored(v),
                "mirror_auto" => self.mirror_auto = v == "yes",
                "index_backups" => {
                    self.index_backups = v.parse().unwrap_or(3).clamp(1, crate::index::MAX_BACKUPS);
                    crate::index::set_keep_backups(self.index_backups);
                }
                "strength" => {
                    if let Some(s) = KeyStrength::parse(v) {
                        self.strength = s;
                    }
                }
                // Legacy settings from before the Lite default: keep the old
                // effective choice (Standard 256 MiB, or Paranoid 1 GiB).
                "paranoid" => self.strength = if v == "yes" { KeyStrength::Paranoid } else { KeyStrength::Standard },
                "paranoide" => self.strength = if v == "ja" { KeyStrength::Paranoid } else { KeyStrength::Standard },
                "thumb_px" | "foto_px" => self.thumb_px = v.parse().unwrap_or(96).min(256),
                "temp_mode" => self.temp.mode = TempMode::parse(v),
                "temp_dir" if !v.is_empty() => self.temp.dir = PathBuf::from(from_stored(v)),
                "theme" => self.dark = v != "light",
                "ui_scale" => self.ui_scale = v.parse().unwrap_or(1.0f32).clamp(0.7, 2.0),
                "index_zoom" => self.zoom = v.parse().unwrap_or(1.0f32).clamp(0.6, 2.5),
                "index_view" => self.view = if v == "cards" { View::Cards } else { View::Table },
                "index_window" => self.pop_out = v != "no",
                k if k.starts_with("generation:") => {
                    if let Ok(n) = v.parse() {
                        self.generations.insert(from_stored(&k["generation:".len()..]), n);
                    }
                }
                _ => {}
            }
        }
    }

    fn save_settings(&self) {
        let Some(p) = settings_path("settings.txt") else { return };
        if let Some(d) = p.parent() {
            let _ = pack::mkdirs_private(d);
        }
        let t = format!(
            "vault_dir={}\nindex={}\nrestore_dir={}\nlock_minutes={}\nstrength={}\nthumb_px={}\ntemp_mode={}\ntemp_dir={}\n\
             theme={}\nui_scale={:.2}\nindex_zoom={:.2}\nindex_view={}\nindex_window={}\nindex_backups={}\n",
            to_stored(&self.vault_dir), to_stored(&self.index_path), to_stored(&self.dest), self.lock_minutes,
            self.strength.as_str(), self.thumb_px,
            self.temp.mode.as_str(), to_stored(&self.temp.dir.display().to_string()), if self.dark { "dark" } else { "light" }, self.ui_scale, self.zoom,
            if self.view == View::Cards { "cards" } else { "table" }, if self.pop_out { "yes" } else { "no" }, self.index_backups
        );
        let mut t = t;
        t.push_str(&format!("allow_external={}\nmirror_dir={}\nmirror_auto={}\n", if self.allow_external { "yes" } else { "no" },
                            to_stored(self.mirror_dir.trim()), if self.mirror_auto { "yes" } else { "no" }));
        for (k, n) in &self.generations {
            if !k.contains('\n') && !k.contains('=') {
                t.push_str(&format!("generation:{}={n}\n", to_stored(k)));
            }
        }
        let _ = crate::index::atomic_write(&p, t.as_bytes());
    }

    fn kdf(&self) -> Kdf {
        self.strength.kdf()
    }

    fn thumb_cfg(&self) -> crate::thumbs::ThumbCfg {
        crate::thumbs::ThumbCfg { px: self.thumb_px, quality: 70 }
    }

    fn busy(&self) -> bool {
        self.task.is_some()
    }

    fn set_status(&mut self, c: u8, s: impl Into<String>) {
        self.status = Some((c, s.into()));
    }

    fn dirty(&self) -> bool {
        self.index.as_ref().map(|i| i.dirty).unwrap_or(false)
    }

    fn mark_changed(&mut self) {
        if let Some(ix) = &self.index {
            self.dossiers = ix.dossiers().unwrap_or_default();
            self.categories = ix.categories().unwrap_or_default();
            self.past = ix.past_retention().unwrap_or_default();
        } else {
            self.dossiers.clear();
            self.categories.clear();
        }
        self.data_gen += 1;
        self.contents_cache.clear();
        self.thumbs.clear();
        self.db_size = None;
    }

    /// Reads the vault folder on a background thread.
    fn start_scan(&mut self) {
        let vd = PathBuf::from(&self.vault_dir);
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let files = ops::list_vaults(&vd).unwrap_or_default();
            let formats = files.iter().map(|p| (p.file_stem().unwrap().to_string_lossy().into_owned(), ops::file_format(p))).collect();
            let _ = tx.send(Scan { files, formats });
        });
        self.scan_rx = Some(rx);
    }

    fn reload(&mut self) {
        self.backups = None;
        self.mark_changed();
        self.start_scan();
    }

    /// The index file, if there is one.
    fn index_file(&self) -> Option<PathBuf> {
        let p = self.index_path.trim();
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
        ops::find_index(&PathBuf::from(&self.vault_dir))
    }

    fn orphans(&self) -> Vec<PathBuf> {
        let known = self.index.as_ref().and_then(|i| i.known_tokens().ok()).unwrap_or_default();
        self.scan.files.iter().filter(|p| !known.contains(&p.file_stem().unwrap().to_string_lossy().into_owned())).cloned().collect()
    }

    fn count_format(&self, f: u8) -> usize {
        self.scan.formats.values().filter(|&&v| v == f).count()
    }

    // ------------------------------------------------------------------ tasks

    fn spawn<F>(&mut self, kind: Kind, take_index: bool, vp: Vp, after: After, f: F)
    where
        F: FnOnce(Option<Index>, &AtomicBool, &mut dyn FnMut(usize, usize, &str)) -> Outcome + Send + 'static,
    {
        let (tx, rx) = channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let c2 = cancel.clone();
        let index = if take_index { self.index.take() } else { None };
        std::thread::spawn(move || {
            let tx2 = tx.clone();
            let mut prog = move |d: usize, t: usize, s: &str| {
                let _ = tx2.send(Msg::Progress(d, t, s.to_string()));
            };
            let out = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(index, &c2, &mut prog))) {
                Ok(r) => r,
                Err(_) => Outcome::new(None, Err(anyhow::anyhow!("internal error (panic); nothing was deleted"))),
            };
            let _ = tx.send(Msg::Done(out));
        });
        self.task = Some(Task { kind, rx, cancel, done: 0, total: 0, text: "Working…".into(), after, vp, started: Instant::now() });
    }

    fn poll(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.scan_rx {
            if let Ok(s) = rx.try_recv() {
                self.scan = s;
                self.scan_rx = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
        if let PlanState::Loading(rx, key) = &self.plan {
            if let Ok(r) = rx.try_recv() {
                self.plan = PlanState::Ready(key.clone(), r);
            } else {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
        let mut finished = None;
        if let Some(t) = &mut self.task {
            while let Ok(m) = t.rx.try_recv() {
                match m {
                    Msg::Progress(d, tot, s) => {
                        t.done = d;
                        t.total = tot;
                        t.text = s;
                    }
                    Msg::Done(o) => finished = Some(o),
                }
            }
            ctx.request_repaint_after(Duration::from_millis(80));
        }
        let Some(out) = finished else { return };
        let task = self.task.take().unwrap();
        if out.index.is_some() {
            self.index = out.index;
        }
        if let Some(ix) = &self.index {
            let key = std::fs::canonicalize(&self.index_path).unwrap_or_else(|_| PathBuf::from(&self.index_path)).to_string_lossy().into_owned();
            let now = ix.generation();
            let seen = self.generations.get(&key).copied().unwrap_or(0);
            if task.kind == Kind::Open && now < seen {
                self.rollback = Some((seen, now));
            } else if now > seen {
                self.generations.insert(key, now);
                self.save_settings();
            }
        }
        if let Some(v) = out.verified {
            self.verified_ok = v;
        }
        if let Some(c) = out.new_creds {
            self.creds = Some(c);
        }
        if let (Some((title, kind, data)), true) = (out.view, out.result.is_ok()) {
            self.close_viewer();
            self.viewer = Some(Viewer { title, kind, data, tex: None, text: None, err: None });
        }
        if matches!(task.kind, Kind::Work | Kind::Save) && out.result.is_ok() && self.mirror_auto && !self.mirror_dir.trim().is_empty() {
            self.mirror_due = true;
        }
        if let (Some((tok, fmt, c)), Some(ix)) = (out.contents, self.index.as_mut()) {
            let _ = ix.update_file_info(&tok, fmt, &c);
        }
        match (task.kind, out.result) {
            (Kind::Open, Ok(msg)) => {
                self.creds = self.pending_creds.take();
                self.unlocked = true;
                self.creating = false;
                for s in [&mut self.pw1, &mut self.pw2, &mut self.pw3, &mut self.pw1b, &mut self.pw2b, &mut self.pw3b] {
                    s.zeroize();
                }
                self.wipe_ui = true;
                self.verified_ok = false;
                self.save_settings();
                self.tab = Tab::Index;
                self.index_window = self.pop_out && self.index.is_some();
                self.reload();
                self.set_status(S_GOOD, msg);
            }
            (Kind::Open, Err(e)) => {
                self.pending_creds = None;
                self.set_status(S_BAD, e);
            }
            (_, Ok(msg)) => {
                self.reload();
                if msg.contains('\n') {
                    let mut l = msg.lines();
                    let head = l.next().unwrap_or_default().to_string();
                    let rest: Vec<String> = l.map(String::from).collect();
                    let bad = rest.iter().any(|l| l.starts_with("FAILED"));
                    self.report = Some((head.clone(), rest, task.vp));
                    self.set_status(if bad { S_WARN } else { S_GOOD }, head);
                } else {
                    self.set_status(S_GOOD, msg);
                }
                match task.after {
                    After::Lock(why) => self.do_lock(&why),
                    After::Close => {
                        self.do_lock("Closed.");
                        self.closing = true;
                        ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, egui::ViewportCommand::Close);
                    }
                    After::Nothing => {}
                }
            }
            (_, Err(e)) => {
                self.reload();
                match task.after {
                    // Never stay unlocked because saving failed: lock anyway.
                    // The vault files are safe; only the latest index edits are lost.
                    After::Lock(_) => {
                        self.do_lock("Locked.");
                        self.set_status(S_BAD, format!("Locked, but the index could NOT be saved, so its latest changes are lost: {e}"));
                    }
                    _ => self.set_status(S_BAD, e),
                }
            }
        }
    }

    fn creds(&self) -> Shared {
        self.creds.clone().expect("unlocked")
    }

    fn start_open(&mut self) {
        let creating = self.creating;
        // An index (database) file the user picked themselves. It may live
        // anywhere and can be opened on its own, without any .vault files.
        let explicit_index = !creating && !self.index_path.trim().is_empty();
        if creating && self.vault_dir.trim().is_empty() {
            return self.set_status(S_BAD, "Choose a vault folder first.");
        }
        if !creating && self.vault_dir.trim().is_empty() && !explicit_index {
            return self.set_status(S_BAD, "Choose a vault folder, a database file, or both.");
        }
        if explicit_index {
            let ip = PathBuf::from(self.index_path.trim());
            if !ops::regular_file(&ip) {
                return self.set_status(S_BAD, format!("The database file does not exist (or is not a normal file): {}", ip.display()));
            }
            if self.pw3.is_empty() {
                return self.set_status(S_BAD, "Password 3 is needed to open a database file.");
            }
            if self.vault_dir.trim().is_empty() {
                // Database on its own: new .vault files go next to it.
                if let Some(parent) = ip.parent().filter(|p| !p.as_os_str().is_empty()) {
                    self.vault_dir = parent.to_string_lossy().into_owned();
                } else {
                    self.vault_dir = ".".into();
                }
            }
        }
        let vd = PathBuf::from(self.vault_dir.trim());
        if !creating && !vd.is_dir() {
            return self.set_status(S_BAD, "The vault folder does not exist. Leave it empty to open only the database, \
                                            or choose 'Create new vault' to make one.");
        }
        if self.pw1.is_empty() || self.pw2.is_empty() {
            return self.set_status(S_BAD, "Password 1 and 2 are required.");
        }
        if self.index_path.trim().is_empty() {
            if let Some(p) = ops::find_index(&vd) {
                self.index_path = p.to_string_lossy().into_owned();
            }
        }
        let creds = Creds::new(self.pw1.as_bytes(), self.pw2.as_bytes(), self.pw3.as_bytes());
        if creating {
            if *self.pw1 != *self.pw1b || *self.pw2 != *self.pw2b || *self.pw3 != *self.pw3b {
                return self.set_status(S_BAD, "The repeated passwords do not match.");
            }
            if let Err(e) = ops::check_new_passwords(&creds.passwords(), true) {
                return self.set_status(S_BAD, format!("{e}"));
            }
            if self.index_path.trim().is_empty() {
                self.index_path = vd.join("index.db").to_string_lossy().into_owned();
            }
        }
        let idx = PathBuf::from(self.index_path.trim());
        let v1 = self.v1.order();
        let kdf = self.kdf();
        let temp = self.temp.clone();
        self.pending_creds = Some(creds.clone());
        self.set_status(S_INFO, "Opening…");
        self.spawn(Kind::Open, false, Vp::Main, After::Nothing, move |_, _, prog| {
            let r = (|| -> anyhow::Result<(Option<Index>, String)> {
                if creating {
                    pack::mkdirs_private(&vd)?;
                    if idx.exists() {
                        anyhow::bail!("there is already an index at {}; choose 'Open vault'", idx.display());
                    }
                    let mut ix = Index::create(&idx)?;
                    prog(0, 1, "Deriving keys (Argon2)…");
                    ix.save(&creds, kdf)?;
                    return Ok((Some(ix), "New vault created.".into()));
                }
                let parts = ops::cleanup_parts(&vd);
                // Check password 1 + 2 on existing files first, so a typo never ends up
                // in a new index. Any file that opens is enough: a file planted in the
                // folder cannot make correct passwords look wrong.
                prog(0, 1, "Checking password 1 and 2 (deriving keys)…");
                let probe = ops::probe_passwords(&vd, &creds, &v1)?;
                let _ = &temp;
                let mut tidy = if parts > 0 { format!(" Removed {parts} half-written file(s) from an earlier crash.") } else { String::new() };
                if probe.unreadable > 0 {
                    tidy.push_str(&format!(" Note: {} file(s) in the vault folder could not be opened with these passwords; \
                                            run 'Check all files' in Maintenance.", probe.unreadable));
                }
                if !explicit_index && (!creds.has_pw3() || !idx.is_file()) {
                    let note = if !creds.has_pw3() { "without index (restore only)" } else { "no index found; a new one is made when you first encrypt" };
                    let ix = if creds.has_pw3() { Some(Index::create(&idx)?) } else { None };
                    return Ok((ix, format!("Vault opened, {note}.{tidy}")));
                }
                prog(0, 1, "Opening database…");
                let mut ix = Index::open(&idx, &creds, &v1)?;
                let old = matches!(ix.loaded_format, IndexFormat::V1 | IndexFormat::V2);
                let mut msg = if probe.verified {
                    "Vault opened.".to_string()
                } else {
                    format!("Database opened. There are no .vault files in {} (yet).", vd.display())
                };
                if old {
                    // One-time conversion to the current format. The original stays as a backup.
                    prog(0, 1, "Converting the old database to the new format…");
                    let was_v1 = ix.loaded_format == IndexFormat::V1;
                    match ops::upgrade_index(&mut ix, &creds, kdf) {
                        Ok(up) => {
                            msg = up.message();
                            if was_v1 && !probe.verified {
                                msg.push_str(" Note: this old database only checks password 3. Password 1 and 2 could not be \
                                              checked because no old .vault files were found; if you made a typo in them, \
                                              lock, and open the backup file instead.");
                            }
                        }
                        Err(e) => {
                            msg = format!("Database opened, but converting it to the new format failed: {e:#}. \
                                           Nothing was changed on disk.");
                        }
                    }
                }
                Ok((Some(ix), format!("{msg}{tidy}")))
            })();
            match r {
                Ok((ix, m)) => Outcome { index: ix, result: Ok(m), contents: None, verified: None, view: None, new_creds: None },
                Err(e) => Outcome { index: None, result: Err(format!("{e:#}")), contents: None, verified: None, view: None, new_creds: None },
            }
        });
    }

    fn start_encrypt(&mut self) {
        let src = PathBuf::from(self.source.trim());
        let vd = PathBuf::from(&self.vault_dir);
        let creds = self.creds();
        let opt_labels: Vec<String> = self.labels.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        let note = self.note.clone();
        let cat = self.cat_override.trim().to_string();
        let depth = self.depth;
        let kdf = self.kdf();
        let thumbs = self.thumb_cfg();
        let temp = self.temp.clone();
        self.spawn(Kind::Work, true, Vp::Main, After::Nothing, move |mut ix, cancel, prog| {
            let opt = EncryptOptions { depth, kdf, category_override: if cat.is_empty() { None } else { Some(cat) }, labels: opt_labels,
                                       note, thumbs, temp, cancel: Some(cancel) };
            let r = ops::encrypt_tree(&src, &vd, ix.as_mut(), &creds, &opt, prog).map(|rep| {
                let mut lines = vec![if rep.failed.is_empty() {
                    format!("{} vault file(s) written and checked. The originals are untouched.", rep.written.len())
                } else {
                    format!("{} done, {} failed.", rep.written.len(), rep.failed.len())
                }];
                lines.extend(rep.failed.iter().map(|f| format!("FAILED: {f}")));
                lines.extend(rep.skipped.iter().map(|f| format!("Skipped: {f}")));
                lines.join("\n")
            });
            Outcome::new(ix, r)
        });
    }

    fn start_restore(&mut self, files: Vec<PathBuf>, vp: Vp) {
        let dest = PathBuf::from(self.dest.trim());
        if self.dest.trim().is_empty() {
            self.tab = Tab::Restore;
            return self.set_status(S_WARN, "Choose a restore folder first (Restore tab).");
        }
        if dest.starts_with(&self.vault_dir) {
            return self.set_status(S_BAD, "Do not restore into the vault folder itself; choose another folder.");
        }
        self.save_settings();
        if let Some(ix) = self.index.as_mut() {
            for f in &files {
                let tok = f.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                let name = self.dossiers.iter().find(|d| d.files.iter().any(|x| x.token == tok)).map(|d| d.name.clone()).unwrap_or_default();
                ix.log("restore", &name, &format!("{tok}.vault to {}", dest.display()));
            }
        }
        let creds = self.creds();
        let v1 = self.v1.order();
        let temp = self.temp.clone();
        self.spawn(Kind::Work, true, vp, After::Nothing, move |mut ix, cancel, prog| {
            let r = ops::decrypt_files(&files, &dest, &creds, &v1, ix.as_mut(), &temp, Some(cancel), prog).map(|rep| {
                let mut lines = vec![format!("{} file(s) restored to {}", rep.restored.len(), dest.display())];
                lines.extend(rep.failed.iter().map(|f| format!("FAILED: {f}")));
                lines.extend(rep.notes.iter().map(|f| format!("Note: {f}")));
                lines.join("\n")
            });
            Outcome::new(ix, r)
        });
    }

    fn start_save(&mut self, after: After) {
        if self.rollback.is_some() {
            return self.set_status(S_WARN, "Answer the warning about the older index first.");
        }
        let creds = self.creds();
        let kdf = self.kdf();
        self.spawn(Kind::Save, true, Vp::Main, after, move |mut ix, _, prog| {
            prog(0, 1, "Encrypting and saving the index…");
            let r = match ix.as_mut() {
                Some(i) => i.save(&creds, kdf).map(|_| "Index saved.".to_string()),
                None => Ok("No index.".into()),
            };
            Outcome::new(ix, r)
        });
    }

    fn start_convert(&mut self) {
        self.verified_ok = false;
        let vd = PathBuf::from(&self.vault_dir);
        let creds = self.creds();
        let v1 = self.v1.order();
        let kdf = self.kdf();
        let temp = self.temp.clone();
        self.spawn(Kind::Work, true, Vp::Main, After::Nothing, move |mut ix, cancel, prog| {
            let r = ops::convert_old(&vd, ix.as_mut(), &creds, &v1, kdf, &temp, Some(cancel), prog).map(|rep| {
                let mut lines = vec![format!("{} old file(s) converted to the new format.", rep.converted)];
                if let Some(b) = rep.backup_dir {
                    lines.push(format!("The old versions are kept in {}", b.display()));
                }
                lines.extend(rep.failed.iter().map(|f| format!("FAILED: {f}")));
                lines.join("\n")
            });
            Outcome::new(ix, r)
        });
    }

    fn start_verify(&mut self) {
        let files = self.scan.files.clone();
        let creds = self.creds();
        let v1 = self.v1.order();
        self.spawn(Kind::Work, true, Vp::Main, After::Nothing, move |mut ix, cancel, prog| {
            let rep = match ix.as_mut() {
                Some(i) => {
                    let r = ops::verify_with_index(&files, &creds, &v1, i, Some(cancel), prog);
                    for (t, h) in &r.new_hashes {
                        let _ = i.set_file_hash(t, h);
                    }
                    r
                }
                None => ops::verify_files(&files, &creds, &v1, Some(cancel), prog),
            };
            let mut lines = vec![if rep.failed.is_empty() {
                format!("All {} file(s) open correctly and are undamaged.", rep.ok)
            } else {
                format!("{} OK, {} with problems.", rep.ok, rep.failed.len())
            }];
            lines.extend(rep.failed.iter().map(|f| format!("FAILED: {f}")));
            if !rep.new_hashes.is_empty() {
                lines.push(format!("{} file(s) got a fingerprint in the index; save the index to keep it.", rep.new_hashes.len()));
            }
            let mut o = Outcome::new(ix, Ok(lines.join("\n")));
            o.verified = Some(rep.failed.is_empty() && rep.ok > 0);
            o
        });
    }

    fn start_wipe_backups(&mut self, files: Vec<PathBuf>) {
        self.spawn(Kind::Work, false, Vp::Main, After::Nothing, move |_, _, prog| {
            let (ok, bad) = ops::wipe_files(&files, prog);
            let mut lines = vec![format!("{ok} old backup file(s) overwritten and deleted.")];
            lines.extend(bad.into_iter().map(|b| format!("FAILED: {b}")));
            Outcome::new(None, Ok(lines.join("\n")))
        });
    }

    fn start_add(&mut self, src: PathBuf, dossier: String) {
        let vd = PathBuf::from(&self.vault_dir);
        let creds = self.creds();
        let kdf = self.kdf();
        let thumbs = self.thumb_cfg();
        let temp = self.temp.clone();
        self.spawn(Kind::Work, true, Vp::Index, After::Nothing, move |mut ix, _, prog| {
            prog(0, 1, &format!("Adding: {}", src.display()));
            let r = match ix.as_mut() {
                Some(i) => ops::add_to_dossier(&src, &dossier, &vd, i, &creds, kdf, thumbs, &temp)
                    .map(|(t, n)| format!("{n} file(s) added as {t}.vault and checked. Index saved.")),
                None => Err(anyhow::anyhow!("no index open")),
            };
            Outcome::new(ix, r)
        });
    }

    fn start_inspect(&mut self, token: String) {
        let f = ops::vault_path(Path::new(&self.vault_dir), &token);
        let creds = self.creds();
        let v1 = self.v1.order();
        let temp = self.temp.clone();
        self.spawn(Kind::Work, false, Vp::Index, After::Nothing, move |_, _, prog| {
            prog(0, 1, "Reading contents…");
            match ops::inspect(&f, &creds, &v1, &temp) {
                Ok((_, fmt, c)) => Outcome { index: None, result: Ok(format!("{} file(s) in this vault file.", c.len())), contents: Some((token, fmt, c)), verified: None, view: None, new_creds: None },
                Err(e) => Outcome::new(None, Err(e)),
            }
        });
    }

    fn start_add_orphans(&mut self) {
        let files = self.orphans();
        let creds = self.creds();
        let v1 = self.v1.order();
        let temp = self.temp.clone();
        self.spawn(Kind::Work, true, Vp::Main, After::Nothing, move |mut ix, cancel, prog| {
            let mut ok = 0;
            let mut bad = vec![];
            if let Some(ix) = ix.as_mut() {
                for (i, f) in files.iter().enumerate() {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    prog(i, files.len(), &format!("Reading: {}", f.file_name().unwrap().to_string_lossy()));
                    match ops::inspect(f, &creds, &v1, &temp) {
                        Ok((rel, fmt, c)) => {
                            let parts: Vec<&str> = rel.trim_end_matches('/').split('/').collect();
                            let name = parts.last().copied().unwrap_or("?");
                            let cat = if parts.len() >= 3 { Some(parts[parts.len() - 2]) } else { None };
                            let tok = f.file_stem().unwrap().to_string_lossy().into_owned();
                            let r = ix.upsert_dossier(cat, name, rel.trim_end_matches('/'), "dossier")
                                .and_then(|d| ix.add_vault_file(&d, &tok, &rel, fmt, &c));
                            match r {
                                Ok(_) => ok += 1,
                                Err(e) => bad.push(format!("{tok}: {e:#}")),
                            }
                        }
                        Err(e) => bad.push(format!("{}: {e:#}", f.file_name().unwrap().to_string_lossy())),
                    }
                }
            }
            let mut lines = vec![format!("{ok} file(s) added to the index. Don't forget to save.")];
            lines.extend(bad.into_iter().map(|b| format!("FAILED: {b}")));
            Outcome::new(ix, Ok(lines.join("\n")))
        });
    }

    fn start_plan(&mut self) {
        let key = (self.source.trim().to_string(), self.depth);
        let same = match &self.plan {
            PlanState::Loading(_, k) | PlanState::Ready(k, _) => k == &key,
            PlanState::Idle => false,
        };
        if same || key.0.is_empty() {
            if key.0.is_empty() {
                self.plan = PlanState::Idle;
            }
            return;
        }
        let (tx, rx) = channel();
        let k2 = key.clone();
        std::thread::spawn(move || {
            let _ = tx.send(pack::plan(Path::new(&k2.0), k2.1).map_err(|e| format!("{e:#}")));
        });
        self.plan = PlanState::Loading(rx, key);
    }

    // ------------------------------------------------------------------ locking

    fn request_lock(&mut self, why: &str) {
        if self.busy() {
            return;
        }
        // Never save a suspicious (rolled back) index: that would hide the evidence.
        if self.rollback.is_some() {
            self.rollback = None;
            self.do_lock(why);
            return;
        }
        if self.dirty() && self.creds.is_some() {
            self.start_save(After::Lock(why.to_string()));
        } else {
            self.do_lock(why);
        }
    }

    fn do_lock(&mut self, why: &str) {
        for s in [&mut self.pw1, &mut self.pw2, &mut self.pw3, &mut self.pw1b, &mut self.pw2b, &mut self.pw3b] {
            s.zeroize();
        }
        self.edit_note.zeroize();
        self.edit_name.zeroize();
        self.close_viewer();
        self.wipe_opened();
        for s in self.rk.iter_mut() {
            s.zeroize();
        }
        self.kit_lines = None;
        self.recover_text.zeroize();
        self.creds = None;
        self.pending_creds = None;
        self.index = None;
        self.unlocked = false;
        self.wipe_ui = true;
        self.verified_ok = false;
        self.backups = None;
        self.confirm_wipe = false;
        self.index_window = false;
        self.sel_dossier = None;
        self.edit_for = None;
        self.report = None;
        self.search.clear();
        self.mark_changed();
        self.set_status(S_INFO, why.to_string());
    }
}

// ------------------------------------------------------------------ browser + paths

impl App {
    fn path_row(&mut self, ui: &mut egui::Ui, label: &str, target: Target, vp: Vp, hint_text: &str) {
        ui.horizontal(|ui| {
            ui.add_sized([130.0, 24.0], egui::Label::new(label));
            let mut tmp_dir = self.temp.dir.to_string_lossy().into_owned();
            let s: &mut String = match target {
                Target::VaultDir => &mut self.vault_dir,
                Target::IndexFile => &mut self.index_path,
                Target::Source => &mut self.source,
                Target::Dest | Target::AddToDossier => &mut self.dest,
                Target::TempDir => &mut tmp_dir,
            };
            let r = ui.add(egui::TextEdit::singleline(s).hint_text(hint_text).desired_width((ui.available_width() - 120.0).max(80.0)));
            let start = s.clone();
            if ui.button("Browse…").clicked() {
                self.browser = Some((Browser::new(target, &start), vp));
            }
            if target == Target::TempDir && r.changed() {
                self.temp.dir = PathBuf::from(tmp_dir);
                self.save_settings();
            }
        });
    }

    fn browser_window(&mut self, ctx: &egui::Context, here: Vp) {
        let Some((b, vp)) = &mut self.browser else { return };
        if *vp != here {
            return;
        }
        let mut open = true;
        let mut chosen: Option<PathBuf> = None;
        let title = match b.target {
            Target::VaultDir => "Choose the vault folder",
            Target::IndexFile => "Choose the database (index) file",
            Target::Source => "Choose the folder to encrypt",
            Target::Dest => "Choose where restored files go",
            Target::AddToDossier => "Choose a file or folder to add to this dossier",
            Target::TempDir => "Choose the temp folder",
        };
        egui::Window::new(title).open(&mut open).collapsible(false).resizable(true).default_size([640.0, 500.0]).show(ctx, |ui| {
            ui.horizontal(|ui| {
                if ui.button("⬆ Up").clicked() {
                    if let Some(p) = b.cwd.parent().map(Path::to_path_buf) {
                        b.go(p);
                    }
                }
                if ui.button("🏠 Home").clicked() {
                    if let Some(h) = std::env::var_os("HOME") {
                        b.go(PathBuf::from(h));
                    }
                }
                for p in ["/media", "/mnt", "/run/media"] {
                    if Path::new(p).is_dir() && ui.button(p).clicked() {
                        b.go(PathBuf::from(p));
                    }
                }
                if ui.checkbox(&mut b.show_hidden, "hidden").changed() {
                    b.refresh();
                }
            });
            let mut path_text = b.cwd.to_string_lossy().into_owned();
            let r = ui.add(egui::TextEdit::singleline(&mut path_text).desired_width(f32::INFINITY));
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                let p = PathBuf::from(path_text.trim());
                if p.is_dir() {
                    b.go(p);
                } else {
                    b.error = Some("That folder does not exist.".into());
                }
            }
            if let Some(e) = &b.error {
                ui.colored_label(pal(ui).bad, e);
            }
            ui.separator();
            let mut go_to = None;
            let mut file_pick = None;
            let mut file_dbl: Option<String> = None;
            let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
            egui::ScrollArea::vertical().max_height(ui.available_height() - 90.0).auto_shrink([false, false])
                .show_rows(ui, row_h, b.entries.len().max(1), |ui, range| {
                    if b.entries.is_empty() {
                        hint(ui, "(empty folder)");
                        return;
                    }
                    for (n, dir) in &b.entries[range] {
                        let label = if *dir { format!("📁  {n}") } else { format!("      {n}") };
                        let r = ui.add(egui::SelectableLabel::new(b.typed == *n && !dir, label));
                        if r.double_clicked() && !*dir && b.target == Target::IndexFile {
                            file_dbl = Some(n.clone());
                        }
                        if r.clicked() {
                            if *dir {
                                go_to = Some(b.cwd.join(n));
                            } else {
                                file_pick = Some(n.clone());
                            }
                        }
                    }
                });
            if let Some(p) = go_to {
                b.go(p);
            }
            if let Some(n) = file_dbl {
                chosen = Some(b.cwd.join(&n));
            }
            if let Some(n) = file_pick {
                if b.target == Target::AddToDossier {
                    chosen = Some(b.cwd.join(&n));
                } else {
                    b.typed = n;
                }
            }
            ui.separator();
            if b.target == Target::IndexFile {
                ui.horizontal(|ui| {
                    ui.label("File name:");
                    ui.add(egui::TextEdit::singleline(&mut b.typed).desired_width(260.0));
                    if primary(ui, !b.typed.trim().is_empty(), "Choose").clicked() {
                        chosen = Some(b.cwd.join(b.typed.trim()));
                    }
                });
            } else {
                if b.target == Target::AddToDossier {
                    hint(ui, "Click a file to add it, or add this whole folder.");
                }
                ui.horizontal(|ui| {
                    let t = if b.target == Target::AddToDossier { "Add this folder" } else { "Use this folder" };
                    if primary(ui, true, t).clicked() {
                        chosen = Some(b.cwd.clone());
                    }
                    ui.label(RichText::new(b.cwd.to_string_lossy()).color(pal(ui).muted).small());
                });
                if b.target != Target::AddToDossier {
                    ui.horizontal(|ui| {
                        ui.label("New subfolder:");
                        ui.add(egui::TextEdit::singleline(&mut b.typed).desired_width(200.0));
                        if ui.button("Create").clicked() && !b.typed.trim().is_empty() {
                            let p = b.cwd.join(b.typed.trim());
                            match pack::mkdirs_private(&p) {
                                Ok(_) => {
                                    b.typed.clear();
                                    b.go(p);
                                }
                                Err(e) => b.error = Some(format!("{e:#}")),
                            }
                        }
                    });
                }
            }
        });
        let target = b.target;
        if let Some(p) = chosen {
            let s = p.to_string_lossy().into_owned();
            match target {
                Target::VaultDir => {
                    // Only replace the database path if it was empty or came from the
                    // previous vault folder; a database chosen by hand is kept.
                    let cur = PathBuf::from(self.index_path.trim());
                    let auto = self.index_path.trim().is_empty()
                        || (!self.vault_dir.trim().is_empty() && cur.parent() == Some(Path::new(self.vault_dir.trim())));
                    self.vault_dir = s;
                    if auto {
                        self.index_path = ops::find_index(&p).map(|i| i.to_string_lossy().into_owned()).unwrap_or_default();
                    }
                }
                Target::IndexFile => self.index_path = s,
                Target::Source => self.source = s,
                Target::Dest => self.dest = s,
                Target::TempDir => {
                    self.temp.dir = p.clone();
                    self.save_settings();
                }
                Target::AddToDossier => {
                    if let Some(d) = self.add_for.take() {
                        self.start_add(p.clone(), d);
                    }
                }
            }
            self.browser = None;
        } else if !open {
            self.browser = None;
        }
    }
}

// ------------------------------------------------------------------ unlock screen

/// Password buffer with room to spare, so typing never reallocates it
/// (a reallocation would leave an unwiped copy behind).
fn pw_buf() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(256))
}

const PW_LABELS: [&str; 9] = ["Password 1", "  repeat 1", "Password 2", "  repeat 2", "Password 3 (index)", "  repeat 3",
                              "New password 1", "New password 2", "New password 3"];

fn pw_id(label: &str) -> egui::Id {
    egui::Id::new(("vault-password-field", label))
}

fn pw_field(ui: &mut egui::Ui, label: &str, s: &mut Zeroizing<String>, show: bool, meter: bool) {
    ui.horizontal(|ui| {
        ui.add_sized([130.0, 24.0], egui::Label::new(label));
        let id = pw_id(label);
        ui.add(egui::TextEdit::singleline(&mut **s).id(id).password(!show).desired_width(300.0).char_limit(250));
        // egui keeps an undo history with copies of the typed text. Never keep
        // one for password fields.
        if let Some(mut st) = egui::TextEdit::load_state(ui.ctx(), id) {
            st.clear_undoer();
            st.store(ui.ctx(), id);
        }
        if meter && !s.is_empty() {
            let (bits, l, c) = strength(s);
            let p = pal(ui);
            let col = [p.bad, p.warn, p.good][c as usize];
            ui.label(RichText::new(format!("{l} (~{bits} bit)")).color(col).small());
        }
    });
}

impl App {
    fn unlock_screen(&mut self, ui: &mut egui::Ui) {
        ui.add_space(18.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("VAULT").size(34.0).monospace().strong().color(pal(ui).accent));
            hint(ui, "Encrypted vault for your files, offline or in the cloud");
        });
        ui.add_space(14.0);
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.creating, false, RichText::new("  Open vault  ").strong());
                ui.selectable_value(&mut self.creating, true, RichText::new("  Create new vault  ").strong());
            });
            ui.add_space(8.0);
            if self.creating {
                self.path_row(ui, "Vault folder", Target::VaultDir, Vp::Main, "folder with the .vault files");
            } else {
                self.path_row(ui, "Vault folder", Target::VaultDir, Vp::Main, "folder with the .vault files (optional)");
                self.path_row(ui, "Database file", Target::IndexFile, Vp::Main, "index.db, also an old one (optional)");
                hint(ui, "Choose a vault folder, a database file, or both. A database opens on its own, without any \
                          .vault files. An old database (Android 0.1, Linux 0.4, Vault 0.5) is converted once to the new \
                          format; names, notes, labels, file names and preview images are kept, and the original \
                          stays next to it as a backup.");
            }
            ui.add_space(6.0);
            let c = self.creating;
            pw_field(ui, "Password 1", &mut self.pw1, self.show_pw, c);
            if c {
                pw_field(ui, "  repeat 1", &mut self.pw1b, self.show_pw, false);
            }
            pw_field(ui, "Password 2", &mut self.pw2, self.show_pw, c);
            if c {
                pw_field(ui, "  repeat 2", &mut self.pw2b, self.show_pw, false);
            }
            pw_field(ui, "Password 3 (index)", &mut self.pw3, self.show_pw, c);
            if c {
                pw_field(ui, "  repeat 3", &mut self.pw3b, self.show_pw, false);
            }
            ui.horizontal(|ui| {
                ui.add_space(138.0);
                ui.checkbox(&mut self.show_pw, "show passwords");
            });
            if c {
                hint(ui, format!(
                    "At least {} characters each, all different. 5 to 6 random words, or 18+ random characters, is strong.\n\
                     There is NO recovery if you forget them. Write them down and keep that copy somewhere safe.", ops::MIN_PW_LEN));
            } else {
                hint(ui, "Without password 3 you can only restore files (no index).");
            }
            ui.add_space(4.0);
            egui::CollapsingHeader::new("Advanced").default_open(self.show_advanced).show(ui, |ui| {
                if self.creating {
                    self.path_row(ui, "Index file", Target::IndexFile, Vp::Main, "empty = index.db in the vault folder");
                }
                ui.horizontal(|ui| {
                    ui.add_sized([130.0, 24.0], egui::Label::new("Old v1 files"));
                    egui::ComboBox::from_id_source("v1").selected_text(match self.v1 {
                        V1Choice::Auto => "Automatic (try both)",
                        V1Choice::Standard => "Standard",
                        V1Choice::Paranoid => "Paranoid",
                    }).show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.v1, V1Choice::Auto, "Automatic (try both)");
                        ui.selectable_value(&mut self.v1, V1Choice::Standard, "Standard");
                        ui.selectable_value(&mut self.v1, V1Choice::Paranoid, "Paranoid");
                    });
                });
                hint(ui, "Only for files made by Android 0.1 / Linux 0.4: they don't record which setting was used.");
            });

            ui.add_space(10.0);
            let label = if self.creating { "Create vault" } else { "Open vault" };
            let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (primary(ui, !self.busy(), label).clicked() || (enter && !self.busy())) && self.browser.is_none() {
                self.start_open();
            }
            if !self.creating {
                self.recover_ui(ui);
            }
        });
    }
}

// ------------------------------------------------------------------ index view

impl App {
    fn refilter(&mut self) {
        let key = (self.search.trim().to_lowercase(), self.sel_cat.clone(), self.data_gen, self.sort, self.sort_asc, self.only_past);
        if self.filter_key.as_ref() == Some(&key) {
            return;
        }
        let q = &key.0;
        let mut v: Vec<usize> = self.dossiers.iter().enumerate().filter(|(_, d)| {
            let cat_ok = match &self.sel_cat {
                None => true,
                Some(c) => &d.category == c,
            };
            let past_ok = !self.only_past || self.past.contains(&d.id);
            cat_ok && past_ok && (q.is_empty()
                || d.name.to_lowercase().contains(q)
                || d.note.to_lowercase().contains(q)
                || d.source_path.to_lowercase().contains(q)
                || d.category.as_deref().unwrap_or("").to_lowercase().contains(q)
                || d.labels.iter().any(|l| l.to_lowercase().contains(q))
                || d.files.iter().any(|f| f.token.contains(q.as_str())))
        }).map(|(i, _)| i).collect();
        let ds = &self.dossiers;
        let size = |d: &Dossier| d.files.iter().filter_map(|f| f.total_bytes).sum::<i64>();
        let count = |d: &Dossier| d.files.iter().filter_map(|f| f.file_count).sum::<i64>();
        v.sort_by(|&a, &b| {
            let (a, b) = (&ds[a], &ds[b]);
            let o = match self.sort {
                SortCol::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                SortCol::Category => a.category.is_none().cmp(&b.category.is_none())
                    .then(a.category.as_deref().unwrap_or("").to_lowercase().cmp(&b.category.as_deref().unwrap_or("").to_lowercase()))
                    .then((a.kind == KIND_LOOSE).cmp(&(b.kind == KIND_LOOSE)))
                    .then(a.name.to_lowercase().cmp(&b.name.to_lowercase())),
                SortCol::Files => count(a).cmp(&count(b)),
                SortCol::Size => size(a).cmp(&size(b)),
                SortCol::Updated => a.updated_at.cmp(&b.updated_at),
            };
            if self.sort_asc { o } else { o.reverse() }
        });
        self.filtered = v;
        self.filter_key = Some(key);
    }

    fn thumb(&mut self, ctx: &egui::Context, id: &str, has: bool) -> Option<egui::TextureId> {
        if !has {
            return None;
        }
        if !self.thumbs.contains_key(id) {
            let t = self.index.as_ref().and_then(|i| i.thumbnail(id).ok().flatten()).and_then(|b: Vec<u8>| image::load_from_memory(&b).ok()).map(|img| {
                let rgba = img.to_rgba8();
                let ci = egui::ColorImage::from_rgba_unmultiplied([rgba.width() as usize, rgba.height() as usize], &rgba);
                ctx.load_texture(format!("t{id}"), ci, egui::TextureOptions::LINEAR)
            });
            self.thumbs.insert(id.to_string(), t);
        }
        self.thumbs.get(id).and_then(|t| t.as_ref().map(|t| t.id()))
    }

    fn contents(&mut self, token: &str) -> Vec<(String, i64)> {
        if !self.contents_cache.contains_key(token) {
            let c = self.index.as_ref().and_then(|i| i.contents(token).ok()).unwrap_or_default();
            self.contents_cache.insert(token.to_string(), c);
        }
        self.contents_cache[token].clone()
    }

    fn handle_zoom(&mut self, ui: &egui::Ui) {
        let (zd, plus, minus, reset) = ui.input(|i| {
            let cmd = i.modifiers.command;
            (i.zoom_delta(), cmd && (i.key_pressed(egui::Key::Plus) || i.key_pressed(egui::Key::Equals)),
             cmd && i.key_pressed(egui::Key::Minus), cmd && i.key_pressed(egui::Key::Num0))
        });
        let old = self.zoom;
        if zd != 1.0 {
            self.zoom *= zd;
        }
        if plus {
            self.zoom *= 1.1;
        }
        if minus {
            self.zoom /= 1.1;
        }
        if reset {
            self.zoom = 1.0;
        }
        self.zoom = self.zoom.clamp(0.6, 2.5);
        if (self.zoom - old).abs() > 0.001 {
            self.save_settings();
        }
    }

    /// The whole index: toolbar, categories, list, details. Used both in the
    /// main window and in its own window. `z` scales everything (zoom).
    fn index_view(&mut self, ui: &mut egui::Ui, vp: Vp) {
        self.handle_zoom(ui);
        let z = self.zoom;
        {
            let st = ui.style_mut();
            for f in st.text_styles.values_mut() {
                f.size *= z;
            }
            st.spacing.item_spacing *= z;
            st.spacing.button_padding *= z;
            st.spacing.interact_size *= z;
            st.spacing.icon_width *= z;
            st.spacing.icon_width_inner *= z;
            st.spacing.icon_spacing *= z;
            // Clicks on a row must select the row, not start a text selection.
            st.interaction.selectable_labels = false;
        }
        if self.index.is_none() {
            ui.add_space(30.0);
            ui.vertical_centered(|ui| {
                title(ui, "No index open");
                hint(ui, "You opened the vault without password 3, so you only see files, not who they belong to.");
                ui.label(format!("{} .vault file(s) in the vault folder.", self.scan.files.len()));
                hint(ui, "Restoring works from the Restore tab. Lock and open again with password 3 to see the index.");
            });
            return;
        }
        self.refilter();
        let p = pal(ui);
        // toolbar
        egui::TopBottomPanel::top(egui::Id::new(("ix_top", vp as u8))).frame(egui::Frame::none().fill(p.panel).inner_margin(egui::Margin::symmetric(10.0 * z, 8.0 * z)))
            .show_inside(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("🔍"));
                    let w = (ui.available_width() - 560.0 * z).clamp(140.0 * z, 520.0 * z);
                    ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("Search name, label, note, path or file name").desired_width(w));
                    if !self.search.is_empty() && ui.small_button("✖").on_hover_text("Clear search").clicked() {
                        self.search.clear();
                    }
                    ui.separator();
                    ui.selectable_value(&mut self.view, View::Table, "☰ Table").on_hover_text("Table view");
                    ui.selectable_value(&mut self.view, View::Cards, "⊞ Cards").on_hover_text("Cards with photos");
                    ui.separator();
                    if ui.button("−").on_hover_text("Zoom out (Ctrl -, or Ctrl + mouse wheel)").clicked() {
                        self.zoom = (self.zoom / 1.1).max(0.6);
                        self.save_settings();
                    }
                    if ui.button(format!("{:.0}%", self.zoom * 100.0)).on_hover_text("Reset zoom (Ctrl 0)").clicked() {
                        self.zoom = 1.0;
                        self.save_settings();
                    }
                    if ui.button("+").on_hover_text("Zoom in (Ctrl +)").clicked() {
                        self.zoom = (self.zoom * 1.1).min(2.5);
                        self.save_settings();
                    }
                    ui.separator();
                    if ui.add_enabled(!self.busy(), egui::Button::new("+ New dossier")).clicked() {
                        self.show_new = !self.show_new;
                        if let Some(Some(c)) = &self.sel_cat {
                            self.new_cat = c.clone();
                        }
                    }
                    if self.dirty() && primary(ui, !self.busy(), "💾 Save index").clicked() {
                        self.start_save(After::Nothing);
                    }
                });
                if self.show_new {
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label("Name");
                        ui.add(egui::TextEdit::singleline(&mut self.new_name).hint_text("e.g. John Doe").desired_width(220.0 * z));
                        ui.label("Category");
                        ui.add(egui::TextEdit::singleline(&mut self.new_cat).hint_text("e.g. 2025").desired_width(140.0 * z));
                        if primary(ui, !self.new_name.trim().is_empty(), "Create").clicked() {
                            if let Some(ix) = self.index.as_mut() {
                                match ix.new_dossier(Some(self.new_cat.as_str()), &self.new_name) {
                                    Ok(nid) => {
                                        self.sel_dossier = Some(nid);
                                        self.new_name.clear();
                                        self.show_new = false;
                                        self.set_status(S_WARN, "Dossier created. Add files on the right, then save the index.");
                                    }
                                    Err(e) => self.set_status(S_BAD, format!("{e:#}")),
                                }
                                self.mark_changed();
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            self.show_new = false;
                        }
                    });
                }
            });
        // categories
        egui::SidePanel::left(egui::Id::new(("ix_cats", vp as u8))).resizable(true).default_width(200.0 * z).width_range((140.0 * z)..=(420.0 * z))
            .frame(egui::Frame::none().fill(p.panel).inner_margin(egui::Margin::same(10.0 * z)))
            .show_inside(ui, |ui| {
                section(ui, "Categories");
                ui.add_space(2.0);
                let total: i64 = self.categories.iter().map(|c| c.1).sum();
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    let row = |ui: &mut egui::Ui, sel: bool, name: &str, n: i64| -> bool {
                        let h = ui.spacing().interact_size.y + 4.0 * z;
                        let (rect, r) = ui.allocate_exact_size(egui::vec2(ui.available_width(), h), Sense::click());
                        let fill = if sel { p.accent.linear_multiply(0.16) } else if r.hovered() { p.card } else { Color32::TRANSPARENT };
                        ui.painter().rect_filled(rect, 6.0, fill);
                        let fid = egui::TextStyle::Body.resolve(ui.style());
                        let col = if sel { p.accent } else { ui.visuals().text_color() };
                        ui.painter().text(rect.left_center() + egui::vec2(8.0 * z, 0.0), egui::Align2::LEFT_CENTER, name, fid.clone(), col);
                        ui.painter().text(rect.right_center() - egui::vec2(8.0 * z, 0.0), egui::Align2::RIGHT_CENTER, n.to_string(), fid, p.muted);
                        r.clicked()
                    };
                    if row(ui, self.sel_cat.is_none() && !self.only_past, "All", total) {
                        self.sel_cat = None;
                        self.only_past = false;
                    }
                    if !self.past.is_empty() && row(ui, self.only_past, "Past retention", self.past.len() as i64) {
                        self.sel_cat = None;
                        self.only_past = true;
                    }
                    for (c, n) in self.categories.clone() {
                        let name = c.clone().unwrap_or_else(|| "(no category)".into());
                        if row(ui, self.sel_cat.as_ref() == Some(&c) && !self.only_past, &name, n) {
                            self.sel_cat = Some(c);
                            self.only_past = false;
                        }
                    }
                });
            });
        // details
        egui::SidePanel::right(egui::Id::new(("ix_detail", vp as u8))).resizable(true)
            .default_width(if vp == Vp::Index { 420.0 } else { 340.0 } * z).width_range((300.0 * z)..=(900.0 * z))
            .frame(egui::Frame::none().fill(p.panel).inner_margin(egui::Margin::same(12.0 * z)))
            .show_inside(ui, |ui| self.detail(ui, vp));
        // list
        egui::CentralPanel::default().frame(egui::Frame::none().inner_margin(egui::Margin::same(8.0 * z))).show_inside(ui, |ui| {
            hint(ui, format!("{} of {} dossier(s)", self.filtered.len(), self.dossiers.len()));
            if self.filtered.is_empty() {
                ui.add_space(20.0);
                hint(ui, if self.dossiers.is_empty() { "The index is empty. Use Encrypt in the main window, or + New dossier." } else { "Nothing matches." });
                return;
            }
            match self.view {
                View::Table => self.table(ui),
                View::Cards => self.cards(ui),
            }
        });
    }

    fn table(&mut self, ui: &mut egui::Ui) {
        use egui_extras::{Column, TableBuilder};
        let z = self.zoom;
        let thumbs_on = self.dossiers.iter().any(|d| d.has_thumb);
        let row_h = if thumbs_on { 38.0 * z } else { 26.0 * z };
        let p = pal(ui);
        let mut clicked = None;
        let mut sort_click = None;
        let ctx = ui.ctx().clone();
        // Show fewer columns when the list is narrow, so nothing overlaps.
        let avail = ui.available_width();
        let show_files = avail > 380.0 * z;
        let show_size = avail > 500.0 * z;
        let show_upd = avail > 700.0 * z;
        let show_lab = avail > 860.0 * z;
        let mut tb = TableBuilder::new(ui).striped(true).resizable(true).sense(Sense::click())
            .max_scroll_height(f32::INFINITY)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center));
        if thumbs_on {
            tb = tb.column(Column::exact(row_h));
        }
        tb = tb.column(Column::remainder().at_least(140.0 * z).clip(true)).column(Column::initial(110.0 * z).at_least(50.0).clip(true));
        if show_files {
            tb = tb.column(Column::initial(60.0 * z).at_least(36.0).clip(true));
        }
        if show_size {
            tb = tb.column(Column::initial(84.0 * z).at_least(50.0).clip(true));
        }
        if show_upd {
            tb = tb.column(Column::initial(150.0 * z).at_least(60.0).clip(true));
        }
        if show_lab {
            tb = tb.column(Column::initial(140.0 * z).at_least(60.0).clip(true));
        }
        let head = |ui: &mut egui::Ui, t: &str, c: SortCol, cur: SortCol, asc: bool, out: &mut Option<SortCol>| {
            let arrow = if c == cur { if asc { " ⏶" } else { " ⏷" } } else { "" };
            if ui.add(egui::Label::new(RichText::new(format!("{t}{arrow}")).strong()).sense(Sense::click())).clicked() {
                *out = Some(c);
            }
        };
        let (cur, asc) = (self.sort, self.sort_asc);
        let rows: Vec<usize> = self.filtered.clone();
        tb.header(28.0 * z, |mut h| {
            if thumbs_on {
                h.col(|_| {});
            }
            h.col(|ui| head(ui, "Name", SortCol::Name, cur, asc, &mut sort_click));
            h.col(|ui| head(ui, "Category", SortCol::Category, cur, asc, &mut sort_click));
            if show_files {
                h.col(|ui| head(ui, "Files", SortCol::Files, cur, asc, &mut sort_click));
            }
            if show_size {
                h.col(|ui| head(ui, "Size", SortCol::Size, cur, asc, &mut sort_click));
            }
            if show_upd {
                h.col(|ui| head(ui, "Updated", SortCol::Updated, cur, asc, &mut sort_click));
            }
            if show_lab {
                h.col(|ui| {
                    ui.label(RichText::new("Labels").strong());
                });
            }
        })
        .body(|body| {
            body.rows(row_h, rows.len(), |mut row| {
                let d = self.dossiers[rows[row.index()]].clone();
                row.set_selected(self.sel_dossier.as_deref() == Some(&d.id));
                if thumbs_on {
                    let t = self.thumb(&ctx, &d.id, d.has_thumb);
                    row.col(|ui| {
                        avatar(ui, t, &d.name, row_h - 6.0);
                    });
                }
                let n_files: i64 = d.files.iter().filter_map(|f| f.file_count).sum();
                let size: i64 = d.files.iter().filter_map(|f| f.total_bytes).sum();
                let old = d.files.iter().any(|f| f.format < 3);
                row.col(|ui| {
                    let icon = if d.kind == KIND_LOOSE { "📄" } else { "👤" };
                    ui.label(format!("{icon} {}", d.name));
                    if old {
                        ui.label(RichText::new("old format").small().color(p.warn));
                    }
                });
                row.col(|ui| {
                    ui.label(RichText::new(d.category.as_deref().unwrap_or("—")).color(p.muted));
                });
                if show_files {
                    row.col(|ui| {
                        ui.label(if n_files > 0 { n_files.to_string() } else { format!("{} vault", d.files.len()) });
                    });
                }
                if show_size {
                    row.col(|ui| {
                        ui.label(RichText::new(if size > 0 { human(size) } else { String::new() }).color(p.muted));
                    });
                }
                if show_upd {
                    row.col(|ui| {
                        ui.label(RichText::new(&d.updated_at).color(p.muted).small());
                    });
                }
                if show_lab {
                    row.col(|ui| {
                        ui.label(RichText::new(d.labels.join(", ")).italics().color(p.muted));
                    });
                }
                if row.response().clicked() {
                    clicked = Some(d.id.clone());
                }
            });
        });
        if let Some(c) = sort_click {
            if self.sort == c {
                self.sort_asc = !self.sort_asc;
            } else {
                self.sort = c;
                self.sort_asc = true;
            }
        }
        if let Some(id) = clicked {
            self.sel_dossier = Some(id);
        }
    }

    fn cards(&mut self, ui: &mut egui::Ui) {
        let z = self.zoom;
        let w = 150.0 * z;
        let h = 182.0 * z;
        let gap = 10.0 * z;
        let per_row = (((ui.available_width() + gap) / (w + gap)).floor() as usize).max(1);
        let rows: Vec<usize> = self.filtered.clone();
        let n_rows = rows.len().div_ceil(per_row);
        let p = pal(ui);
        let ctx = ui.ctx().clone();
        let mut clicked = None;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, h + gap, n_rows, |ui, range| {
            for r in range {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for &i in rows.iter().skip(r * per_row).take(per_row) {
                        let d = self.dossiers[i].clone();
                        let sel = self.sel_dossier.as_deref() == Some(&d.id);
                        let tex = self.thumb(&ctx, &d.id, d.has_thumb);
                        let n_files: i64 = d.files.iter().filter_map(|f| f.file_count).sum();
                        let resp = egui::Frame::none()
                            .fill(if sel { p.accent.linear_multiply(0.14) } else { p.card })
                            .stroke(egui::Stroke::new(if sel { 2.0_f32 } else { 1.0 }, if sel { p.accent } else { p.line }))
                            .rounding(10.0 * z)
                            .inner_margin(egui::Margin::same(8.0 * z))
                            .show(ui, |ui| {
                                ui.set_width(w - 16.0 * z);
                                ui.set_height(h - 16.0 * z);
                                ui.vertical_centered(|ui| {
                                    avatar(ui, tex, &d.name, 92.0 * z);
                                    ui.add(egui::Label::new(RichText::new(&d.name).strong()).truncate(true));
                                    ui.label(RichText::new(d.category.as_deref().unwrap_or("(no category)")).color(p.muted).small());
                                    ui.label(RichText::new(format!("{} file(s)", if n_files > 0 { n_files } else { d.files.len() as i64 })).color(p.muted).small());
                                });
                            })
                            .response
                            .interact(Sense::click());
                        if resp.clicked() {
                            clicked = Some(d.id.clone());
                        }
                    }
                });
                ui.add_space(gap);
            }
        });
        if let Some(id) = clicked {
            self.sel_dossier = Some(id);
        }
    }

    fn detail(&mut self, ui: &mut egui::Ui, vp: Vp) {
        let z = self.zoom;
        let p = pal(ui);
        let Some(id) = self.sel_dossier.clone() else {
            ui.add_space(30.0);
            ui.vertical_centered(|ui| hint(ui, "Select a dossier to see its details."));
            return;
        };
        let Some(d) = self.dossiers.iter().find(|d| d.id == id).cloned() else {
            self.sel_dossier = None;
            return;
        };
        if self.edit_for.as_deref() != Some(&id) {
            self.edit_for = Some(id.clone());
            self.edit_name = d.name.clone();
            self.edit_note = d.note.clone();
            self.edit_labels = d.labels.join(", ");
            self.edit_cat = d.category.clone().unwrap_or_default();
            self.confirm_delete = None;
        }
        let vd = PathBuf::from(&self.vault_dir);
        let ctx = ui.ctx().clone();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            // header
            ui.horizontal(|ui| {
                let t = self.thumb(&ctx, &id, d.has_thumb);
                avatar(ui, t, &d.name, 84.0 * z);
                ui.vertical(|ui| {
                    ui.label(RichText::new(&d.name).heading().strong());
                    ui.horizontal_wrapped(|ui| {
                        badge(ui, d.category.as_deref().unwrap_or("no category"), p.accent);
                        if d.kind == KIND_LOOSE {
                            badge(ui, "loose files", p.muted);
                        }
                        for l in &d.labels {
                            badge(ui, l, p.good);
                        }
                    });
                    hint(ui, &d.source_path);
                    hint(ui, format!("created {} · updated {}", d.created_at, d.updated_at));
                });
            });
            ui.add_space(8.0);
            // details form
            card(ui, |ui| {
                section(ui, "Details");
                let w = (ui.available_width() - 90.0 * z).max(120.0);
                egui::Grid::new("detail_grid").num_columns(2).spacing([10.0 * z, 6.0 * z]).show(ui, |ui| {
                    ui.label("Name");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_name).desired_width(w));
                    ui.end_row();
                    ui.label("Category");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_cat).desired_width(w));
                    ui.end_row();
                    ui.label("Labels");
                    ui.add(egui::TextEdit::singleline(&mut self.edit_labels).hint_text("comma-separated").desired_width(w));
                    ui.end_row();
                });
                ui.label("Note");
                ui.add(egui::TextEdit::multiline(&mut self.edit_note).desired_rows(3).desired_width(f32::INFINITY));
                let changed = self.edit_name != d.name || self.edit_note != d.note || self.edit_labels != d.labels.join(", ")
                    || self.edit_cat != d.category.clone().unwrap_or_default();
                ui.horizontal(|ui| {
                    if primary(ui, changed && !self.busy(), "Apply changes").clicked() {
                        if let Some(ix) = self.index.as_mut() {
                            let labels: Vec<String> = self.edit_labels.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                            let r = ix.rename_dossier(&id, &self.edit_name)
                                .and_then(|_| ix.set_note(&id, &self.edit_note))
                                .and_then(|_| ix.set_labels(&id, &labels))
                                .and_then(|_| ix.set_category(&id, Some(self.edit_cat.as_str())));
                            match r {
                                Ok(_) => self.set_status(S_WARN, "Changed. Click 'Save index' to store it (also happens when you lock)."),
                                Err(e) => self.set_status(S_BAD, format!("{e:#}")),
                            }
                            self.edit_for = None;
                            self.mark_changed();
                        }
                    }
                    if changed && ui.button("Undo").clicked() {
                        self.edit_for = None;
                    }
                    if d.has_thumb && ui.add_enabled(!self.busy(), egui::Button::new("Remove photo")).clicked() {
                        if let Some(ix) = self.index.as_mut() {
                            let _ = ix.delete_thumbnail(&id);
                            self.mark_changed();
                        }
                    }
                });
            });
            ui.add_space(8.0);
            // files
            let others: Vec<(String, String)> = self.dossiers.iter().filter(|o| o.id != id)
                .map(|o| (o.id.clone(), format!("{} / {}", o.category.clone().unwrap_or_else(|| "—".into()), o.name))).collect();
            let mut inspect = None;
            let mut view_req: Option<(String, String, u64, bool)> = None;
            let mut restore = None;
            let mut move_to: Option<(String, String)> = None;
            let mut unlink = None;
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    section(ui, &format!("Vault files ({})", d.files.len()));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add_enabled(!self.busy(), egui::Button::new("+ Add file or folder…")).clicked() {
                            self.add_for = Some(id.clone());
                            self.browser = Some((Browser::new(Target::AddToDossier, &self.source), vp));
                        }
                    });
                });
                if d.files.is_empty() {
                    hint(ui, "No files yet. Add them with the button above.");
                }
                for f in &d.files {
                    ui.separator();
                    let fname = format!("{}.vault", f.token);
                    ui.add(egui::Label::new(RichText::new(&fname).monospace()).wrap(true).selectable(true));
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("📋 Copy name").on_hover_text("Copy the full file name, to search for it on your PC or in the cloud").clicked() {
                            ui.output_mut(|o| o.copied_text = fname.clone());
                            self.set_status(S_GOOD, format!("Copied: {fname}"));
                        }
                        let fmt = self.scan.formats.get(&f.token).map(|&v| v as i64).unwrap_or(f.format);
                        match fmt {
                            3 => badge(ui, "v3", p.good),
                            2 => badge(ui, "v2 old", p.warn),
                            _ => badge(ui, "v1 old", p.warn),
                        }
                        if let Some(b) = f.total_bytes {
                            ui.label(RichText::new(human(b)).color(p.muted).small());
                        }
                    });
                    hint(ui, format!("encrypted {}", f.created_at));
                    let exists = self.scan_rx.is_some() || self.scan.formats.contains_key(&f.token);
                    if !exists {
                        ui.colored_label(p.bad, "This file is missing from the vault folder!");
                    }
                    let contents = self.contents(&f.token);
                    if contents.is_empty() {
                        if exists && ui.add_enabled(!self.busy(), egui::Button::new("Show contents")).clicked() {
                            inspect = Some(f.token.clone());
                        }
                    } else {
                        egui::CollapsingHeader::new(format!("{} file(s) inside", contents.len())).id_source(&f.token).show(ui, |ui| {
                            for (path, s) in contents.iter().take(1000) {
                                ui.horizontal(|ui| {
                                    ui.label(path);
                                    ui.label(RichText::new(human(*s)).color(p.muted).small());
                                    if exists && !self.busy() {
                                        if viewable(path).is_some() && (*s as u64) <= VIEW_MAX && ui.small_button("View")
                                            .on_hover_text("Show it here, from memory only (nothing written to disk)").clicked() {
                                            view_req = Some((f.token.clone(), path.clone(), *s as u64, false));
                                        }
                                        if self.allow_external && ui.small_button("Open")
                                            .on_hover_text("Open in its normal app (temporary copy in memory, wiped when you lock)").clicked() {
                                            view_req = Some((f.token.clone(), path.clone(), *s as u64, true));
                                        }
                                    }
                                });
                            }
                            if contents.len() > 1000 {
                                hint(ui, format!("… and {} more", contents.len() - 1000));
                            }
                        });
                    }
                    ui.horizontal(|ui| {
                        if exists && ui.add_enabled(!self.busy(), egui::Button::new("Restore…")).on_hover_text("Restore to the folder set in the Restore tab").clicked() {
                            restore = Some(ops::vault_path(&vd, &f.token));
                        }
                        ui.menu_button("More…", |ui| {
                            ui.label(RichText::new("Move to dossier:").color(p.muted));
                            ui.add(egui::TextEdit::singleline(&mut self.move_filter).hint_text("filter").desired_width(220.0));
                            let q = self.move_filter.to_lowercase();
                            egui::ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                                for (oid, oname) in others.iter().filter(|o| q.is_empty() || o.1.to_lowercase().contains(&q)).take(300) {
                                    if ui.button(oname).clicked() {
                                        move_to = Some((f.token.clone(), oid.clone()));
                                        ui.close_menu();
                                    }
                                }
                            });
                            ui.separator();
                            if ui.button("Remove from index (file stays)").clicked() {
                                unlink = Some(f.token.clone());
                                ui.close_menu();
                            }
                        });
                    });
                }
            });
            if let Some(t) = inspect {
                self.start_inspect(t);
            }
            if let Some((tok, path, size, ext)) = view_req {
                self.start_view(tok, path, size, ext, vp);
            }
            if let Some(path) = restore {
                self.start_restore(vec![path], vp);
            }
            if let (Some((tok, to)), Some(ix)) = (move_to, self.index.as_mut()) {
                match ix.move_file(&tok, &to) {
                    Ok(_) => self.set_status(S_WARN, "Moved. Don't forget to save the index."),
                    Err(e) => self.set_status(S_BAD, format!("{e:#}")),
                }
                self.mark_changed();
            }
            if let (Some(tok), Some(ix)) = (unlink, self.index.as_mut()) {
                let _ = ix.unlink_file(&tok);
                self.set_status(S_WARN, "Removed from the index. The file now shows under Maintenance as 'not in the index'.");
                self.mark_changed();
            }
            ui.add_space(8.0);
            // danger zone
            card(ui, |ui| {
                if self.confirm_delete.as_deref() == Some(&id) {
                    ui.colored_label(p.warn, format!("Remove dossier '{}' from the index?", d.name));
                    ui.checkbox(&mut self.delete_move_files, "also move its vault files to the folder _deleted");
                    hint(ui, "Nothing is wiped. Without the tick the files stay where they are and show up under Maintenance.");
                    ui.horizontal(|ui| {
                        if ui.button(RichText::new("Yes, remove").color(p.bad)).clicked() {
                            if let Some(ix) = self.index.as_mut() {
                                ix.log("dossier removed", &d.name, "");
                                match ix.delete_dossier(&id) {
                                    Ok(tokens) => {
                                        let mut moved = 0;
                                        if self.delete_move_files {
                                            let bin = vd.join("_deleted");
                                            if pack::mkdirs_private(&bin).is_ok() && ops::real_dir(&bin) {
                                                for t in &tokens {
                                                    let from = ops::vault_path(&vd, t);
                                                    if from.is_file() && std::fs::rename(&from, pack::free_path(&bin.join(format!("{t}.vault")))).is_ok() {
                                                        moved += 1;
                                                    }
                                                }
                                            }
                                        }
                                        self.set_status(S_WARN, format!("Dossier removed from the index ({moved} file(s) moved to _deleted). Don't forget to save."));
                                    }
                                    Err(e) => self.set_status(S_BAD, format!("{e:#}")),
                                }
                            }
                            self.confirm_delete = None;
                            self.delete_move_files = false;
                            self.sel_dossier = None;
                            self.reload();
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_delete = None;
                        }
                    });
                } else if ui.add_enabled(!self.busy(), egui::Button::new(RichText::new("Remove dossier from index…").color(p.muted))).clicked() {
                    self.confirm_delete = Some(id.clone());
                }
            });
        });
    }
}

// ------------------------------------------------------------------ other tabs

impl App {
    fn encrypt_tab(&mut self, ui: &mut egui::Ui) {
        title(ui, "Encrypt a folder");
        hint(ui, "Pick a main folder. The layout decides how many vault files are made. The originals are NOT deleted.");
        ui.add_space(6.0);
        card(ui, |ui| {
            self.path_row(ui, "Source folder", Target::Source, Vp::Main, "e.g. /home/you/Practice");
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.add_sized([130.0, 24.0], egui::Label::new("Layout"));
                ui.vertical(|ui| {
                    ui.radio_value(&mut self.depth, Depth::CategoryPerson, "Category > person      Main / 2020 / John Doe   (recommended)");
                    ui.radio_value(&mut self.depth, Depth::Sub, "One per subfolder      Main / John Doe");
                    ui.radio_value(&mut self.depth, Depth::Whole, "Whole folder as one file");
                });
            });
        });
        ui.add_space(6.0);
        egui::CollapsingHeader::new("Optional: category, labels, note").show(ui, |ui| {
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.add_sized([130.0, 24.0], egui::Label::new("Category"));
                    ui.add(egui::TextEdit::singleline(&mut self.cat_override).hint_text("empty = from the folder name").desired_width(280.0));
                });
                ui.horizontal(|ui| {
                    ui.add_sized([130.0, 24.0], egui::Label::new("Labels"));
                    ui.add(egui::TextEdit::singleline(&mut self.labels).hint_text("comma-separated").desired_width(280.0));
                });
                ui.horizontal(|ui| {
                    ui.add_sized([130.0, 24.0], egui::Label::new("Note"));
                    ui.add(egui::TextEdit::singleline(&mut self.note).desired_width(420.0));
                });
            });
        });
        if self.index.is_none() {
            ui.colored_label(pal(ui).warn, "No index open: files are encrypted, but not added to the index.");
        }
        self.start_plan();
        ui.add_space(6.0);
        let p = pal(ui);
        match &self.plan {
            PlanState::Idle => hint(ui, "Choose a source folder to see a preview."),
            PlanState::Loading(..) => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    hint(ui, "Reading the folder…");
                });
            }
            PlanState::Ready(_, Err(e)) => {
                ui.colored_label(p.bad, e);
            }
            PlanState::Ready(_, Ok(jobs)) if jobs.is_empty() => hint(ui, "No files found in this folder."),
            PlanState::Ready(_, Ok(jobs)) => {
                let bytes: u64 = jobs.iter().map(|j| j.bytes()).sum();
                let biggest = jobs.iter().map(|j| j.bytes()).max().unwrap_or(0);
                let n: usize = jobs.iter().map(|j| j.items.len()).sum();
                let jobs = jobs.clone();
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        section(ui, "Preview");
                        ui.label(RichText::new(format!("{} vault file(s) · {} file(s) · {}", jobs.iter().filter(|j| !j.items.is_empty()).count(), n, human(bytes as i64))).color(p.muted));
                    });
                    let mem = self.temp.uses_memory(biggest);
                    hint(ui, format!("Working storage for the biggest dossier ({}): {}", human(biggest as i64),
                                     if mem { "memory".to_string() } else { format!("temp folder {}", self.temp.dir.display()) }));
                    let row_h = ui.text_style_height(&egui::TextStyle::Body) + 6.0;
                    egui::ScrollArea::vertical().max_height((ui.available_height() - 70.0).max(120.0)).auto_shrink([false, true])
                        .show_rows(ui, row_h, jobs.len(), |ui, range| {
                            for j in &jobs[range] {
                                ui.horizontal(|ui| {
                                    let c = if self.cat_override.trim().is_empty() { j.category.clone() } else { Some(self.cat_override.trim().to_string()) };
                                    ui.label(RichText::new(c.unwrap_or_else(|| "—".into())).color(p.accent));
                                    ui.label(if j.loose { format!("📄 {}", j.name) } else { format!("👤 {}", j.name) });
                                    ui.label(RichText::new(format!("{} file(s), {}", j.items.len(), human(j.bytes() as i64))).color(p.muted).small());
                                    if !j.skipped.is_empty() {
                                        badge(ui, &format!("{} skipped", j.skipped.len()), p.warn);
                                    }
                                });
                            }
                        });
                });
                ui.add_space(8.0);
                if primary(ui, !self.busy(), "🔒  Encrypt into the vault folder").clicked() {
                    self.start_encrypt();
                }
            }
        }
    }

    fn restore_tab(&mut self, ui: &mut egui::Ui) {
        title(ui, "Restore (decrypt)");
        ui.colored_label(pal(ui).warn, "Restored files are UNENCRYPTED on disk. Preferably use an encrypted drive, and clean up when done.");
        ui.add_space(6.0);
        card(ui, |ui| {
            self.path_row(ui, "Restore to", Target::Dest, Vp::Main, "folder for the restored files");
        });
        ui.add_space(6.0);
        let vd = PathBuf::from(&self.vault_dir);
        let all = self.scan.files.clone();
        let cat_files: Vec<PathBuf> = match &self.sel_cat {
            Some(c) => self.dossiers.iter().filter(|d| &d.category == c)
                .flat_map(|d| d.files.iter().map(|f| ops::vault_path(&vd, &f.token))).collect(),
            None => vec![],
        };
        let dos = self.sel_dossier.as_ref().and_then(|id| self.dossiers.iter().find(|d| &d.id == id)).cloned();
        let dos_files: Vec<PathBuf> = dos.as_ref().map(|d| d.files.iter().map(|f| ops::vault_path(&vd, &f.token)).collect()).unwrap_or_default();
        card(ui, |ui| {
            section(ui, "What");
            ui.radio_value(&mut self.restore_scope, 0, format!("Everything in the vault ({} file(s))", all.len()));
            if self.sel_cat.is_some() {
                let name = self.sel_cat.clone().flatten().unwrap_or_else(|| "(no category)".into());
                ui.radio_value(&mut self.restore_scope, 1, format!("Selected category: {name} ({} file(s))", cat_files.len()));
            }
            if let Some(d) = &dos {
                ui.radio_value(&mut self.restore_scope, 2, format!("Selected dossier: {} ({} file(s))", d.name, dos_files.len()));
            }
            hint(ui, "Select a category or dossier in the index. The folder structure (e.g. Practice/2020/John Doe) comes back \
                      under the restore folder; existing files are never overwritten.");
        });
        let files = match self.restore_scope {
            1 if self.sel_cat.is_some() => cat_files,
            2 if !dos_files.is_empty() => dos_files,
            _ => all,
        };
        let files: Vec<PathBuf> = files.into_iter().filter(|p| self.scan.formats.contains_key(&p.file_stem().unwrap().to_string_lossy().into_owned())).collect();
        ui.add_space(8.0);
        if primary(ui, !self.busy() && !files.is_empty(), &format!("Restore {} file(s)", files.len())).clicked() {
            self.start_restore(files, Vp::Main);
        }
    }

    fn maintenance_tab(&mut self, ui: &mut egui::Ui) {
        title(ui, "Maintenance");
        self.maintenance_main(ui);
        ui.add_space(8.0);
        self.rekey_card(ui);
        ui.add_space(8.0);
        self.kit_card(ui);
        ui.add_space(8.0);
        self.log_card(ui);
    }

    fn maintenance_main(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        ui.add_space(4.0);
        card(ui, |ui| {
            section(ui, "Index");
            match self.index.as_ref().map(|i| (i.loaded_format, i.dirty)) {
                None => hint(ui, "No index open."),
                Some((IndexFormat::V1 | IndexFormat::V2, _)) => {
                    ui.colored_label(p.warn, "This index uses an old format (passwords can be guessed one at a time).");
                    hint(ui, "It is already converted in memory. Saving encrypts it with all three passwords together.\n\
                              A copy of the old file is kept first (index.db.v1-backup or .v2-backup). The old Android app cannot read the new index.");
                    if primary(ui, !self.busy(), "Convert and save the index").clicked() {
                        self.start_save(After::Nothing);
                    }
                }
                Some((_, dirty)) => {
                    ui.colored_label(p.good, "Current format: one key from all three passwords.");
                    if dirty {
                        ui.colored_label(p.warn, "There are unsaved changes.");
                    }
                }
            }
        });
        ui.add_space(8.0);
        let (v1, v2, v3) = (self.count_format(1), self.count_format(2), self.count_format(3));
        card(ui, |ui| {
            section(ui, "Convert old files");
            ui.label(format!("{} vault file(s): {v3} current, {v2} from Vault 0.5 (v2), {v1} from Android 0.1 / Linux 0.4 (v1).", self.scan.files.len()));
            hint(ui, "Old files keep opening; converting is optional. It makes each file need both passwords together and hides the\n\
                      file name better. Per file: open, encrypt again, check, and only then move the old file to the folder _old_format.\n\
                      The file name stays the same. Note: the old Android app cannot open converted files.");
            if v1 + v2 > 0 {
                ui.checkbox(&mut self.confirm_convert, "I have made a backup copy of the vault folder");
                if primary(ui, !self.busy() && self.confirm_convert, &format!("Convert {} file(s)", v1 + v2)).clicked() {
                    self.confirm_convert = false;
                    self.start_convert();
                }
            }
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "Check all files");
            hint(ui, "Opens every vault file and checks that nothing is damaged or changed. Nothing is written.");
            if ui.add_enabled(!self.busy() && !self.scan.files.is_empty(), egui::Button::new(format!("Check {} file(s)", self.scan.files.len()))).clicked() {
                self.start_verify();
            }
        });
        ui.add_space(8.0);
        if self.backups.is_none() && self.scan_rx.is_none() {
            let ix = (!self.index_path.is_empty()).then(|| PathBuf::from(&self.index_path));
            self.backups = Some(ops::old_backups(Path::new(&self.vault_dir), ix.as_deref()));
        }
        let backups = self.backups.clone().unwrap_or_default();
        if !backups.is_empty() {
            card(ui, |ui| {
                section(ui, "Old backups");
                ui.colored_label(p.warn, format!("{} old-format backup file(s) are still here.", backups.len()));
                hint(ui, "They were kept when converting, so nothing could get lost. But the old format can be attacked one password\n\
                          at a time (an old index needs only password 3), so they weaken your protection. Remove them once\n\
                          'Check all files' has passed. Each file is overwritten with random data, then deleted.");
                egui::CollapsingHeader::new("Show files").show(ui, |ui| {
                    for b in backups.iter().take(200) {
                        ui.label(RichText::new(b.to_string_lossy()).monospace().small());
                    }
                });
                let index_ok = self.index.as_ref().map(|i| matches!(i.loaded_format, IndexFormat::V3 | IndexFormat::New) && !i.dirty).unwrap_or(true);
                let old_left = self.count_format(1) + self.count_format(2);
                let ready = self.verified_ok && old_left == 0 && index_ok;
                if !ready {
                    let why = if old_left > 0 {
                        "First convert all old files."
                    } else if !index_ok {
                        "First save the index in the new format."
                    } else {
                        "First run 'Check all files' (above); it must pass without problems."
                    };
                    ui.colored_label(p.muted, why);
                }
                ui.checkbox(&mut self.confirm_wipe, "I understand these old copies cannot be brought back");
                if ui.add_enabled(ready && self.confirm_wipe && !self.busy(), egui::Button::new(RichText::new(format!("Wipe {} old backup(s)", backups.len())).color(p.bad))).clicked() {
                    self.confirm_wipe = false;
                    self.backups = None;
                    self.start_wipe_backups(backups.clone());
                }
            });
            ui.add_space(8.0);
        }
        if self.index.is_some() {
            let orphans = self.orphans();
            card(ui, |ui| {
                section(ui, "Files not in the index");
                ui.label(format!("{} file(s).", orphans.len()));
                if !orphans.is_empty() {
                    hint(ui, "For example made by the Android app, or left by a crash. They are opened to read name and contents.");
                    if ui.add_enabled(!self.busy(), egui::Button::new("Add them to the index")).clicked() {
                        self.start_add_orphans();
                    }
                }
            });
            ui.add_space(8.0);
            card(ui, |ui| {
                section(ui, "Index size");
                if self.db_size.is_none() {
                    if let Some(ix) = &self.index {
                        if let (Ok(sz), Ok((n, b))) = (ix.plain_size(), ix.thumb_stats()) {
                            self.db_size = Some((sz, n, b));
                        }
                    }
                }
                if let Some((sz, n, b)) = self.db_size {
                    let file = std::fs::metadata(&self.index_path).map(|m| m.len() as i64).unwrap_or(0);
                    ui.label(format!("Index file on disk: {}   (database {} before compression)", human(file), human(sz as i64)));
                    ui.label(format!("Preview photos: {n}, together {}", human(b)));
                }
                if ui.add_enabled(!self.busy() && self.db_size.map(|d| d.1 > 0).unwrap_or(false), egui::Button::new("Delete all preview photos")).clicked() {
                    if let Some(ix) = self.index.as_mut() {
                        let n = ix.clear_thumbnails().unwrap_or(0);
                        self.set_status(S_WARN, format!("{n} photo(s) removed. Save the index to reclaim the space."));
                        self.mark_changed();
                    }
                }
            });
        }
    }

    fn settings_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        title(ui, "Settings");
        let p = pal(ui);
        match portable_base() {
            Some(b) => hint(ui, &format!("Portable: settings are saved next to Vault in {}. Passwords are never saved.",
                                         b.join(PORTABLE_FILE).display())),
            None => hint(ui, "Saved in ~/.config/vault/settings.txt. Passwords are never saved."),
        }
        if portable_base().is_none() {
            if let Some(d) = program_dir() {
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Make portable").on_hover_text(
                        "For a live system or USB stick (Tails, Kali, Parrot, any live USB): keep the settings next to \
                         Vault instead of in the home folder, which a live system forgets at shutdown.").clicked() {
                        match std::fs::OpenOptions::new().write(true).create_new(true).open(d.join(PORTABLE_FILE)) {
                            Ok(_) => {
                                self.save_settings();
                                self.set_status(S_GOOD, format!("Portable: settings now in {}", d.join(PORTABLE_FILE).display()));
                            }
                            Err(e) => self.set_status(S_BAD, format!("Cannot write next to Vault ({}): {e}", d.display())),
                        }
                    }
                    hint(ui, "Keep settings next to Vault (for a live USB stick).");
                });
            }
        }
        ui.add_space(4.0);
        card(ui, |ui| {
            section(ui, "Working storage for old files");
            hint(ui, "New files are streamed: no temp files and little memory, whatever the size. This setting is only used to open old v1/v2 files (Android 0.1, Linux 0.4, Vault 0.5). Temp files are encrypted with a key that exists only in memory.");
            let mut m = self.temp.mode;
            ui.radio_value(&mut m, TempMode::Auto, "Automatic: memory if there is plenty free, otherwise the temp folder (recommended)");
            ui.radio_value(&mut m, TempMode::Memory, "Memory only: nothing unencrypted touches the disk; big dossiers need lots of RAM");
            ui.radio_value(&mut m, TempMode::Folder, "Temp folder always: for computers with little memory");
            if m != self.temp.mode {
                self.temp.mode = m;
                self.save_settings();
            }
            if self.temp.mode != TempMode::Memory {
                self.path_row(ui, "Temp folder", Target::TempDir, Vp::Main, "");
                if self.temp.dir.starts_with(&self.vault_dir) && !self.vault_dir.is_empty() {
                    ui.colored_label(p.bad, "Do not put the temp folder inside the vault folder (it may sync to the cloud).");
                }
                hint(ui, "Only you can read it. Temporary files are encrypted with a key that exists only in memory, deleted as soon\n\
                          as they are done, and leftovers are removed at start.");
                if ui.button("Remove leftovers now").clicked() {
                    let n = self.temp.cleanup_leftovers();
                    self.set_status(S_INFO, format!("{n} leftover file(s) removed."));
                }
            }
            if let Some(a) = scratch::mem_available() {
                hint(ui, format!("Free memory right now: {}", human(a as i64)));
            }
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "Key strength for new files");
            let old = self.strength;
            ui.radio_value(&mut self.strength, KeyStrength::Lite, "Lite: Argon2id 64 MB (fast; works on live systems that run from RAM, like Tails). Default.");
            ui.radio_value(&mut self.strength, KeyStrength::Standard, "Standard: Argon2id 256 MB (about 1 second, once per session)");
            ui.radio_value(&mut self.strength, KeyStrength::Paranoid, "Paranoid: Argon2id 1 GB (a few seconds; needs 1 GB free memory)");
            if old != self.strength {
                self.save_settings();
            }
            hint(ui, "This is how much work every password guess costs an attacker. Files record their own setting, so both always open.");
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "Preview photos");
            ui.horizontal(|ui| {
                ui.label("Size of new photos:");
                let cur = crate::thumbs::ThumbCfg::CHOICES.iter().find(|c| c.0 == self.thumb_px).map(|c| c.1).unwrap_or("custom");
                egui::ComboBox::from_id_source("thumbpx").selected_text(cur).show_ui(ui, |ui| {
                    for (px, lbl) in crate::thumbs::ThumbCfg::CHOICES {
                        if ui.selectable_value(&mut self.thumb_px, px, lbl).changed() {
                            self.save_settings();
                        }
                    }
                });
            });
            hint(ui, "Uses a photo with the same name as the dossier first (e.g. 'John Doe.jpg'), otherwise the first photo.");
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "Auto-lock");
            ui.horizontal(|ui| {
                ui.label("Lock after");
                if ui.add(egui::DragValue::new(&mut self.lock_minutes).clamp_range(1..=120)).changed() {
                    self.save_settings();
                }
                ui.label("minutes without activity.");
            });
        });
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "Index backups");
            ui.horizontal(|ui| {
                ui.label("Keep");
                if ui.add(egui::DragValue::new(&mut self.index_backups).clamp_range(1..=crate::index::MAX_BACKUPS)).changed() {
                    crate::index::set_keep_backups(self.index_backups);
                    self.save_settings();
                }
                ui.label("encrypted backup(s) of the index.");
            });
            hint(ui, "Next to the index: index.db.bak (newest), index.db.bak2, ... One is made each time the vault is \
                      opened and changed, holding the index as it was before. They are encrypted like the index itself. \
                      There is always at least one. Tip: also copy the vault folder to a second disk now and then.");
        });
        ui.add_space(8.0);
        self.options_card(ui);
        ui.add_space(8.0);
        card(ui, |ui| {
            section(ui, "Appearance");
            ui.horizontal(|ui| {
                ui.label("Theme:");
                let old = self.dark;
                ui.selectable_value(&mut self.dark, true, "Dark");
                ui.selectable_value(&mut self.dark, false, "Light");
                if old != self.dark {
                    apply_theme(ctx, self.dark);
                    self.save_settings();
                }
            });
            ui.horizontal(|ui| {
                ui.label("Interface size:");
                let r = ui.add(egui::Slider::new(&mut self.ui_scale, 0.8..=1.6).step_by(0.05).custom_formatter(|v, _| format!("{:.0}%", v * 100.0)));
                if r.drag_stopped() || (r.changed() && !r.dragged()) {
                    ctx.set_zoom_factor(self.ui_scale);
                    self.save_settings();
                }
            });
            if ui.checkbox(&mut self.pop_out, "Open the index in its own window after unlocking").changed() {
                self.save_settings();
            }
            hint(ui, "In the index: Ctrl + mouse wheel or Ctrl +/- to zoom, Ctrl 0 to reset.");
        });
    }
}

// ------------------------------------------------------------------ main loop

impl App {
    fn status_bar(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        if let Some(t) = &self.task {
            ui.horizontal(|ui| {
                let f = if t.total > 0 { t.done as f32 / t.total as f32 } else { 0.0 };
                let secs = t.started.elapsed().as_secs();
                let txt = if secs >= 2 { format!("{}   ({secs} s)", t.text) } else { t.text.clone() };
                ui.add(egui::ProgressBar::new(f).text(txt).desired_width(ui.available_width() - 90.0).animate(true));
                if ui.button("Stop").on_hover_text("Stops after the current file").clicked() {
                    t.cancel.store(true, Ordering::Relaxed);
                }
            });
        } else if let Some((c, s)) = &self.status {
            ui.add(egui::Label::new(RichText::new(s).color(status_color(p, *c))).truncate(true));
        } else {
            ui.label(" ");
        }
    }

    fn report_window(&mut self, ctx: &egui::Context, here: Vp) {
        let Some((title_t, lines, vp)) = self.report.clone() else { return };
        if vp != here {
            return;
        }
        let mut open = true;
        egui::Window::new("Result").open(&mut open).collapsible(false).default_width(600.0).show(ctx, |ui| {
            let p = pal(ui);
            ui.label(RichText::new(&title_t).strong());
            egui::ScrollArea::vertical().max_height(380.0).show(ui, |ui| {
                for l in &lines {
                    let c = if l.starts_with("FAILED") { p.bad } else if l.starts_with("Skipped") { p.warn } else { ui.visuals().text_color() };
                    ui.add(egui::Label::new(RichText::new(l).color(c)).wrap(true));
                }
            });
            if ui.button("Close").clicked() {
                self.report = None;
            }
        });
        if !open {
            self.report = None;
        }
    }

    fn nav(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        ui.add_space(10.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("VAULT").size(22.0).monospace().strong().color(p.accent));
        });
        ui.add_space(12.0);
        let old_warn = self.count_format(1) + self.count_format(2) > 0
            || self.index.as_ref().map(|i| matches!(i.loaded_format, IndexFormat::V1 | IndexFormat::V2)).unwrap_or(false);
        for (t, n) in [
            (Tab::Index, "📇  Index"),
            (Tab::Encrypt, "🔒  Encrypt"),
            (Tab::Restore, "📂  Restore"),
            (Tab::Maintenance, "🛠  Maintenance"),
            (Tab::Settings, "⚙  Settings"),
        ] {
            let txt = if t == Tab::Maintenance && old_warn { format!("{n}  •") } else { n.to_string() };
            let sel = self.tab == t;
            let b = egui::Button::new(RichText::new(txt).size(15.0).color(if sel { p.accent } else { ui.visuals().text_color() }))
                .fill(if sel { p.accent.linear_multiply(0.12) } else { Color32::TRANSPARENT })
                .min_size(egui::vec2(ui.available_width(), 34.0));
            if ui.add(b).clicked() {
                self.tab = t;
            }
        }
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
            ui.add_space(10.0);
            if ui.add_enabled(!self.busy(), egui::Button::new("🔒 Lock").min_size(egui::vec2(ui.available_width(), 32.0))).clicked() {
                self.request_lock("Locked.");
            }
            if self.dirty() && ui.add_enabled(!self.busy(), egui::Button::new(RichText::new("💾 Save index").color(p.warn))
                .min_size(egui::vec2(ui.available_width(), 32.0))).clicked() {
                self.start_save(After::Nothing);
            }
        });
    }

    fn index_viewport(&mut self, ctx: &egui::Context) {
        let id = egui::ViewportId::from_hash_of("vault-index");
        let vb = egui::ViewportBuilder::default()
            .with_title("Vault · Index")
            .with_inner_size([1280.0, 820.0])
            .with_min_inner_size([720.0, 460.0])
            .with_app_id("vault");
        ctx.show_viewport_immediate(id, vb, |ctx, class| {
            if class == egui::ViewportClass::Embedded {
                // Platform cannot open a second window: fall back to the tab.
                self.index_window = false;
                return;
            }
            if ctx.input(|i| i.viewport().close_requested()) {
                self.index_window = false;
            }
            if ctx.input(|i| !i.events.is_empty() || i.pointer.is_moving()) {
                self.last_activity = Instant::now();
            }
            egui::TopBottomPanel::bottom("ix_status").show(ctx, |ui| self.status_bar(ui));
            egui::CentralPanel::default().frame(egui::Frame::none().fill(ctx.style().visuals.panel_fill)).show(ctx, |ui| {
                self.index_view(ui, Vp::Index);
            });
            self.browser_window(ctx, Vp::Index);
            self.report_window(ctx, Vp::Index);
        });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll(ctx);
        self.viewer_window(ctx);
        self.kit_window(ctx);
        if self.mirror_due && !self.busy() {
            self.start_mirror();
        }
        if self.wipe_ui {
            ctx.data_mut(|d| {
                for l in PW_LABELS {
                    d.remove::<egui::text_edit::TextEditState>(pw_id(l));
                }
            });
            self.wipe_ui = false;
        }
        if ctx.input(|i| !i.events.is_empty() || i.pointer.is_moving()) {
            self.last_activity = Instant::now();
        }
        if self.unlocked && !self.busy() && self.last_activity.elapsed() > Duration::from_secs(self.lock_minutes as u64 * 60) {
            self.request_lock("Locked automatically after inactivity.");
        }
        if self.unlocked {
            ctx.request_repaint_after(Duration::from_secs(5));
        }
        if ctx.input(|i| i.viewport().close_requested()) && !self.closing {
            if self.busy() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.set_status(S_WARN, "Wait until the current task is done (or press Stop).");
            } else if self.unlocked && self.dirty() && self.rollback.is_none() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.start_save(After::Close);
            } else {
                self.do_lock("Closing…");
            }
        }
        // Ctrl +/- outside the index changes the interface size.
        if !(self.unlocked && self.tab == Tab::Index && !self.index_window) {
            let (plus, minus) = ctx.input(|i| (i.modifiers.command && (i.key_pressed(egui::Key::Plus) || i.key_pressed(egui::Key::Equals)),
                                               i.modifiers.command && i.key_pressed(egui::Key::Minus)));
            if plus || minus {
                self.ui_scale = (self.ui_scale * if plus { 1.1 } else { 1.0 / 1.1 }).clamp(0.8, 1.6);
                ctx.set_zoom_factor(self.ui_scale);
                self.save_settings();
            }
        }

        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.add_space(2.0);
            self.status_bar(ui);
            ui.add_space(2.0);
        });

        if !self.unlocked {
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.set_max_width(ui.available_width().min(680.0));
                        ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| self.unlock_screen(ui));
                    });
                });
            });
        } else {
            egui::SidePanel::left("nav").exact_width(178.0).resizable(false)
                .frame(egui::Frame::none().fill(pal_ctx(ctx).panel).inner_margin(egui::Margin::same(10.0)))
                .show(ctx, |ui| self.nav(ui));
            egui::TopBottomPanel::top("header").frame(egui::Frame::none().inner_margin(egui::Margin::symmetric(14.0, 8.0))).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let p = pal(ui);
                    ui.label(RichText::new("Vault folder").color(p.muted).small());
                    ui.label(RichText::new(&self.vault_dir).monospace());
                    if self.scan_rx.is_some() {
                        ui.spinner();
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.index.is_some() {
                            if self.dirty() {
                                badge(ui, "index: unsaved changes", p.warn);
                            } else {
                                badge(ui, "index saved", p.good);
                            }
                        }
                        badge(ui, match self.strength {
                            KeyStrength::Lite => "lite keys",
                            KeyStrength::Standard => "standard keys",
                            KeyStrength::Paranoid => "paranoid keys",
                        }, p.muted);
                    });
                });
            });
            egui::CentralPanel::default().frame(egui::Frame::none().inner_margin(egui::Margin::same(if self.tab == Tab::Index { 0.0 } else { 16.0 })))
                .show(ctx, |ui| match self.tab {
                    Tab::Index => {
                        if self.index_window {
                            ui.add_space(60.0);
                            ui.vertical_centered(|ui| {
                                title(ui, "The index is open in its own window");
                                hint(ui, "You can zoom there with Ctrl + mouse wheel, and keep this window for encrypting and restoring.");
                                ui.add_space(10.0);
                                if primary(ui, true, "Show index window").clicked() {
                                    ctx.send_viewport_cmd_to(egui::ViewportId::from_hash_of("vault-index"), egui::ViewportCommand::Focus);
                                }
                                if ui.button("Show the index here instead").clicked() {
                                    self.index_window = false;
                                }
                            });
                        } else {
                            ui.horizontal(|ui| {
                                ui.add_space(8.0);
                                if self.index.is_some() && ui.button("🗖 Open in own window").on_hover_text("Bigger overview, with zoom").clicked() {
                                    self.index_window = true;
                                }
                            });
                            self.index_view(ui, Vp::Main);
                        }
                    }
                    Tab::Encrypt => {
                        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                            ui.set_max_width(ui.available_width().min(980.0));
                            self.encrypt_tab(ui)
                        });
                    }
                    Tab::Restore => {
                        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                            ui.set_max_width(ui.available_width().min(980.0));
                            self.restore_tab(ui)
                        });
                    }
                    Tab::Maintenance => {
                        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                            ui.set_max_width(ui.available_width().min(980.0));
                            self.maintenance_tab(ui)
                        });
                    }
                    Tab::Settings => {
                        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                            ui.set_max_width(ui.available_width().min(980.0));
                            self.settings_tab(ui, ctx)
                        });
                    }
                });
            if self.index_window && self.unlocked {
                self.index_viewport(ctx);
            }
        }
        if let Some((seen, now)) = self.rollback {
            egui::Window::new("Warning: older index").collapsible(false).resizable(false).default_width(470.0)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
                    let p = pal(ui);
                    ui.label(RichText::new("This index is OLDER than the one you last used on this computer.").strong().color(p.bad));
                    ui.label(format!("It was saved {now} time(s); you have already seen version {seen}."));
                    hint(ui, "Someone with access to the vault folder may have put back an older copy, for example to make \
                              recently added dossiers disappear or deleted ones come back. If you restored an old backup \
                              yourself, this is expected. Nothing is saved until you choose.");
                    ui.horizontal(|ui| {
                        if ui.button(RichText::new("Lock now").color(p.bad)).clicked() {
                            self.rollback = None;
                            self.do_lock("Locked after an older index was found.");
                        }
                        if ui.button("I restored it myself, continue").clicked() {
                            if let Some(ix) = &self.index {
                                let key = std::fs::canonicalize(&self.index_path).unwrap_or_else(|_| PathBuf::from(&self.index_path))
                                    .to_string_lossy().into_owned();
                                self.generations.insert(key, ix.generation());
                                self.save_settings();
                            }
                            self.rollback = None;
                        }
                    });
                });
        }
        self.report_window(ctx, Vp::Main);
        self.browser_window(ctx, Vp::Main);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.close_viewer();
        self.wipe_opened();
        // Last resort (e.g. window killed while unsaved): save synchronously.
        if self.unlocked && self.dirty() && self.rollback.is_none() {
            if let (Some(c), Some(ix)) = (self.creds.clone(), self.index.as_mut()) {
                let _ = ix.save(&c, self.strength.kdf());
            }
        }
        if self.unlocked {
            self.do_lock("Closed.");
        }
    }
}

fn pal_ctx(ctx: &egui::Context) -> &'static Pal {
    if ctx.style().visuals.dark_mode { &DARK } else { &LIGHT }
}
