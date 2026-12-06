//! Optional features in the GUI: change passwords, recovery kit, access log,
//! retention, second location, and viewing a file without restoring it.

use super::*;

/// Files Vault can show itself (in memory, nothing on disk).
pub(super) fn viewable(path: &str) -> Option<ViewKind> {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "webp" | "tif" | "tiff" => Some(ViewKind::Image),
        "txt" | "md" | "csv" | "json" | "xml" | "log" | "ini" | "cfg" | "html" | "htm" | "rtf" | "yaml" | "yml" | "tsv" => Some(ViewKind::Text),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ViewKind {
    Image,
    Text,
}

pub(super) struct Viewer {
    pub title: String,
    pub kind: ViewKind,
    pub data: Zeroizing<Vec<u8>>,
    pub tex: Option<egui::TextureHandle>,
    pub text: Option<Zeroizing<String>>,
    pub err: Option<String>,
}

pub(super) const VIEW_MAX: u64 = 64 << 20;

/// A folder in RAM for "Open in another app": /dev/shm or the user's runtime
/// folder (both are memory, never written to disk), private (0700).
fn ram_dir(need: u64) -> Result<PathBuf, String> {
    let cands = [std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from), Some(PathBuf::from("/dev/shm"))];
    for c in cands.into_iter().flatten() {
        if !c.is_dir() {
            continue;
        }
        let free = free_bytes(&c);
        if free > need + (64 << 20) {
            let d = c.join(format!("vault-open-{}", uuid::Uuid::new_v4()));
            if pack::mkdirs_private(&d).is_ok() {
                return Ok(d);
            }
        }
    }
    Err("there is no room in memory for a temporary copy of this file; restore it instead".into())
}

fn free_bytes(p: &Path) -> u64 {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else { return 0 };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: valid C string and zeroed out-struct.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return 0;
    }
    st.f_bavail as u64 * st.f_frsize as u64
}

impl App {
    // ------------------------------------------------------------ viewing

    pub(super) fn start_view(&mut self, token: String, entry: String, size: u64, external: bool, vp: Vp) {
        let vf = PathBuf::from(&self.vault_dir).join(format!("{token}.vault"));
        let dossier = self.dossiers.iter().find(|d| d.files.iter().any(|f| f.token == token)).map(|d| d.name.clone()).unwrap_or_default();
        if let Some(ix) = self.index.as_mut() {
            ix.log(if external { "open in other app" } else { "view" }, &dossier, &entry);
        }
        let creds = self.creds();
        let v1 = self.v1.order();
        let temp = self.temp.clone();
        let title = entry.clone();
        if external {
            let dir = match ram_dir(size) {
                Ok(d) => d,
                Err(e) => return self.set_status(S_BAD, e),
            };
            self.opened.push(dir.clone());
            self.spawn(Kind::Work, false, vp, After::Nothing, move |_, _, prog| {
                prog(0, 1, &format!("Opening {title}…"));
                let base = Path::new(&entry).file_name().map(|s| s.to_os_string()).unwrap_or_else(|| "file".into());
                let path = dir.join(base);
                let r = (|| -> anyhow::Result<String> {
                    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
                    ops::extract_one(&vf, &entry, &creds, &v1, &temp, &mut f, u64::MAX)?;
                    drop(f);
                    std::process::Command::new("xdg-open").arg(&path).stdin(std::process::Stdio::null())
                        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn()?;
                    Ok(format!("Opened {title} in another app. The temporary copy (in memory) is wiped when you lock Vault."))
                })();
                Outcome::new(None, r)
            });
        } else {
            let kind = viewable(&entry).unwrap_or(ViewKind::Text);
            self.spawn(Kind::Work, false, vp, After::Nothing, move |_, _, prog| {
                prog(0, 1, &format!("Opening {title}…"));
                let mut buf = Vec::new();
                let r = ops::extract_one(&vf, &entry, &creds, &v1, &temp, &mut buf, VIEW_MAX);
                let mut o = Outcome::new(None, r.map(|_| String::new()));
                o.view = Some((title, kind, Zeroizing::new(buf)));
                o
            });
        }
    }

    pub(super) fn viewer_window(&mut self, ctx: &egui::Context) {
        let Some(v) = self.viewer.as_mut() else { return };
        if v.tex.is_none() && v.text.is_none() && v.err.is_none() {
            match v.kind {
                ViewKind::Image => match image::load_from_memory(&v.data) {
                    Ok(img) => {
                        let rgba = img.to_rgba8();
                        let size = [rgba.width() as usize, rgba.height() as usize];
                        let mut px = Zeroizing::new(rgba.into_raw());
                        let ci = egui::ColorImage::from_rgba_unmultiplied(size, &px);
                        px.zeroize();
                        v.tex = Some(ctx.load_texture("vault-view", ci, egui::TextureOptions::LINEAR));
                    }
                    Err(e) => v.err = Some(format!("cannot show this picture: {e}")),
                },
                ViewKind::Text => {
                    let n = v.data.len().min(4 << 20);
                    v.text = Some(Zeroizing::new(String::from_utf8_lossy(&v.data[..n]).into_owned()));
                }
            }
            v.data.zeroize();
        }
        let mut open = true;
        let title = v.title.clone();
        egui::Window::new(format!("View: {title}")).id(egui::Id::new("vault_viewer")).open(&mut open).resizable(true)
            .default_size([760.0, 560.0]).show(ctx, |ui| {
                hint(ui, "Shown from memory only; nothing is written to disk. Closed and wiped when you lock.");
                ui.separator();
                if let Some(e) = &v.err {
                    ui.colored_label(pal(ui).bad, e);
                } else if let Some(t) = &v.tex {
                    egui::ScrollArea::both().show(ui, |ui| {
                        let s = t.size_vec2();
                        let scale = (ui.available_width() / s.x).min(1.0);
                        ui.image((t.id(), s * scale));
                    });
                } else if let Some(t) = &v.text {
                    egui::ScrollArea::both().show(ui, |ui| {
                        ui.add(egui::Label::new(RichText::new(t.as_str()).monospace()).selectable(true));
                    });
                }
            });
        if !open {
            self.close_viewer();
        }
    }

    pub(super) fn close_viewer(&mut self) {
        if let Some(mut v) = self.viewer.take() {
            v.data.zeroize();
            if let Some(t) = v.text.as_mut() {
                t.zeroize();
            }
        }
    }

    /// Wipes the temporary copies made for "Open in another app".
    pub(super) fn wipe_opened(&mut self) {
        for d in self.opened.drain(..) {
            if let Ok(rd) = std::fs::read_dir(&d) {
                let files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| ops::regular_file(p)).collect();
                let _ = ops::wipe_files(&files, &mut |_, _, _| {});
            }
            let _ = std::fs::remove_dir(&d);
        }
    }

    // ------------------------------------------------------------ settings card

    pub(super) fn options_card(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            section(ui, "Optional features");
            hint(ui, "All off by default. Switch on what fits how you use Vault.");
            ui.add_space(4.0);
            match self.index.as_mut() {
                Some(ix) => {
                    let mut log = ix.access_log_on();
                    if ui.checkbox(&mut log, "Access log for this vault").changed() {
                        let _ = ix.set_option("access_log", if log { "1" } else { "0" });
                        self.mark_changed();
                    }
                    hint(ui, "Records when a dossier is restored, viewed, deleted, and when passwords change. Kept encrypted \
                              inside the index. Useful where that is required (healthcare, client files). See Maintenance.");
                    let mut y = self.index.as_ref().map(|i| i.retention_years()).unwrap_or(0);
                    ui.horizontal(|ui| {
                        ui.label("Retention reminder after");
                        if ui.add(egui::DragValue::new(&mut y).clamp_range(0..=99)).changed() {
                            if let Some(ix) = self.index.as_mut() {
                                let _ = ix.set_option("retention_years", &y.to_string());
                            }
                            self.mark_changed();
                        }
                        ui.label("years (0 = off)");
                    });
                    hint(ui, "Marks dossiers not changed for that long, in the index window ('Past retention'). Nothing is \
                              deleted automatically. Example: Dutch medical records are generally kept 20 years.");
                }
                None => hint(ui, "Unlock with all three passwords to set the access log and retention reminder."),
            }
            ui.add_space(4.0);
            if ui.checkbox(&mut self.allow_external, "Allow 'Open in other app'").changed() {
                self.save_settings();
            }
            hint(ui, "Lets you open a single file (PDF, video, document) in its normal app. The file is put in a private \
                      folder in memory (not on disk) and wiped when you lock. Note: the other app may keep its own copies \
                      (recent files, previews). Pictures and text can always be viewed inside Vault, without this.");
            ui.add_space(6.0);
            section(ui, "Second location");
            ui.horizontal(|ui| {
                ui.label("Folder");
                ui.add(egui::TextEdit::singleline(&mut self.mirror_dir).hint_text("another disk, a USB stick or a cloud folder")
                    .desired_width((ui.available_width() - 10.0).max(80.0)));
            });
            ui.horizontal(|ui| {
                if ui.checkbox(&mut self.mirror_auto, "copy automatically after every change").changed() {
                    self.save_settings();
                }
                if ui.add_enabled(!self.busy() && !self.mirror_dir.trim().is_empty(), egui::Button::new("Copy now")).clicked() {
                    self.save_settings();
                    self.start_mirror();
                }
            });
            hint(ui, "Copies the vault files, the index, its backups and the recovery kit there. Everything is already \
                      encrypted, so a cloud folder is fine. One way only: nothing is ever deleted there.");
        });
    }

    pub(super) fn start_mirror(&mut self) {
        let dest = PathBuf::from(self.mirror_dir.trim());
        let vd = PathBuf::from(&self.vault_dir);
        let ixp = self.index_file();
        self.mirror_due = false;
        self.spawn(Kind::Mirror, false, Vp::Main, After::Nothing, move |_, cancel, prog| {
            let r = ops::mirror(&vd, ixp.as_deref(), &dest, Some(cancel), prog).map(|rep| {
                let mut l = vec![format!("Second location: {} copied, {} already there ({}).", rep.copied, rep.unchanged, dest.display())];
                l.extend(rep.failed.iter().map(|f| format!("FAILED: {f}")));
                l.join("\n")
            });
            Outcome::new(None, r)
        });
    }

    // ------------------------------------------------------------ maintenance cards

    pub(super) fn rekey_card(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            section(ui, "Change passwords");
            if !self.creds.as_ref().map(|c| c.has_pw3()).unwrap_or(false) || self.index.is_none() {
                hint(ui, "Unlock with all three passwords to change them.");
                return;
            }
            hint(ui, "Encrypts every vault file, the index and its backups again with new passwords. Each file is checked \
                      before it replaces the old one. Safe to stop: unlock with the OLD passwords and run it again to finish.");
            let show = self.show_pw;
            pw_field(ui, "New password 1", &mut self.rk[0], show, true);
            pw_field(ui, "  repeat 1", &mut self.rk[1], show, false);
            pw_field(ui, "New password 2", &mut self.rk[2], show, true);
            pw_field(ui, "  repeat 2", &mut self.rk[3], show, false);
            pw_field(ui, "New password 3", &mut self.rk[4], show, true);
            pw_field(ui, "  repeat 3", &mut self.rk[5], show, false);
            ui.checkbox(&mut self.rk_confirm, "I have a backup copy of the vault folder, and the new passwords written down");
            let filled = self.rk.iter().all(|s| !s.is_empty());
            if primary(ui, !self.busy() && filled && self.rk_confirm, "Change passwords").clicked() {
                self.start_rekey();
            }
        });
    }

    fn start_rekey(&mut self) {
        if self.rk[0] != self.rk[1] || self.rk[2] != self.rk[3] || self.rk[4] != self.rk[5] {
            return self.set_status(S_BAD, "The repeated passwords do not match.");
        }
        let new = Creds::new(self.rk[0].as_bytes(), self.rk[2].as_bytes(), self.rk[4].as_bytes());
        if let Err(e) = ops::check_new_passwords(&new.passwords(), true) {
            return self.set_status(S_BAD, format!("{e:#}"));
        }
        for s in self.rk.iter_mut() {
            s.zeroize();
        }
        self.rk_confirm = false;
        if let Some(ix) = self.index.as_mut() {
            ix.log("change passwords", "", "started");
        }
        let old = self.creds();
        let vd = PathBuf::from(&self.vault_dir);
        let kdf = self.kdf();
        self.spawn(Kind::Work, true, Vp::Main, After::Nothing, move |mut ix, cancel, prog| {
            let Some(i) = ix.as_mut() else { return Outcome::new(ix, Err(anyhow::anyhow!("no index"))) };
            let r = ops::change_passwords(&vd, i, &old, &new, kdf, Some(cancel), prog);
            let ok = matches!(&r, Ok(rep) if rep.failed.is_empty());
            if ok {
                i.log("change passwords", "", "finished");
                let _ = i.save(&new, kdf);
            }
            let msg = r.map(|rep| {
                let mut l = vec![format!("{} file(s) encrypted with the new passwords ({} were already done), {} index backup(s).",
                                         rep.rekeyed, rep.already_done, rep.backups_rekeyed)];
                if !rep.failed.is_empty() {
                    l.push("NOT FINISHED. Keep using the OLD passwords and run 'Change passwords' again:".into());
                    l.extend(rep.failed.iter().map(|f| format!("FAILED: {f}")));
                } else {
                    l.push("Done. From now on, use the NEW passwords.".into());
                }
                if rep.kit_removed {
                    l.push("The recovery kit held the old passwords and was removed: make a new one.".into());
                }
                let leftovers: Vec<_> = rep.left_under_old.iter().filter(|p| p.exists()).collect();
                if !leftovers.is_empty() {
                    l.push(format!("{} old file(s) still under the OLD passwords (old-format copies): wipe them in Maintenance \
                                    if the old passwords may be known to someone.", leftovers.len()));
                }
                l.join("\n")
            });
            let mut o = Outcome::new(ix, msg);
            if ok {
                o.new_creds = Some(new);
            }
            o
        });
    }

    pub(super) fn kit_card(&mut self, ui: &mut egui::Ui) {
        card(ui, |ui| {
            section(ui, "Recovery kit (optional)");
            let vd = PathBuf::from(&self.vault_dir);
            match crate::recovery::kit_info(&vd) {
                Some((t, n)) => hint(ui, format!("This vault has a recovery kit: any {t} of {n} shares recover the passwords.")),
                None => hint(ui, "No recovery kit yet."),
            }
            hint(ui, "Splits a recovery key over several trusted people (Shamir's secret sharing). Each gets one share, a \
                      line of text. Together, enough of them can recover the three passwords; fewer learn nothing. For \
                      when you forget them, or something happens to you. The kit (recovery.kit) is stored encrypted in \
                      the vault folder. Making a new kit makes the old shares useless.");
            if !self.creds.as_ref().map(|c| c.has_pw3()).unwrap_or(false) {
                hint(ui, "Unlock with all three passwords to make a kit.");
                return;
            }
            ui.horizontal(|ui| {
                ui.label("Shares needed");
                ui.add(egui::DragValue::new(&mut self.kit_t).clamp_range(2..=self.kit_n.max(2)));
                ui.label("out of");
                ui.add(egui::DragValue::new(&mut self.kit_n).clamp_range(2..=10));
                if self.kit_t > self.kit_n {
                    self.kit_t = self.kit_n;
                }
            });
            if ui.add_enabled(!self.busy(), egui::Button::new("Make recovery kit")).clicked() {
                let c = self.creds();
                let pw = c.passwords();
                match crate::recovery::create_kit(&vd, [pw.pw1, pw.pw2, pw.pw3], self.kit_t, self.kit_n) {
                    Ok(lines) => {
                        if let Some(ix) = self.index.as_mut() {
                            ix.log("recovery kit made", "", &format!("{} of {}", self.kit_t, self.kit_n));
                        }
                        self.kit_lines = Some(lines.into_iter().map(Zeroizing::new).collect());
                    }
                    Err(e) => self.set_status(S_BAD, format!("{e:#}")),
                }
            }
        });
    }

    pub(super) fn kit_window(&mut self, ctx: &egui::Context) {
        let Some(lines) = self.kit_lines.as_ref() else { return };
        let mut open = true;
        let mut copied = None;
        egui::Window::new("Recovery shares").open(&mut open).resizable(true).default_width(720.0).show(ctx, |ui| {
            ui.colored_label(pal(ui).warn, "Give each person ONE share. Do not store them together, and not in the vault folder.");
            hint(ui, "Write each share down or print it. They are shown only now. With enough shares, use \
                      'Forgot passwords?' on the unlock screen.");
            ui.separator();
            for (i, l) in lines.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(format!("Share {}:", i + 1));
                    if ui.button("📋 Copy").clicked() {
                        copied = Some(i);
                    }
                });
                ui.add(egui::Label::new(RichText::new(l.as_str()).monospace()).wrap(true).selectable(true));
                ui.add_space(4.0);
            }
        });
        if let Some(i) = copied {
            let t = lines[i].to_string();
            ctx.output_mut(|o| o.copied_text = t);
            self.set_status(S_WARN, "Share copied. Paste it where it belongs, then copy something else to clear the clipboard.");
        }
        if !open {
            self.kit_lines = None;
        }
    }

    pub(super) fn log_card(&mut self, ui: &mut egui::Ui) {
        let Some(ix) = self.index.as_ref() else { return };
        if !ix.access_log_on() {
            return;
        }
        let rows = ix.access_log(500).unwrap_or_default();
        let mut clear = false;
        card(ui, |ui| {
            ui.horizontal(|ui| {
                section(ui, &format!("Access log ({} newest)", rows.len()));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Clear log").clicked() {
                        clear = true;
                    }
                });
            });
            egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                egui::Grid::new("log_grid").striped(true).num_columns(4).show(ui, |ui| {
                    for (at, a, d, x) in &rows {
                        ui.label(RichText::new(at).monospace().small());
                        ui.label(a);
                        ui.label(d);
                        ui.label(RichText::new(x).small());
                        ui.end_row();
                    }
                });
            });
        });
        if clear {
            if let Some(ix) = self.index.as_mut() {
                let _ = ix.clear_access_log();
                ix.log("log cleared", "", "");
            }
        }
    }

    /// "Forgot passwords?" on the unlock screen.
    pub(super) fn recover_ui(&mut self, ui: &mut egui::Ui) {
        let vd = PathBuf::from(&self.vault_dir);
        let Some((t, n)) = crate::recovery::kit_info(&vd) else { return };
        ui.add_space(6.0);
        egui::CollapsingHeader::new("Forgot passwords? Use recovery shares").show(ui, |ui| {
            hint(ui, format!("Paste at least {t} of the {n} shares, one per line."));
            ui.add(egui::TextEdit::multiline(&mut *self.recover_text).desired_rows(4).desired_width(f32::INFINITY)
                .font(egui::TextStyle::Monospace));
            if ui.button("Recover passwords").clicked() {
                match crate::recovery::recover(&vd, &self.recover_text) {
                    Ok(pw) => {
                        let s = |b: &[u8]| Zeroizing::new(String::from_utf8_lossy(b).into_owned());
                        self.pw1 = s(&pw[0]);
                        self.pw2 = s(&pw[1]);
                        self.pw3 = s(&pw[2]);
                        self.recover_text.zeroize();
                        self.set_status(S_GOOD, "Passwords filled in from the recovery kit. Open the vault, then consider \
                                                 changing the passwords and making a new kit.");
                    }
                    Err(e) => self.set_status(S_BAD, format!("{e:#}")),
                }
            }
        });
    }
}
