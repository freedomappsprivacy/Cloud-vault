//! Small preview photo of a dossier. Only stored inside the encrypted index.
//!
//! Which photo:
//! 1. an image with (almost) the same name as the dossier,
//!    e.g. "Jaap Jansen.jpg" or "jaap_jansen.png" in folder "Jaap Jansen";
//! 2. otherwise the first image in the dossier (like the old apps did).

use crate::pack::{Item, Job};
use std::io::Cursor;

const EXT: [&str; 3] = ["jpg", "jpeg", "png"];
const MAX_SOURCE: u64 = 40 * 1024 * 1024;

/// Preview photo setting. `px == 0` means: no photos.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThumbCfg {
    pub px: u32,
    pub quality: u8,
}

impl ThumbCfg {
    pub const DEFAULT: ThumbCfg = ThumbCfg { px: 96, quality: 70 };
    /// Menu choices: (pixels, approximate size per photo).
    pub const CHOICES: [(u32, &'static str); 5] =
        [(0, "Off"), (64, "64 px, ~2 KB"), (96, "96 px, ~3 KB"), (128, "128 px, ~5 KB"), (192, "192 px, ~10 KB")];
}

fn norm(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

fn is_image(it: &Item) -> bool {
    it.abs
        .extension()
        .map(|e| EXT.contains(&e.to_string_lossy().to_lowercase().as_str()))
        .unwrap_or(false)
        && it.size <= MAX_SOURCE
}

/// Picks the photo using the rules above.
pub fn pick<'a>(job: &'a Job) -> Option<&'a Item> {
    let want = norm(&job.name);
    let same = job.items.iter().filter(|i| is_image(i)).find(|i| {
        let stem = i.abs.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        !want.is_empty() && norm(&stem) == want
    });
    same.or_else(|| job.items.iter().find(|i| is_image(i)))
}

pub fn first_thumbnail(job: &Job, cfg: ThumbCfg) -> Option<Vec<u8>> {
    if cfg.px == 0 {
        return None;
    }
    let it = pick(job)?;
    let mut b = Vec::new();
    use std::io::Read;
    crate::pack::open_nofollow(&it.abs).ok()?.take(50 << 20).read_to_end(&mut b).ok()?;
    make(&b, cfg)
}

pub fn make(bytes: &[u8], cfg: ThumbCfg) -> Option<Vec<u8>> {
    if cfg.px == 0 {
        return None;
    }
    // Strict limits: a crafted image (e.g. 50000 x 50000 pixels in a small
    // file) must not use lots of memory while making a 96 px preview.
    let mut r = image::io::Reader::new(std::io::Cursor::new(bytes)).with_guessed_format().ok()?;
    let mut lim = image::io::Limits::default();
    lim.max_image_width = Some(12_000);
    lim.max_image_height = Some(12_000);
    lim.max_alloc = Some(160 << 20);
    r.limits(lim);
    let img = r.decode().ok()?;
    let t = img.resize_to_fill(cfg.px, cfg.px, image::imageops::FilterType::Triangle).to_rgb8();
    let mut out = Cursor::new(Vec::new());
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, cfg.quality.clamp(30, 95)).encode_image(&t).ok()?;
    Some(out.into_inner())
}
