//! Reading, writing and watching the system clipboard.

use clipboard_rs::common::{RustImage, RustImageData};
use clipboard_rs::{Clipboard, ClipboardContext, ClipboardHandler, ClipboardWatcher, ClipboardWatcherContext};
use flowlink_core::proto::MAX_CLIP;
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Password managers mark secrets with one of these; those are never synced.
const SECRET_MARKS: [&str; 3] = [
    "ExcludeClipboardContentFromMonitorProcessing", // Windows
    "org.nspasteboard.ConcealedType",               // macOS
    "x-kde-passwordManagerHint",                    // Linux
];

pub struct Content {
    pub mime: &'static str,
    pub data: Vec<u8>,
    pub hash: [u8; 32],
}

#[derive(Default)]
struct Echo {
    /// What was last sent or written, so a received clip is not sent straight back.
    last: [u8; 32],
    quiet_until: Option<Instant>,
}

#[derive(Default)]
pub struct Board {
    // Kept alive: on Linux the process that set the clipboard has to keep serving it.
    context: Mutex<Option<ClipboardContext>>,
    echo: Mutex<Echo>,
}

fn image_hash(image: &RustImageData) -> Option<[u8; 32]> {
    // Pixels, not file bytes: the system re-encodes images, so only pixels survive a round trip.
    Some(Sha256::digest(image.to_rgba8().ok()?.as_raw()).into())
}

impl Board {
    fn with<T>(&self, f: impl FnOnce(&ClipboardContext) -> T) -> Option<T> {
        let mut guard = self.context.lock().unwrap();
        if guard.is_none() {
            *guard = ClipboardContext::new().ok();
        }
        guard.as_ref().map(f)
    }

    pub fn read(&self, images: bool) -> Option<Content> {
        for _ in 0..5 {
            let found = self.with(|c| {
                let formats = c.available_formats().ok()?;
                if formats.iter().any(|f| SECRET_MARKS.contains(&f.as_str())) {
                    return Some(None);
                }
                if let Some(text) = c.get_text().ok().filter(|t| !t.is_empty()) {
                    let data = text.into_bytes();
                    let hash = Sha256::digest(&data).into();
                    return Some((data.len() as u64 <= MAX_CLIP).then_some(Content { mime: "text/plain", data, hash }));
                }
                if images {
                    if let Ok(image) = c.get_image() {
                        let hash = image_hash(&image)?;
                        let data = image.to_png().ok()?.get_bytes().to_vec();
                        return Some((data.len() as u64 <= MAX_CLIP).then_some(Content { mime: "image/png", data, hash }));
                    }
                }
                Some(None)
            })?;
            match found {
                Some(result) => return result,
                None => std::thread::sleep(Duration::from_millis(60)), // another app has it open
            }
        }
        None
    }

    /// Puts a received clip on the clipboard.
    pub fn write(&self, mime: &str, data: &[u8]) -> Result<(), String> {
        let image = mime.starts_with("image/");
        let text;
        let (picture, hash) = if image {
            let picture = RustImageData::from_bytes(data).map_err(|_| "it is an unreadable image")?;
            let hash = image_hash(&picture).ok_or("it is an unreadable image")?;
            text = String::new();
            (Some(picture), hash)
        } else {
            let raw = String::from_utf8_lossy(data).replace("\r\n", "\n");
            text = if cfg!(windows) { raw.replace('\n', "\r\n") } else { raw };
            (None, Sha256::digest(text.as_bytes()).into())
        };
        {
            let mut echo = self.echo.lock().unwrap();
            echo.last = hash;
            echo.quiet_until = Some(Instant::now() + Duration::from_millis(800));
        }
        self.with(|c| match picture {
            Some(p) => c.set_image(p),
            None => c.set_text(text),
        })
        .ok_or("the clipboard is not available")?
        .map_err(|_| "another app has the clipboard locked".into())
    }

    /// The new content after a local copy, or None when there is nothing to pass on.
    pub fn changed(&self, images: bool) -> Option<Content> {
        if self.echo.lock().unwrap().quiet_until.is_some_and(|t| Instant::now() < t) {
            return None;
        }
        let content = self.read(images)?;
        let mut echo = self.echo.lock().unwrap();
        if echo.last == content.hash {
            return None;
        }
        echo.last = content.hash;
        Some(content)
    }

    pub fn remember(&self, hash: [u8; 32]) {
        self.echo.lock().unwrap().last = hash;
    }
}

struct Handler<F: FnMut()>(F);

impl<F: FnMut()> ClipboardHandler for Handler<F> {
    fn on_clipboard_change(&mut self) {
        (self.0)()
    }
}

/// Calls `on_change` on a thread of its own, driven by the system's clipboard notifications
/// (macOS has none, so the library looks twice a second there).
pub fn watch(on_change: impl FnMut() + Send + 'static) {
    let _ = std::thread::Builder::new().name("clipboard".into()).spawn(move || {
        if let Ok(mut watcher) = ClipboardWatcherContext::new() {
            watcher.add_handler(Handler(on_change));
            watcher.start_watch();
        }
    });
}
