//! Where received files go, and what a sender may call them. Mirrors windows/Core/Paths.cs.
//! The Windows naming rules are applied on every system: they are the strictest.

use std::io;
use std::path::{Path, PathBuf};

const INVALID: &[char] = &['<', '>', ':', '"', '/', '\\', '|', '?', '*'];

fn invalid_char(c: char) -> bool {
    (c as u32) < 32 || INVALID.contains(&c)
}

fn is_reserved(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return true;
    }
    let mut rest = stem.chars().skip(3);
    (stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.chars().count() == 4
        && rest.next().is_some_and(|c| "0123456789¹²³".contains(c))
}

/// A file name is repaired rather than refused: phones allow names that Windows does not.
pub fn safe_name(name: Option<&str>) -> String {
    let last = name.unwrap_or("").rsplit(['/', '\\']).next().unwrap_or("");
    let replaced: String = last.chars().map(|c| if invalid_char(c) { '_' } else { c }).collect();
    let mut clean = replaced.trim().trim_end_matches(['.', ' ']).to_string();
    // Most file systems stop at 255 bytes; leave room for " (99)".
    while clean.len() > 240 {
        let ext_at = clean.rfind('.').filter(|&i| clean.len() - i <= 20);
        let (stem, ext) = match ext_at {
            Some(i) => (clean[..i].to_string(), clean[i..].to_string()),
            None => (clean.clone(), String::new()),
        };
        let mut stem = stem;
        stem.pop();
        clean = stem + &ext;
    }
    // Cutting may have left a space at the end.
    clean.truncate(clean.trim_end_matches(['.', ' ']).len());
    if clean.is_empty() {
        "file".into()
    } else if is_reserved(&clean) {
        format!("_{clean}")
    } else {
        clean
    }
}

fn safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s != "."
        && s != ".."
        && !s.chars().any(invalid_char)
        && !s.ends_with('.')
        && !s.ends_with(' ')
        && !is_reserved(s)
}

/// The folder under `root` that a header's "dir" names (root itself when None). Refuses unsafe
/// names and links that already sit in the way. Creates nothing.
pub fn target_folder(root: &Path, dir: Option<&str>) -> io::Result<PathBuf> {
    let Some(dir) = dir else { return Ok(root.to_path_buf()) };
    let parts: Vec<&str> = dir.split('/').collect();
    if !parts.iter().all(|p| safe_segment(p)) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Unsafe folder name"));
    }
    let mut path = root.to_path_buf();
    for part in parts {
        path.push(part);
        // A link or junction already sitting in the download folder could lead anywhere.
        if path.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "A folder is a link to somewhere else"));
        }
    }
    Ok(path)
}

/// Moves the finished part file to `folder/name`, numbering it rather than overwriting anything.
pub fn publish(part: &Path, folder: &Path, name: &str) -> io::Result<PathBuf> {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name, ""),
    };
    for i in 0..10_000 {
        let path = if i == 0 { folder.join(name) } else { folder.join(format!("{stem} ({i}){ext}")) };
        if path.symlink_metadata().is_ok() {
            continue;
        }
        // Reserve the name first so nothing else can take it between the check and the move.
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
        return match std::fs::rename(part, &path) {
            Ok(()) => Ok(path),
            Err(e) => {
                let _ = std::fs::remove_file(&path);
                Err(e)
            }
        };
    }
    Err(io::Error::other("Too many files with that name"))
}

pub fn downloads() -> PathBuf {
    dirs::download_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join("Downloads")))
        .unwrap_or_else(|| PathBuf::from("Downloads"))
}

#[cfg(test)]
mod tests {
    use super::safe_name;

    #[test]
    fn a_cut_name_does_not_end_in_a_space() {
        let long = format!("{} {}", "a".repeat(239), "b".repeat(30));
        assert_eq!(safe_name(Some(&long)), "a".repeat(239));
    }
}
