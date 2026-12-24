use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

pub const RESUME_BLOCK_ALIGNMENT: u64 = 1024 * 1024; // 1 MiB

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartJournal {
    pub transfer_id: String,
    pub file_id: String,
    pub rel_path: String,
    pub expected_size: u64,
    pub mime: String,
    pub modified: u64,
}

pub fn sanitize_relative_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err("Empty path".into());
    }
    let normalized_slash = raw.replace('\\', "/");
    let path = Path::new(&normalized_slash);
    if path.is_absolute() || normalized_slash.starts_with('/') {
        return Err("Absolute paths are forbidden".into());
    }

    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(os_str) => {
                let s = os_str.to_string_lossy().nfc().collect::<String>();
                let sanitized = sanitize_segment(&s);
                if sanitized.is_empty() {
                    return Err("Invalid empty path segment".into());
                }
                clean.push(sanitized);
            }
            Component::CurDir => {}
            _ => return Err("Parent or root traversal is forbidden".into()),
        }
    }

    if clean.as_os_str().is_empty() {
        return Err("Path resolved to empty".into());
    }
    Ok(clean)
}

pub fn sanitize_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for ch in segment.chars() {
        if ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim_end_matches([' ', '.']);
    if trimmed.is_empty() {
        return "_".to_string();
    }

    let stem = trimmed.split('.').next().unwrap_or(trimmed).to_ascii_uppercase();
    let is_reserved = matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );

    if is_reserved {
        format!("_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

pub fn category_subfolder(mime: &str, file_name: &str) -> &'static str {
    let lower_mime = mime.to_ascii_lowercase();
    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if ext == "apk" || lower_mime == "application/vnd.android.package-archive" {
        "APKs"
    } else if lower_mime.starts_with("image/")
        || matches!(ext.as_str(), "jpg" | "jpeg" | "png" | "gif" | "webp" | "heic" | "bmp")
    {
        "Images"
    } else if lower_mime.starts_with("video/")
        || matches!(ext.as_str(), "mp4" | "mkv" | "mov" | "avi" | "webm")
    {
        "Videos"
    } else if lower_mime.starts_with("audio/")
        || matches!(ext.as_str(), "mp3" | "wav" | "flac" | "ogg" | "m4a" | "aac")
    {
        "Audio"
    } else if lower_mime.starts_with("text/")
        || lower_mime.contains("pdf")
        || lower_mime.contains("document")
        || lower_mime.contains("spreadsheet")
        || lower_mime.contains("presentation")
        || matches!(
            ext.as_str(),
            "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md" | "csv"
        )
    {
        "Documents"
    } else {
        "Other"
    }
}

pub fn resolve_destination_path(
    base_dir: &Path,
    auto_sort: bool,
    rel_path: &Path,
    mime: &str,
) -> PathBuf {
    let is_folder_tree = rel_path.components().count() > 1;
    let target = if !auto_sort || is_folder_tree {
        base_dir.join(rel_path)
    } else {
        let name = rel_path.to_string_lossy();
        let sub = category_subfolder(mime, &name);
        base_dir.join(sub).join(rel_path)
    };
    deduplicate_path(target)
}

pub fn deduplicate_path(path: PathBuf) -> PathBuf {
    if !path.exists() {
        return path;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let ext = path.extension().and_then(|e| e.to_str());

    for idx in 1..10_000 {
        let candidate_name = match ext {
            Some(e) => format!("{stem} ({idx}).{e}"),
            None => format!("{stem} ({idx})"),
        };
        let candidate = parent.join(candidate_name);
        if !candidate.exists() {
            return candidate;
        }
    }
    path
}

pub fn part_paths(base_dir: &Path, transfer_id: &str, file_id: &str) -> (PathBuf, PathBuf) {
    let staging = base_dir.join(".wiflyly_tmp");
    let _ = fs::create_dir_all(&staging);
    let safe_tid = sanitize_segment(transfer_id);
    let safe_fid = sanitize_segment(file_id);
    let part = staging.join(format!("{safe_tid}_{safe_fid}.wfpart"));
    let journal = staging.join(format!("{safe_tid}_{safe_fid}.wfjournal"));
    (part, journal)
}

pub fn prepare_resume_offset(part_path: &Path) -> std::io::Result<u64> {
    if !part_path.exists() {
        return Ok(0);
    }
    let len = fs::metadata(part_path)?.len();
    let aligned = (len / RESUME_BLOCK_ALIGNMENT) * RESUME_BLOCK_ALIGNMENT;
    if aligned != len {
        let f = OpenOptions::new().write(true).open(part_path)?;
        f.set_len(aligned)?;
    }
    Ok(aligned)
}

pub fn hash_prefix(path: &Path, byte_count: u64) -> std::io::Result<Sha256> {
    let mut hasher = Sha256::new();
    if byte_count == 0 {
        return Ok(hasher);
    }
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(0))?;
    let mut remaining = byte_count;
    let mut buf = vec![0u8; 256 * 1024];
    while remaining > 0 {
        let to_read = (remaining.min(buf.len() as u64)) as usize;
        let n = file.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Prefix shorter than expected offset",
            ));
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(hasher)
}

pub fn finalize_part_file(part_path: &Path, journal_path: &Path, final_dest: &Path) -> std::io::Result<()> {
    if let Some(parent) = final_dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::rename(part_path, final_dest)?;
    let _ = fs::remove_file(journal_path);
    Ok(())
}

pub fn cleanup_part_file(part_path: &Path, journal_path: &Path) {
    let _ = fs::remove_file(part_path);
    let _ = fs::remove_file(journal_path);
}
