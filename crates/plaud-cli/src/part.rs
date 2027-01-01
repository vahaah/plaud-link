use anyhow::{anyhow, Result};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct PartSink {
    path: PathBuf,
    file: File,
    pub bytes_written: u64,
    pub len: u64,
}

impl PartSink {
    pub fn open_or_create(path: &Path) -> Result<Self> {
        let existing = std::fs::read(path).unwrap_or_default();
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            bytes_written: 0,
            len: existing.len() as u64,
        })
    }

    pub fn append(&mut self, bytes: &[u8]) -> Result<()> {
        self.file.write_all(bytes)?;
        self.file.flush()?;
        self.bytes_written += bytes.len() as u64;
        self.len += bytes.len() as u64;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

pub fn read_part(path: &Path) -> Result<Vec<u8>> {
    if path.exists() {
        Ok(std::fs::read(path)?)
    } else {
        Ok(Vec::new())
    }
}

pub fn meta_path(part: &Path) -> PathBuf {
    let mut p = part.as_os_str().to_os_string();
    p.push(".meta");
    PathBuf::from(p)
}

pub fn write_meta(part: &Path, device_id: &str, session_id: u32, file_size: u32) -> Result<()> {
    std::fs::write(
        meta_path(part),
        format!("device={device_id}\nsession={session_id}\nsize={file_size}\n"),
    )?;
    Ok(())
}

pub fn read_meta(part: &Path) -> Result<Option<(String, u32, u32)>> {
    let path = meta_path(part);
    if !path.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(path)?;
    let mut device = None;
    let mut session = None;
    let mut size = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("device=") {
            device = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("session=") {
            session = v.parse().ok();
        } else if let Some(v) = line.strip_prefix("size=") {
            size = v.parse().ok();
        }
    }
    match (device, session, size) {
        (Some(d), Some(s), Some(z)) => Ok(Some((d, s, z))),
        _ => Err(anyhow!("invalid partial metadata")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn part_sink_appends_without_rewriting_prior_bytes() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("rec.ogg.part");
        let mut sink = PartSink::open_or_create(&path).unwrap();
        sink.append(&[1, 2, 3]).unwrap();
        sink.append(&[4, 5]).unwrap();
        assert_eq!(sink.bytes_written, 5);
        assert_eq!(std::fs::read(&path).unwrap(), vec![1, 2, 3, 4, 5]);
    }
}
