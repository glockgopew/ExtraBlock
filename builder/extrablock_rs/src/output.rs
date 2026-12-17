use crate::config::{resolve_confined_path, OutputFormat};
use crate::dns_cache::atomic_replace;
use crate::fetch::unique_tmp_path;
use crate::error::Result;
use crate::ui::format_commas;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// Format a single domain according to `output_format`.
pub fn format_domain(domain: &str, output_format: OutputFormat) -> String {
    match output_format {
        OutputFormat::Adblock => format!("||{domain}^"),
        OutputFormat::Hosts => format!("0.0.0.0 {domain}"),
        OutputFormat::Domains => domain.to_string(),
    }
}

/// Atomically write a blocklist file and return its byte size.
#[allow(clippy::too_many_arguments)]
pub fn write_blocklist_file(
    output_path: &Path,
    domains: &[String],
    output_format: OutputFormat,
    include_header: bool,
    header_lines: &[String],
    regex_rules: Option<&[String]>,
    allow_domains: Option<&[String]>,
) -> Result<u64> {
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = unique_tmp_path(output_path, "blocklist.txt");

    let write_res = (|| -> std::io::Result<u64> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        let mut writer = BufWriter::with_capacity(256 * 1024, file);
        if include_header && !header_lines.is_empty() {
            for line in header_lines {
                writer.write_all(line.as_bytes())?;
                writer.write_all(b"\n")?;
            }
        }
        match output_format {
            OutputFormat::Adblock => {
                for d in domains {
                    writer.write_all(b"||")?;
                    writer.write_all(d.as_bytes())?;
                    writer.write_all(b"^\n")?;
                }
            }
            OutputFormat::Hosts => {
                for d in domains {
                    writer.write_all(b"0.0.0.0 ")?;
                    writer.write_all(d.as_bytes())?;
                    writer.write_all(b"\n")?;
                }
            }
            OutputFormat::Domains => {
                for d in domains {
                    writer.write_all(d.as_bytes())?;
                    writer.write_all(b"\n")?;
                }
            }
        }
        if let Some(rules) = regex_rules {
            for r in rules {
                writer.write_all(r.as_bytes())?;
                writer.write_all(b"\n")?;
            }
        }
        if let Some(allows) = allow_domains {
            for a in allows {
                writer.write_all(b"@@||")?;
                writer.write_all(a.as_bytes())?;
                writer.write_all(b"^\n")?;
            }
        }
        writer.flush()?;
        writer.get_ref().sync_all()?;
        Ok(writer.get_ref().metadata()?.len())
    })();

    let size_bytes = match write_res {
        Ok(sz) => sz,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
    };
    if let Err(err) = atomic_replace(&tmp_path, output_path, 3, Duration::from_millis(150)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(size_bytes)
}

/// Metadata used to populate ExtraBlock output headers.
#[derive(Debug, Clone)]
pub struct ExtraBlockHeaderMeta<'a> {
    pub list_type: &'a str,
    pub include_header: bool,
    pub timestamp: &'a str,
    pub successful_sources: usize,
    pub total_sources: usize,
    pub total_raw_domains: usize,
    pub total_discarded: usize,
}

/// Write Hosts, Domain, and Adblock files named `ExtraBlock_<Type>_<Format>.txt`.
pub fn write_extrablock_formats(
    output_dir: &Path,
    domains: &[String],
    meta: &ExtraBlockHeaderMeta<'_>,
    regex_rules: Option<&[String]>,
    allow_domains: Option<&[String]>,
) -> Result<Vec<(PathBuf, u64)>> {
    let formats = [
        ("Hosts", OutputFormat::Hosts, "#"),
        ("Domain", OutputFormat::Domains, "#"),
        ("Adblock", OutputFormat::Adblock, "!"),
    ];
    let mut written = Vec::with_capacity(formats.len());

    for (label, fmt, c_prefix) in formats {
        let filename = format!("ExtraBlock_{}_{}.txt", meta.list_type, label);
        let label_tag = format!("ExtraBlock_{}_{}", meta.list_type, label);
        let out_path = resolve_confined_path(output_dir, &[&filename], &label_tag)?;
        let header_lines = if meta.include_header {
            vec![
                format!("{c_prefix} ExtraBlock {} List", meta.list_type),
                format!("{c_prefix} Generated: {}", meta.timestamp),
                format!(
                    "{c_prefix} Sources merged: {}/{}",
                    meta.successful_sources, meta.total_sources
                ),
                format!(
                    "{c_prefix} Total domains parsed: {}",
                    format_commas(meta.total_raw_domains)
                ),
                format!(
                    "{c_prefix} Total discarded (dupes, dead domains): {}",
                    format_commas(meta.total_discarded)
                ),
                format!(
                    "{c_prefix} Remaining domains (output): {}",
                    format_commas(domains.len())
                ),
                format!("{c_prefix} Format: {}", fmt.as_str()),
                format!("{c_prefix} License: GPL-3.0"),
                String::new(),
            ]
        } else {
            Vec::new()
        };

        let is_adblock = fmt == OutputFormat::Adblock;
        let size_bytes = write_blocklist_file(
            &out_path,
            domains,
            fmt,
            meta.include_header,
            &header_lines,
            if is_adblock { regex_rules } else { None },
            if is_adblock { allow_domains } else { None },
        )?;
        written.push((out_path, size_bytes));
    }

    Ok(written)
}

/// Package one or more generated output files into a ZIP archive atomically.
pub fn write_bundle_zip(zip_path: &Path, files: &[PathBuf]) -> Result<u64> {
    if let Some(parent) = zip_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = unique_tmp_path(zip_path, "bundle.zip");

    let res = (|| -> Result<u64> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        let buf_file = BufWriter::with_capacity(256 * 1024, file);
        let mut zip = ZipWriter::new(buf_file);
        let options = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .compression_level(Some(1))
            .large_file(true);
        let mut seen_names: HashSet<String> = HashSet::with_capacity(files.len());
        for f in files {
            let src = match File::open(f) {
                Ok(fh) => fh,
                Err(_) => return Err(crate::error::CombinerError::FileNotFound(f.clone())),
            };
            if !src.metadata()?.is_file() {
                return Err(crate::error::CombinerError::FileNotFound(f.clone()));
            }
            let name = f
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "blocklist.txt".to_string());
            if !seen_names.insert(name.clone()) {
                continue;
            }
            zip.start_file(name, options)?;
            let mut reader = BufReader::with_capacity(256 * 1024, src);
            std::io::copy(&mut reader, &mut zip)?;
        }
        let mut buf_file = zip.finish()?;
        buf_file.flush()?;
        Ok(buf_file.get_ref().metadata()?.len())
    })();

    let size_bytes = match res {
        Ok(sz) => sz,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };
    if let Err(err) = atomic_replace(&tmp_path, zip_path, 3, Duration::from_millis(150)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(size_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn format_domain_all_variants() {
        assert_eq!(format_domain("ads.example", OutputFormat::Domains), "ads.example");
        assert_eq!(format_domain("ads.example", OutputFormat::Hosts), "0.0.0.0 ads.example");
        assert_eq!(format_domain("ads.example", OutputFormat::Adblock), "||ads.example^");
    }

    #[test]
    fn write_extrablock_formats_creates_three_files() {
        let dir = TempDir::new().unwrap();
        let meta = ExtraBlockHeaderMeta {
            list_type: "Plus",
            include_header: true,
            timestamp: "2026-12-15 10:00:00 UTC",
            successful_sources: 2,
            total_sources: 2,
            total_raw_domains: 100,
            total_discarded: 10,
        };
        let written = write_extrablock_formats(
            dir.path(),
            &["ads.example".into(), "tracker.example".into()],
            &meta,
            Some(&["/ad\\d+\\.example/".into()]),
            Some(&["ok.example".into()]),
        )
        .unwrap();
        assert_eq!(written.len(), 3);
        let adblock_text =
            fs::read_to_string(dir.path().join("ExtraBlock_Plus_Adblock.txt")).unwrap();
        assert!(adblock_text.contains("||ads.example^"));
        assert!(adblock_text.contains("/ad\\d+\\.example/"));
        assert!(adblock_text.contains("@@||ok.example^"));

        let hosts_text = fs::read_to_string(dir.path().join("ExtraBlock_Plus_Hosts.txt")).unwrap();
        assert!(hosts_text.contains("0.0.0.0 ads.example"));
        assert!(!hosts_text.contains("@@||ok.example^"));
    }
}
