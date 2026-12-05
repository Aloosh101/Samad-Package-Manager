// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::fs;
#[cfg(test)]
use std::io::{BufRead, BufReader};
use std::io::{Read, Write};
use std::path::Path;

use reqwest::blocking::Client;

use crate::error::{SpmError, SpmResult};

/// A partial download belongs to a URL and an HTTP representation, never just a filename.
#[derive(serde::Serialize, serde::Deserialize)]
struct ResumeState {
    url: String,
    validator: Option<String>,
    total: Option<u64>,
}

fn companion(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    name.into()
}

fn content_range(value: &str) -> Option<(u64, u64, u64)> {
    let (range, total) = value.strip_prefix("bytes ")?.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let (start, end, total) = (start.parse().ok()?, end.parse().ok()?, total.parse().ok()?);
    if start <= end && end < total {
        Some((start, end, total))
    } else {
        None
    }
}

pub(crate) fn retry_download_resumable(
    url: &str,
    output_path: &Path,
    name: &str,
) -> SpmResult<u64> {
    download_archive(url, output_path, name, None)
}

fn download_archive(
    url: &str,
    dest: &Path,
    name: &str,
    expected_size: Option<u64>,
) -> SpmResult<u64> {
    download_archive_expected(url, dest, name, expected_size, None)
}

fn download_archive_expected(
    url: &str,
    dest: &Path,
    name: &str,
    expected_size: Option<u64>,
    expected_candidate: Option<&crate::package::candidate::PackageCandidate>,
) -> SpmResult<u64> {
    use reqwest::header::{
        ACCEPT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, ETAG, IF_RANGE, LAST_MODIFIED, RANGE,
    };
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    // Serialize attempts for the same cache destination, including separate daemon processes.
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(companion(dest, ".download-lock"))?;
    let mut lock = fd_lock::RwLock::new(lock_file);
    let _guard = lock.write()?;
    if let Some(candidate) = expected_candidate {
        if fs::metadata(dest).is_ok_and(|meta| expected_size == Some(meta.len()))
            && fs::read(dest).is_ok_and(|bytes| candidate.verify_bytes(&bytes).is_ok())
        {
            return Ok(fs::metadata(dest)?.len());
        }
    }

    let partial = companion(dest, ".part");
    let metadata = companion(dest, ".part.json");
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(300))
        .no_gzip()
        .no_brotli()
        .no_zstd()
        .build()
        .map_err(|e| SpmError::network(format!("HTTP client: {e}")))?;
    let mut last_error = String::new();
    for attempt in 1..=3 {
        crate::config::repos::jobs::check_cancelled()?;
        let state = fs::read(&metadata)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<ResumeState>(&bytes).ok());
        let resumable = state
            .as_ref()
            .filter(|s| s.url == url && s.validator.is_some());
        let offset = if resumable.is_some() {
            fs::metadata(&partial).map(|m| m.len()).unwrap_or(0)
        } else {
            0
        };
        let mut request = client.get(url).header(ACCEPT_ENCODING, "identity");
        if offset > 0 {
            request = request
                .header(RANGE, format!("bytes={offset}-"))
                .header(IF_RANGE, resumable.unwrap().validator.as_deref().unwrap());
        }
        let mut response = match request.send() {
            Ok(response) => response,
            Err(e) => {
                last_error = e.to_string();
                continue;
            }
        };
        let status = response.status();
        if status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
            // A 416 is not proof that local bytes are complete or authentic.
            if partial.exists() {
                fs::remove_file(&partial)?;
            }
            if metadata.exists() {
                fs::remove_file(&metadata)?;
            }
            last_error = "server rejected resume range".into();
            continue;
        }
        if status != reqwest::StatusCode::OK && status != reqwest::StatusCode::PARTIAL_CONTENT {
            return Err(SpmError::network(format!("HTTP {status} fetching {url}")));
        }
        let validator = response
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.starts_with("W/"))
            .or_else(|| {
                response
                    .headers()
                    .get(LAST_MODIFIED)
                    .and_then(|v| v.to_str().ok())
            })
            .map(str::to_owned);
        let length = response
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let (base, total) = if status == reqwest::StatusCode::PARTIAL_CONTENT {
            let (start, end, total) = response
                .headers()
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(content_range)
                .ok_or_else(|| SpmError::network("Missing or invalid Content-Range"))?;
            if start != offset
                || length.is_some_and(|len| len != end - start + 1)
                || (offset > 0 && resumable.unwrap().total.is_some_and(|old| old != total))
                || (offset > 0
                    && validator
                        .as_ref()
                        .is_some_and(|v| Some(v) != resumable.unwrap().validator.as_ref()))
            {
                return Err(SpmError::network(
                    "Resume response does not match the saved representation",
                ));
            }
            (offset, Some(total))
        } else {
            (0, length)
        };
        if let (Some(expected), Some(actual)) = (expected_size, total) {
            if expected != actual {
                return Err(SpmError::network(
                    "Download size differs from expected package size",
                ));
            }
        }
        let total = total.or(expected_size);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(base == 0)
            .append(base > 0)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&partial)?;
        let state = ResumeState {
            url: url.into(),
            validator,
            total,
        };
        // A stale metadata file must never authorize resumption of a different partial.
        let mut meta_file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&metadata)?;
        meta_file
            .write_all(&serde_json::to_vec(&state).map_err(|e| SpmError::other(e.to_string()))?)?;
        meta_file.sync_all()?;
        let mut progress = crate::output::ProgressBar::with_total(
            format!("Downloading {name}"),
            total.unwrap_or(0),
        );
        progress.tick_by(base);
        let mut received = base;
        let mut buffer = [0u8; 16384];
        let mut interrupted = false;
        loop {
            crate::config::repos::jobs::check_cancelled()?;
            match response.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    received += n as u64;
                    if total.is_some_and(|size| received > size) {
                        return Err(SpmError::network("Download exceeded advertised size"));
                    }
                    file.write_all(&buffer[..n])?;
                    progress.tick_by(n as u64);
                    progress.update();
                }
                Err(e) => {
                    last_error = e.to_string();
                    interrupted = true;
                    break;
                }
            }
        }
        file.sync_all()?;
        if interrupted || total.is_some_and(|size| received != size) {
            last_error = format!("Incomplete download ({received}/{total:?} bytes): {last_error}");
            progress.fail(format!(
                "Transfer interrupted; retained partial (attempt {attempt}/3)"
            ));
            continue;
        }
        // Publish only a complete HTTP representation; callers still verify publisher checksums/signatures.
        drop(file);
        if let Some(candidate) = expected_candidate {
            candidate.verify_bytes(&fs::read(&partial)?)?;
        }
        crate::config::repos::jobs::check_cancelled()?;
        fs::rename(&partial, dest)?;
        fs::remove_file(&metadata)?;
        progress.finish(name);
        return Ok(received);
    }
    Err(SpmError::network(format!(
        "Download of '{name}' failed after 3 attempts: {last_error}"
    )))
}

pub(crate) fn find_deb_in_cache(cache_dir: &str, name: &str) -> SpmResult<String> {
    let entries = fs::read_dir(cache_dir)?;
    let prefix = format!("{name}_");
    for entry in entries {
        let entry = entry?;
        let p = entry.path();
        if let Some(name_str) = p.file_name().and_then(|n| n.to_str()) {
            if name_str.starts_with(&prefix) && name_str.ends_with(".deb") {
                return Ok(p.to_string_lossy().to_string());
            }
        }
    }
    Err(SpmError::other(format!(
        "Deb package for '{name}' not found in cache"
    )))
}

pub fn download_with_progress(url: &str, dest: &Path, total_size: Option<u64>) -> SpmResult<()> {
    let name = dest.file_name().unwrap_or_default().to_string_lossy();
    download_archive(url, dest, &name, total_size).map(|_| ())
}

pub fn download_bytes(url: &str) -> SpmResult<Vec<u8>> {
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(300))
        .build()
        .map_err(|e| SpmError::network(format!("Failed to create HTTP client: {e}")))?;
    let response = client
        .get(url)
        .send()
        .map_err(|e| SpmError::network(format!("Failed to fetch {url}: {e}")))?;
    let status = response.status();
    if !status.is_success() {
        return Err(SpmError::network(format!("HTTP {status} fetching {url}")));
    }
    response
        .bytes()
        .map(|b| b.to_vec())
        .map_err(|e| SpmError::network(format!("Failed to read response body from {url}: {e}")))
}

/// All formats share a digest-addressed cache and mirror-aware transfer path.
pub(crate) fn download_candidate(
    candidate: &crate::package::candidate::PackageCandidate,
) -> SpmResult<std::path::PathBuf> {
    candidate.validate()?;
    let dest = crate::config::paths::archives_dir().join(candidate.cache_name());
    let valid = |path: &Path| -> bool {
        fs::metadata(path).is_ok_and(|meta| meta.len() == candidate.size)
            && fs::read(path).is_ok_and(|bytes| candidate.verify_bytes(&bytes).is_ok())
    };
    if valid(&dest) {
        crate::output::step_success(format!(
            "{} {}: reused verified archive",
            candidate.name, candidate.version
        ));
        return Ok(dest);
    }
    let mut failures = Vec::new();
    for base in &crate::config::repos::mirrors::ordered_bases(&candidate.bases) {
        crate::config::repos::jobs::check_cancelled()?;
        let url = format!("{}/{}", base.trim_end_matches('/'), candidate.path);
        crate::output::step_info(format!(
            "{} {}: downloading from {}",
            candidate.name,
            candidate.version,
            crate::config::repos::health::display_url(base)
        ));
        let started = std::time::Instant::now();
        let transfer = download_archive_expected(
            &url,
            &dest,
            &candidate.name,
            Some(candidate.size),
            Some(candidate),
        );
        crate::config::repos::mirrors::record_attempt(base, started.elapsed(), transfer.is_ok());
        match transfer {
            Ok(_) if valid(&dest) => return Ok(dest),
            Ok(_) => failures.push("Archive size or SHA256 verification failed".to_string()),
            Err(error) => failures.push(
                error
                    .to_string()
                    .replace(&url, &crate::config::repos::health::display_url(&url)),
            ),
        }
        crate::output::step_warn(
            "Archive mirror failed; trying the next verified candidate location",
        );
    }
    Err(SpmError::network(format!(
        "No archive mirror succeeded: {}",
        failures.join("; ")
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn serve_responses(
        responses: Vec<&'static str>,
    ) -> (String, std::thread::JoinHandle<Vec<String>>) {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/package", listener.local_addr().unwrap());
        let worker = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for response in responses {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut request = String::new();
                let mut reader = BufReader::new(socket.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    request.push_str(&line);
                }
                requests.push(request.to_lowercase());
                socket.write_all(response.as_bytes()).unwrap();
            }
            requests
        });
        (url, worker)
    }

    #[test]
    fn candidate_integrity_is_checked_before_cache_publication() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("fixture.deb");
        let candidate = crate::package::candidate::PackageCandidate {
            repository: "fixture".into(),
            name: "fixture".into(),
            version: "1".into(),
            architecture: "all".into(),
            format: crate::types::PackageFormat::Deb,
            path: "fixture.deb".into(),
            digest_algorithm: "sha256".into(),
            digest: crate::util::hash::sha256_hex(b"hello"),
            size: 5,
            bases: vec!["https://fixture.test".into()],
        };
        let (url, server) = serve_responses(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nevil!",
        ]);
        assert!(
            download_archive_expected(&url, &dest, "fixture", Some(5), Some(&candidate)).is_err()
        );
        server.join().unwrap();
        assert!(!dest.exists());
        fs::write(&dest, b"hello").unwrap();
        // A concurrent/late attempt cannot replace a valid digest cache entry.
        download_archive_expected(
            "http://127.0.0.1:1/evil",
            &dest,
            "fixture",
            Some(5),
            Some(&candidate),
        )
        .unwrap();
        assert_eq!(fs::read(dest).unwrap(), b"hello");
    }

    #[test]
    fn changed_representation_restarts_without_mixing_bytes() {
        let (url, server) = serve_responses(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nETag: \"v1\"\r\nConnection: close\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nETag: \"v2\"\r\nConnection: close\r\n\r\nUVWXYZ",
        ]);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("p.rpm");
        retry_download_resumable(&url, &dest, "test").unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"UVWXYZ");
        assert!(!companion(&dest, ".part").exists());
        server.join().unwrap();
    }

    #[test]
    fn repeated_416_is_bounded_and_never_publishes() {
        let response =
            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let (url, server) = serve_responses(vec![response; 3]);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("p.deb");
        assert!(download_with_progress(&url, &dest, None).is_err());
        assert!(!dest.exists());
        assert_eq!(server.join().unwrap().len(), 3);
    }

    #[test]
    fn incomplete_bytes_survive_failure_and_resume_next_invocation() {
        let truncated =
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nETag: \"v1\"\r\nConnection: close\r\n\r\nabc";
        let incomplete = "HTTP/1.1 206 Partial Content\r\nContent-Length: 3\r\nContent-Range: bytes 3-5/6\r\nETag: \"v1\"\r\nConnection: close\r\n\r\n";
        let complete = "HTTP/1.1 206 Partial Content\r\nContent-Length: 3\r\nContent-Range: bytes 3-5/6\r\nETag: \"v1\"\r\nConnection: close\r\n\r\ndef";
        let (url, server) = serve_responses(vec![truncated, incomplete, incomplete, complete]);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("p.deb");
        assert!(download_with_progress(&url, &dest, None).is_err());
        assert!(!dest.exists());
        assert_eq!(fs::read(companion(&dest, ".part")).unwrap(), b"abc");
        download_with_progress(&url, &dest, Some(6)).unwrap();
        assert_eq!(fs::read(dest).unwrap(), b"abcdef");
        assert!(server.join().unwrap()[3].contains("range: bytes=3-"));
    }

    #[test]
    fn http_error_is_not_a_package() {
        let (url, server) = serve_responses(vec![
            "HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
        ]);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("p.deb");
        assert!(download_with_progress(&url, &dest, None).is_err());
        assert!(!dest.exists());
        server.join().unwrap();
    }

    #[test]
    fn interrupted_transfer_resumes_at_actual_offset() {
        let (url, server) = serve_responses(vec![
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nETag: \"v1\"\r\nConnection: close\r\n\r\nabc",
            "HTTP/1.1 206 Partial Content\r\nContent-Length: 3\r\nContent-Range: bytes 3-5/6\r\nETag: \"v1\"\r\nConnection: close\r\n\r\ndef",
        ]);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("p.deb");
        assert_eq!(retry_download_resumable(&url, &dest, "test").unwrap(), 6);
        assert_eq!(fs::read(dest).unwrap(), b"abcdef");
        let requests = server.join().unwrap();
        assert!(requests[1].contains("range: bytes=3-"));
        assert!(requests[1].contains("if-range: \"v1\""));
    }

    #[test]
    fn wrong_range_is_never_appended_or_published() {
        let (url, server) = serve_responses(vec!["HTTP/1.1 206 Partial Content\r\nContent-Length: 3\r\nContent-Range: bytes 4-6/7\r\nConnection: close\r\n\r\ndef"]);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("p.deb");
        assert!(download_with_progress(&url, &dest, None).is_err());
        assert!(!dest.exists());
        server.join().unwrap();
    }

    #[test]
    fn failed_download_preserves_previous_complete_archive() {
        let (url, server) = serve_responses(vec![
            "HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad",
        ]);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("p.deb");
        fs::write(&dest, b"previous").unwrap();
        assert!(download_with_progress(&url, &dest, None).is_err());
        assert_eq!(fs::read(dest).unwrap(), b"previous");
        server.join().unwrap();
    }

    #[test]
    fn test_find_deb_in_cache_found() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx_1.24.0_amd64.deb");
        fs::write(&path, b"dummy").unwrap();

        let result = find_deb_in_cache(dir.path().to_str().unwrap(), "nginx");
        assert!(result.is_ok());
        assert!(result.unwrap().contains("nginx_1.24.0_amd64.deb"));
    }

    #[test]
    fn test_find_deb_in_cache_not_found() {
        let dir = tempfile::tempdir().unwrap();
        // Create a non-matching file
        fs::write(dir.path().join("other.deb"), b"data").unwrap();

        let result = find_deb_in_cache(dir.path().to_str().unwrap(), "nginx");
        assert!(result.is_err());
    }

    #[test]
    fn test_find_deb_in_cache_wrong_prefix() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("nginx.deb"), b"data").unwrap();

        let result = find_deb_in_cache(dir.path().to_str().unwrap(), "nginx");
        // nginx.deb doesn't have the format nginx_<version>_arch.deb
        // but it starts with "nginx_" which is the prefix check with no underscore
        // Actually the prefix is "nginx_" and "nginx.deb" doesn't start with "nginx_"
        assert!(result.is_err());
    }

    #[test]
    fn test_find_deb_in_cache_empty_dir() {
        let dir = tempfile::tempdir().unwrap();
        let result = find_deb_in_cache(dir.path().to_str().unwrap(), "nginx");
        assert!(result.is_err());
    }

    #[test]
    fn test_find_deb_in_cache_nonexistent_dir() {
        let result = find_deb_in_cache("/nonexistent-cache-dir-xyz", "nginx");
        assert!(result.is_err());
    }
}
