// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team

use std::io::{BufRead, BufReader, IsTerminal, Write};
use std::os::unix::net::UnixStream;

use crate::error::{SpmError, SpmResult};
use serde::Serialize;

#[derive(Serialize)]
struct ClientRequest {
    action: String,
    package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<serde_json::Value>,
    user_id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_home: Option<String>,
}

fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

fn current_home() -> String {
    std::env::var("HOME").unwrap_or_else(|_| "/root".to_string())
}

pub fn send_request_action(action: &str, package: Option<String>) -> SpmResult<serde_json::Value> {
    let req = ClientRequest {
        action: action.to_string(),
        package,
        params: None,
        user_id: current_uid(),
        user_home: Some(current_home()),
    };
    send_request_raw(&req)
}

pub fn send_command(action: &str, params: serde_json::Value) -> SpmResult<serde_json::Value> {
    let package = params
        .get("package")
        .and_then(|v| v.as_str())
        .map(String::from);
    let req = ClientRequest {
        action: action.to_string(),
        package,
        params: Some(params),
        user_id: current_uid(),
        user_home: Some(current_home()),
    };
    send_request_raw(&req)
}

fn read_response_line(reader: &mut impl BufRead) -> SpmResult<String> {
    let mut response = String::new();
    if reader
        .read_line(&mut response)
        .map_err(|error| SpmError::other(format!("Cannot read response: {error}")))?
        == 0
    {
        return Err(SpmError::other(
            "spmd disconnected before returning a final result",
        ));
    }
    Ok(response)
}

fn send_request_raw(req: &ClientRequest) -> SpmResult<serde_json::Value> {
    let socket_path = crate::daemon::socket_path();

    let mut stream = UnixStream::connect(&socket_path).map_err(|e| {
        SpmError::other(format!(
            "Cannot connect to spmd at {socket_path}: {e}. Is spmd running?"
        ))
    })?;

    let json = serde_json::to_string(req)
        .map_err(|e| SpmError::other(format!("Serialization error: {e}")))?;

    writeln!(stream, "{json}").map_err(|e| SpmError::other(format!("Cannot send request: {e}")))?;

    let mut reader = BufReader::new(&stream);

    receive_response(
        &mut reader,
        &mut std::io::stderr(),
        std::io::stderr().is_terminal(),
    )
}

fn fit_download_line(message: &str, width: usize) -> String {
    let split = [" [█", " [░", " [━"]
        .into_iter()
        .filter_map(|marker| message.find(marker))
        .min();
    if let Some(position) = split {
        let (label, stats) = message.split_at(position);
        let stats_width = console::measure_text_width(stats);
        if width > stats_width + 8 {
            return format!(
                "{}{}",
                console::truncate_str(label, width - stats_width, "…"),
                stats
            );
        }
    }
    console::truncate_str(message, width, "…").into_owned()
}

struct ProgressRenderer<'a, W: Write> {
    writer: &'a mut W,
    terminal: bool,
    colors: bool,
    width: usize,
    download_active: bool,
    activity_active: bool,
    phase: Option<String>,
    phase_started: std::time::Instant,
    spin: usize,
}
impl<W: Write> ProgressRenderer<'_, W> {
    fn finish_line(&mut self) -> std::io::Result<()> {
        if self.activity_active {
            write!(self.writer, "\r\x1b[2K")?;
            self.activity_active = false;
        }
        if self.download_active {
            writeln!(self.writer)?;
            self.download_active = false;
        }
        self.writer.flush()
    }
    fn render(&mut self, msg: &str) -> std::io::Result<()> {
        if msg == "heartbeat:" {
            if self.terminal && !self.download_active {
                if let Some(phase) = &self.phase {
                    self.spin += 1;
                    let spinner = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏".chars().nth(self.spin % 10).unwrap();
                    let activity = format!(
                        "{spinner} {phase} [{}s]",
                        self.phase_started.elapsed().as_secs()
                    );
                    write!(
                        self.writer,
                        "\r\x1b[2K  {}",
                        console::truncate_str(&activity, self.width.saturating_sub(3), "…")
                    )?;
                    self.activity_active = true;
                    self.writer.flush()?;
                }
            }
            return Ok(());
        }
        let clean = crate::output::safe_terminal_text(msg);
        let msg = clean.as_str();
        if msg.starts_with("📥") && self.terminal {
            if self.activity_active {
                self.finish_line()?;
            }
            write!(
                self.writer,
                "\r\x1b[2K  {}",
                fit_download_line(msg, self.width.saturating_sub(3))
            )?;
            self.download_active = true;
        } else {
            self.finish_line()?;
            let formatted = if let Some(m) = msg.strip_prefix("success: ") {
                format!("✔ {m}")
            } else if let Some(m) = msg.strip_prefix("info: ") {
                format!("ℹ {m}")
            } else if let Some(m) = msg.strip_prefix("warn: ") {
                format!("⚠ {m}")
            } else if let Some(m) = msg.strip_prefix("error: ") {
                format!("✖ {m}")
            } else if let Some(m) = msg.strip_prefix("section: ") {
                format!("── {m}")
            } else {
                msg.to_string()
            };
            self.phase =
                if msg.starts_with("success:") || msg.starts_with("✔") || msg.starts_with("error:")
                {
                    None
                } else {
                    Some(formatted.clone())
                };
            self.phase_started = std::time::Instant::now();
            let level = msg
                .split_once(':')
                .map(|(level, _)| level)
                .unwrap_or("info");
            let styled = crate::output::style_event(&formatted, level, self.colors);
            writeln!(self.writer, "  {styled}")?;
        }
        self.writer.flush()
    }
}

fn receive_response(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    terminal: bool,
) -> SpmResult<serde_json::Value> {
    let mut renderer = ProgressRenderer {
        writer,
        terminal,
        colors: crate::output::terminal_colors(terminal),
        width: usize::from(console::Term::stderr().size().1),
        download_active: false,
        activity_active: false,
        phase: None,
        phase_started: std::time::Instant::now(),
        spin: 0,
    };
    let result = (|| loop {
        let response = read_response_line(reader)?;
        if response.trim().is_empty() {
            continue;
        }
        if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(response.trim()) {
            if val["type"] == "progress" {
                if let Some(message) = val["message"].as_str() {
                    renderer.render(message)?;
                }
                continue;
            }
            if let Some(status) = val.get("status").and_then(|v| v.as_str()) {
                if status == "error" {
                    return Err(SpmError::other(format!(
                        "Daemon error: {}",
                        crate::output::safe_terminal_text(val["message"].as_str().unwrap_or(""))
                    )));
                }
                if let Some(message) = val["message"].as_str() {
                    val["message"] =
                        serde_json::Value::String(crate::output::safe_output_text(message));
                }
                return Ok(val);
            }
        }
        renderer.render(response.trim())?;
    })();
    renderer.finish_line()?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_request_serialization() {
        let req = ClientRequest {
            action: "install".to_string(),
            package: Some("nginx".to_string()),
            params: None,
            user_id: 1000,
            user_home: Some("/home/user".to_string()),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"install\""));
        assert!(json.contains("\"nginx\""));
        assert!(json.contains("1000"));
        assert!(json.contains("\"/home/user\""));
    }

    #[test]
    fn test_client_request_no_package() {
        let req = ClientRequest {
            action: "list".to_string(),
            package: None,
            params: None,
            user_id: 0,
            user_home: None,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"list\""));
        assert!(json.contains("\"package\":null"));
    }

    #[test]
    fn test_client_request_repo_serialization() {
        let detail = serde_json::json!({
            "action": "add",
            "name": "myrepo",
            "source": "native",
            "url": "https://example.com/repo",
            "mirrors": [],
        });
        let req = ClientRequest {
            action: "repo".to_string(),
            package: Some(detail.to_string()),
            params: None,
            user_id: 0,
            user_home: Some("/root".to_string()),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"repo\""));
        assert!(json.contains("myrepo"));
        assert!(json.contains("example.com"));
    }

    #[test]
    fn test_client_request_with_params() {
        let req = ClientRequest {
            action: "build".to_string(),
            package: None,
            params: Some(serde_json::json!({"path": "/tmp/pkg", "output": "/tmp/out"})),
            user_id: 1000,
            user_home: Some("/home/user".to_string()),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"build\""));
        assert!(json.contains("\"/tmp/out\""));
    }
}

#[cfg(test)]
mod response_tests {
    #[test]
    fn daemon_disconnect_returns_error_instead_of_spinning() {
        let mut input = std::io::Cursor::new(b"\n");
        assert_eq!(super::read_response_line(&mut input).unwrap(), "\n");
        assert!(super::read_response_line(&mut input).is_err());
    }
}

#[cfg(test)]
mod streaming_tests {
    use super::*;
    #[test]
    fn terminal_progress_clears_old_text_and_separates_completion() {
        let mut bytes = Vec::new();
        let mut renderer = ProgressRenderer {
            writer: &mut bytes,
            terminal: true,
            colors: false,
            width: 120,
            download_active: false,
            activity_active: false,
            phase: None,
            phase_started: std::time::Instant::now(),
            spin: 0,
        };
        renderer.render("📥 long text 12 KB/s").unwrap();
        renderer.render("📥 short").unwrap();
        renderer.render("success: done").unwrap();
        let rendered = String::from_utf8(bytes).unwrap();
        assert_eq!(
            rendered,
            "\r\x1b[2K  📥 long text 12 KB/s\r\x1b[2K  📥 short\n  ✔ done\n"
        );
    }
    #[test]
    fn redirected_output_has_plain_lines_without_terminal_controls() {
        let mut input = std::io::Cursor::new(concat!(
            "{\"type\":\"progress\",\"message\":\"📥 downloading\"}\n",
            "{\"status\":\"ok\",\"message\":\"done\"}\n"
        ));
        let mut output = Vec::new();
        assert!(receive_response(&mut input, &mut output, false).is_ok());
        assert_eq!(String::from_utf8(output).unwrap(), "  📥 downloading\n");
    }
    #[test]
    fn progress_is_flushed_before_the_server_sends_its_final_result() {
        use std::sync::mpsc;
        let (mut server, client) = UnixStream::pair().unwrap();
        let (tx, rx) = mpsc::channel();
        struct SignalWriter(mpsc::Sender<()>, bool);
        impl Write for SignalWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.1 = true;
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                if self.1 {
                    let _ = self.0.send(());
                }
                Ok(())
            }
        }
        let viewer = std::thread::spawn(move || {
            receive_response(
                &mut BufReader::new(client),
                &mut SignalWriter(tx, false),
                false,
            )
        });
        writeln!(
            server,
            "{}",
            serde_json::json!({"type":"progress", "message":"info: started"})
        )
        .unwrap();
        rx.recv_timeout(std::time::Duration::from_secs(2))
            .expect("progress buffered until final response");
        writeln!(
            server,
            "{}",
            serde_json::json!({"status":"ok", "message":"done"})
        )
        .unwrap();
        assert!(viewer.join().unwrap().is_ok());
    }
    #[test]
    fn progress_keeps_statistics_visible_without_wrapping_narrow_terminals() {
        let line = fit_download_line("📥 debian [1/8] extremely-long-component/binary-amd64/Packages.gz [████░░░░] 50% 5/10 MB 1 MB/s ETA 5s", 77);
        assert!(console::measure_text_width(&line) <= 77);
        assert!(line.contains("[████░░░░]"));
        assert!(line.ends_with("ETA 5s"));
    }
    #[test]
    fn quiet_phases_have_an_activity_line_that_is_cleared_on_completion() {
        let frames = [
            serde_json::json!({"type":"progress", "message":"info: Verifying metadata"}),
            serde_json::json!({"type":"progress", "message":"heartbeat:"}),
            serde_json::json!({"status":"ok", "message":"done"}),
        ];
        let input = frames
            .iter()
            .map(|frame| format!("{frame}\n"))
            .collect::<String>();
        let mut output = Vec::new();
        receive_response(&mut std::io::Cursor::new(input.clone()), &mut output, true).unwrap();
        let rendered = String::from_utf8(output).unwrap();
        assert!(rendered.contains("Verifying metadata"));
        assert!(rendered.contains("[0s]"));
        assert!(rendered.ends_with("\r\x1b[2K"));
        let mut plain = Vec::new();
        receive_response(&mut std::io::Cursor::new(input), &mut plain, false).unwrap();
        assert_eq!(
            String::from_utf8(plain).unwrap(),
            "  ℹ Verifying metadata\n"
        );
    }
}
