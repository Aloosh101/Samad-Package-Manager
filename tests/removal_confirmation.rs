// SPDX-License-Identifier: GPL-3.0-or-later
//! CLI confirmation checks against a disposable fake IPC server. No package or
//! host operation is performed by this fixture.
use std::{io::{BufRead, BufReader, Write}, os::unix::net::{UnixListener, UnixStream}, process::{Command, Stdio}, time::{Duration, Instant}};
fn accept(listener:&UnixListener)->UnixStream {
    let deadline=Instant::now()+Duration::from_secs(10);
    loop {
        match listener.accept() {
            Ok((stream,_))=>{stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();return stream;},
            Err(error) if error.kind()==std::io::ErrorKind::WouldBlock=>{assert!(Instant::now()<deadline,"CLI did not connect");std::thread::sleep(Duration::from_millis(10));},
            Err(error)=>panic!("{error}"),
        }
    }
}
fn request(stream:&UnixStream)->serde_json::Value {
    let mut line=String::new();BufReader::new(stream).read_line(&mut line).unwrap();serde_json::from_str(&line).unwrap()
}
fn run_case(action:&str,yes:bool,answer:Option<&str>) {
    use std::os::fd::FromRawFd;
    let mut master=None;
    let input=if answer.is_some() {
        let (mut m,mut slave)=(-1,-1);
        assert_eq!(unsafe {libc::openpty(&mut m,&mut slave,std::ptr::null_mut(),std::ptr::null(),std::ptr::null())},0);
        master=Some(unsafe {std::fs::File::from_raw_fd(m)});
        Stdio::from(unsafe {std::fs::File::from_raw_fd(slave)})
    } else {Stdio::null()};
    let approve=yes || answer.is_some_and(|value|matches!(value.trim(),"y"|"yes"));
    let temporary=tempfile::tempdir().unwrap();std::fs::create_dir(temporary.path().join("run")).unwrap();
    let listener=UnixListener::bind(temporary.path().join("run/spm.sock")).unwrap();listener.set_nonblocking(true).unwrap();
    let mut command=Command::new(env!("CARGO_BIN_EXE_spm"));
    command.arg(action).arg("fixture");if yes {command.arg("-y");}
    let child=command.env("SPM_ROOT",temporary.path()).stdin(input).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut stream=accept(&listener);let preview=request(&stream);
    assert_eq!(preview["action"],"removal-preview");assert_eq!(preview["params"]["purge"],action=="purge");
    writeln!(stream,"{}",serde_json::json!({"status":"ok","message":"preview","data":{"package":"fixture","version":"1","scope":"system","paths":["/fixture/owned-command"],"retained":["User data"],"note":"fixture preview","token":"exact-reviewed-token"}})).unwrap();drop(stream);
    if let Some(answer)=answer {master.as_mut().unwrap().write_all(answer.as_bytes()).unwrap();}
    if approve {
        let mut stream=accept(&listener);let removal=request(&stream);
        assert_eq!(removal["action"],action);assert_eq!(removal["params"]["removal_token"],"exact-reviewed-token");
        writeln!(stream,"{}",serde_json::json!({"status":"ok","message":"fixture removal approved"})).unwrap();
    }
    let output=child.wait_with_output().unwrap();
    assert_eq!(output.status.success(),yes || answer.is_some(),"{}",String::from_utf8_lossy(&output.stderr));
    let stderr=String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("/fixture/owned-command"));assert!(stderr.contains("User data"));
    if !approve {
        if answer.is_none() {assert!(stderr.contains("terminal confirmation"));}
        else {assert!(stderr.contains("Continue? [y/N]"));assert!(String::from_utf8_lossy(&output.stdout).contains("Cancelled"));}
        assert!(listener.accept().is_err(),"Unapproved mutation request");
    }
}
#[test] fn noninteractive_remove_and_purge_do_not_approve_implicitly(){run_case("remove",false,None);run_case("purge",false,None);}
#[test] fn explicit_yes_sends_the_displayed_plan_identity(){run_case("remove",true,None);run_case("purge",true,None);}

#[test] fn interactive_terminal_requires_a_positive_answer(){run_case("remove",false,Some("n\n"));run_case("purge",false,Some("\n"));run_case("remove",false,Some("yes\n"));}
