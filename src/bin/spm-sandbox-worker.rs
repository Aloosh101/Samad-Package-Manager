// SPDX-License-Identifier: GPL-3.0-or-later
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--user-links") {
        let result = (|| -> spm::error::SpmResult<_> {
            let json = std::env::args().nth(2).ok_or_else(|| spm::error::SpmError::other("Missing user link request"))?;
            if json.len() > 65536 { return Err(spm::error::SpmError::other("Oversized user link request")); }
            spm::cache::user_links::execute(&serde_json::from_str(&json)?)
        })();
        match result {
            Ok(names) => println!("{}", serde_json::to_string(&names).unwrap()),
            Err(error) => { eprintln!("{error}"); std::process::exit(125); }
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--protocol-version") {
        println!("spm-sandbox-worker environment-v2");
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--probe-userns") {
        #[cfg(target_os = "linux")]
        if unsafe { libc::getuid() } != 0 && unsafe { libc::geteuid() } != 0 && unsafe { libc::unshare(libc::CLONE_NEWUSER) } == 0 {
            println!("user-namespace-created");
            return;
        }
        eprintln!("Cannot create an unprivileged user namespace: {}", std::io::Error::last_os_error());
        std::process::exit(125);
    }
    let result = (|| {
        let request = std::env::args()
            .nth(1)
            .ok_or_else(|| spm::error::SpmError::sandbox("Missing sandbox request"))?;
        if request.len() > 1024 * 1024 {
            return Err(spm::error::SpmError::sandbox("Sandbox request too large"));
        }
        spm::package::sandbox::worker::run(serde_json::from_str(&request)?)
    })();
    match result {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("Sandbox isolation failed: {error}");
            std::process::exit(125);
        }
    }
}
