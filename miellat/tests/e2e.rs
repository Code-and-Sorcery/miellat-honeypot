//! Runs the real program, on its real ports. One test, because ports are fixed.
#![cfg(target_os = "linux")]

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::thread::sleep;
use std::time::{Duration, Instant};

const PATIENCE: Duration = Duration::from_secs(20);

struct Lab {
    dir: PathBuf,
}

impl Lab {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("miellat-e2e-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        // The program becomes "nobody" and must still be able to write coverage data.
        if let Ok(profile) = std::env::var("LLVM_PROFILE_FILE") {
            let folder = Path::new(&profile).parent().unwrap().to_path_buf();
            let _ = fs::set_permissions(folder, fs::Permissions::from_mode(0o777));
        }
        Lab { dir }
    }

    fn command(&self, options: &str, prefix: &str) -> Command {
        fs::write(self.dir.join("options.json"), options).unwrap();
        fs::write(self.dir.join("page.html"), "custom page").unwrap();
        let mut command = Command::new("sh");
        command
            .args(["-c", &format!("{prefix} \"$0\"")])
            .arg(env!("CARGO_BIN_EXE_miellat"))
            .env("MIELLAT_OPTIONS", self.dir.join("options.json"))
            .env("MIELLAT_STATE", self.dir.join("state"))
            .env("MIELLAT_PAGE", self.dir.join("page.html"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn start(&self, options: &str, prefix: &str) -> Child {
        let child = self
            .command(options, prefix)
            .env("SUPERVISOR_TOKEN", "x")
            .env("MIELLAT_PANEL_CLIENT", "127.0.0.1")
            .env("MIELLAT_SUPERVISOR", "http://127.0.0.1:9")
            .spawn()
            .unwrap();
        let start = Instant::now();
        while TcpStream::connect("127.0.0.1:8554").is_err() {
            assert!(start.elapsed() < PATIENCE, "the program does not start");
            sleep(Duration::from_millis(50));
        }
        child
    }

    fn fails(&self, options: &str) -> String {
        let output = self.command(options, "exec").output().unwrap();
        assert!(!output.status.success());
        String::from_utf8_lossy(&output.stderr).into_owned()
    }
}

fn stop(child: Child, signal: &str) -> Output {
    let kill = format!("kill {signal} {}", child.id());
    assert!(
        Command::new("sh")
            .args(["-c", &kill])
            .status()
            .unwrap()
            .success()
    );
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    output
}

/// A fake Home Assistant that accepts every webhook.
fn home_assistant() -> (u16, Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut data = vec![0; 8192];
            let mut n = 0;
            while !data[..n].ends_with(b"}") {
                n += stream.read(&mut data[n..]).unwrap();
            }
            stream.write_all(b"HTTP/1.0 200 OK\r\n\r\n").unwrap();
            let _ = tx.send(String::from_utf8_lossy(&data[..n]).into_owned());
        }
    });
    (port, rx)
}

fn wait_for(rx: &Receiver<String>, text: &str) -> String {
    let start = Instant::now();
    loop {
        let left = PATIENCE.saturating_sub(start.elapsed());
        let message = rx
            .recv_timeout(left)
            .unwrap_or_else(|_| panic!("no {text}"));
        if message.contains(text) {
            return message;
        }
    }
}

#[test]
fn whole_program() {
    let lab = Lab::new();
    let (port, webhooks) = home_assistant();
    let options = format!(
        r#"{{"language":"fr","webhook_id":"alert","heartbeat_webhook_id":"beat",
            "homeassistant_url":"http://127.0.0.1:{port}","test_on_start":true}}"#
    );

    let child = lab.start(&options, "exec");
    // Sent by two independent tasks: they can arrive in any order.
    let first = [wait_for(&webhooks, "POST"), wait_for(&webhooks, "POST")].concat();
    assert!(first.contains("/api/webhook/beat"), "{first}");
    assert!(first.contains(r#""event_type":"test""#), "{first}");

    // Really no longer root, for every kind of user and group ID.
    let status = fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap();
    let root = fs::metadata("/proc/self").unwrap().uid() == 0;
    if root {
        for line in [
            "Uid:\t65534\t65534\t65534\t65534",
            "Gid:\t65534\t65534\t65534\t65534",
        ] {
            assert!(status.contains(line), "{status}");
        }
        assert!(status.contains("CapEff:\t0000000000000000"));
    }

    let mut client = TcpStream::connect("127.0.0.1:8080").unwrap();
    client.write_all(b"GET /admin HTTP/1.1\r\n\r\n").unwrap();
    let alert = wait_for(&webhooks, "trap_path");
    assert!(alert.contains("127.0.0.1 → HTTP, /admin"));

    let mut client = TcpStream::connect("127.0.0.1:8099").unwrap();
    client.write_all(b"GET /data HTTP/1.1\r\n\r\n").unwrap();
    let mut data = String::new();
    client.read_to_string(&mut data).unwrap();
    assert!(data.contains("trap_path"), "{data}");

    // A second copy cannot start, and says why.
    let error = lab.fails(&options);
    assert!(error.contains("fatal: http:"), "{error}");
    stop(child, "-TERM");
    let state = fs::read_to_string(lab.dir.join("state/state.json")).unwrap();
    assert!(state.contains(r#""http":"#));

    // Few file descriptors: connections beyond the limit wait, nothing crashes.
    let child = lab.start(r#"{"mqtt":false}"#, "ulimit -n 38; exec");
    let idle: Vec<_> = (0..12)
        .filter_map(|i| TcpStream::connect(("127.0.0.1", [4450, 3390][i % 2])).ok())
        .collect();
    sleep(Duration::from_millis(600));
    drop(idle);
    sleep(Duration::from_millis(600));
    let mut client = TcpStream::connect("127.0.0.1:8080").unwrap();
    client.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
    let mut page = String::new();
    client.read_to_string(&mut page).unwrap();
    assert!(page.ends_with("custom page"));
    let output = stop(child, "-INT");
    let log = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(log.contains("[Critical] 127.0.0.1"), "{log}");

    assert!(lab.fails("{").contains("fatal"));
    let taken = TcpListener::bind("0.0.0.0:8099").unwrap();
    assert!(lab.fails("{}").contains("panel:"));
    drop(taken);
    let taken = UdpSocket::bind("0.0.0.0:1161").unwrap();
    assert!(lab.fails("{}").contains("snmp:"));
    drop(taken);
    let mut command = lab.command("{}", "exec");
    let output = command
        .env("MIELLAT_PANEL_CLIENT", "nope")
        .output()
        .unwrap();
    assert!(!output.status.success());
    // Without its usual folders, and with too few file descriptors.
    let mut command = Command::new(env!("CARGO_BIN_EXE_miellat"));
    let output = command.env_remove("MIELLAT_OPTIONS").output().unwrap();
    assert!(String::from_utf8_lossy(&output.stderr).contains("/data/options.json"));
    let output = lab.command("{}", "ulimit -n 4; exec").output().unwrap();
    assert!(!output.status.success());
    if root {
        // Refuses to run when it cannot stop being root.
        for capability in ["setgid", "setuid"] {
            let prefix = format!("exec setpriv --bounding-set=-{capability}");
            let output = lab.command("{}", &prefix).output().unwrap();
            let error = String::from_utf8_lossy(&output.stderr).into_owned();
            assert!(
                error.contains("cannot give up root"),
                "{capability}: {error}"
            );
        }
        // Already "nobody": nothing to give up, goes on to the next check.
        let mut command = lab.command(r#"{"ignored_ips":["bad"]}"#, "exec");
        let output = command.uid(65534).gid(65534).output().unwrap();
        assert!(String::from_utf8_lossy(&output.stderr).contains("ignored_ips"));
    }
    assert!(
        lab.fails(r#"{"ignored_ips":["bad"]}"#)
            .contains("ignored_ips")
    );
    fs::remove_dir_all(lab.dir.join("state")).unwrap();
    fs::write(lab.dir.join("state"), "a file, not a folder").unwrap();
    assert!(lab.fails("{}").contains("state"));
    fs::remove_file(lab.dir.join("options.json")).unwrap();
    fs::remove_dir_all(&lab.dir).unwrap();
}
