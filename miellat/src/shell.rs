//! What an intruder finds once "inside": a few names, and nothing behind them.
//! No command is ever run: every answer is a text written here.

/// Name, size, and whether it is a folder.
const FILES: [(&str, u32, bool); 6] = [
    ("clients.csv", 18_212, false),
    ("compta", 4_096, true),
    ("backup.sql", 734_003, false),
    ("notes.txt", 611, false),
    ("passwords.txt", 48, false),
    ("photos", 4_096, true),
];

pub fn listing() -> String {
    FILES
        .iter()
        .map(|(name, size, folder)| {
            let mode = if *folder { "drwxr-xr-x" } else { "-rw-r--r--" };
            format!("{mode}  1 backup users {size:>8} Nov 12  2025 {name}\r\n")
        })
        .collect()
}

/// Only one file can be read: the one that gives the intruder away later.
pub fn file(name: &str, bait: &str) -> Option<String> {
    let name = name.rsplit('/').next().unwrap_or_default();
    match FILES.iter().find(|(file, ..)| *file == name)? {
        ("passwords.txt", ..) => Some(format!("FTP\r\nuser: backup\r\npassword: {bait}\r\n")),
        _ => None,
    }
}

/// Programs that bring something from outside, or prepare it to run.
pub fn installs(line: &str) -> Option<&'static str> {
    ["wget", "curl", "tftp", "ftpget", "chmod", "nc"]
        .into_iter()
        .find(|name| {
            line.split([' ', ';', '|', '&', '/'])
                .any(|word| word == *name)
        })
}

/// None: the intruder leaves.
pub fn answer(line: &str, host: &str, bait: &str) -> Option<String> {
    let mut out = String::new();
    for command in line.split([';', '&', '|']).map(str::trim) {
        let (name, argument) = command.split_once(' ').unwrap_or((command, ""));
        let argument = argument.trim();
        out += &match name.rsplit('/').next().unwrap_or_default() {
            "" | "cd" | "export" | "sleep" | "sh" | "shell" | "enable" | "system" | "chmod"
            | "rm" | "mkdir" => String::new(),
            "exit" | "logout" | "quit" => return None,
            "ls" | "dir" => listing(),
            "pwd" => "/home/backup\r\n".into(),
            "whoami" => "backup\r\n".into(),
            "id" => "uid=1001(backup) gid=100(users) groups=100(users)\r\n".into(),
            "hostname" => format!("{host}\r\n"),
            "uname" => format!("Linux {host} 5.10.0-28-arm64 #1 SMP aarch64 GNU/Linux\r\n"),
            "echo" => format!("{}\r\n", argument.trim_matches(['"', '\''])),
            "ps" => "  PID TTY          TIME CMD\r\n  412 pts/0    00:00:00 sh\r\n".into(),
            "cat" => file(argument, bait)
                .unwrap_or_else(|| format!("cat: {argument}: Permission denied\r\n")),
            // How the Mirai family checks that it is in a real device.
            "busybox" => format!("{argument}: applet not found\r\n"),
            "wget" | "curl" | "tftp" | "ftpget" => {
                format!("{name}: can't connect to remote host: Network is unreachable\r\n")
            }
            _ => format!("sh: {name}: not found\r\n"),
        };
    }
    Some(out)
}

#[cfg(test)]
#[path = "tests/shell.rs"]
mod tests;
