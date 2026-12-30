use super::*;

#[test]
fn believable_answers() {
    let say = |line: &str| answer(line, "nas", "Bkp-1").unwrap();
    assert!(say("ls -la").contains("passwords.txt") && say("ls").lines().count() == 6);
    assert_eq!(say("cd /tmp; pwd && whoami"), "/home/backup\r\nbackup\r\n");
    assert!(say("cat /home/backup/passwords.txt").contains("Bkp-1"));
    assert!(say("cat /etc/shadow").contains("Permission denied"));
    assert!(say("cat notes.txt").contains("Permission denied"));
    assert_eq!(say("/bin/busybox ECCHI"), "ECCHI: applet not found\r\n");
    assert_eq!(say("echo \"hi\""), "hi\r\n");
    assert!(say("wget http://a/b").contains("unreachable"));
    assert!(say("id").contains("uid=1001") && say("ps").contains("PID"));
    assert!(say("uname -a").contains("nas") && say("hostname") == "nas\r\n");
    assert_eq!(say("nope"), "sh: nope: not found\r\n");
    assert_eq!(say(""), "");
    assert_eq!(answer("ls; exit", "nas", ""), None);
}

#[test]
fn what_installs_something() {
    assert_eq!(installs("cd /tmp;wget http://a"), Some("wget"));
    assert_eq!(installs("/bin/chmod 777 x"), Some("chmod"));
    assert_eq!(installs("ls encore"), None);
    assert_eq!((file("a", "x"), file("compta", "x")), (None, None));
}
