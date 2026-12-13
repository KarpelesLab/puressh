//! The client tools in the XDG layout (`puressh::paths`): with a fake
//! `$HOME` holding `~/.config/ssh/config` and no `~/.ssh/config`, `ssh`,
//! `ssh-keygen` and `ssh-add` use the XDG directories, still read the
//! `~/.ssh` files, and fall back to `~/.ssh` when the XDG directory is not
//! private. No network.

#![cfg(unix)]

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A fresh fake home (short: `ssh-add`'s test puts a socket in it).
struct Home(PathBuf);

impl Home {
    fn new(tag: &str) -> Self {
        let d = PathBuf::from(format!("/tmp/puressh-xdg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        mkdir(&d);
        Home(d)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    /// Write `rel` (0600), its directories 0700 whatever the umask.
    fn file(&self, rel: &str, body: &str) -> PathBuf {
        let p = self.path(rel);
        let mut dir = p.parent().unwrap().to_path_buf();
        let mut missing = Vec::new();
        while !dir.exists() {
            missing.push(dir.clone());
            dir.pop();
        }
        for d in missing.iter().rev() {
            mkdir(d);
        }
        std::fs::write(&p, body).unwrap();
        chmod(&p, 0o600);
        p
    }

    /// `prog args` with this home and no XDG variables, `stdin` fed in.
    fn run(&self, prog: &str, args: &[&str], stdin: &[u8]) -> Output {
        let mut child = Command::new(prog)
            .args(args)
            .env("HOME", &self.0)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env("SSH_AUTH_SOCK", "")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {prog}: {e}"));
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        child.wait_with_output().unwrap()
    }

    fn ssh_g(&self) -> (String, String) {
        let out = self.run(env!("CARGO_BIN_EXE_ssh"), &["-G", "h"], b"");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{stderr}");
        (String::from_utf8(out.stdout).unwrap(), stderr)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn mkdir(d: &Path) {
    std::fs::create_dir_all(d).unwrap();
    chmod(d, 0o700);
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn value<'a>(out: &'a str, key: &str) -> Vec<&'a str> {
    out.lines()
        .filter_map(|l| l.strip_prefix(key)?.strip_prefix(' '))
        .collect()
}

#[test]
fn ssh_reads_the_xdg_config_and_prints_the_xdg_paths() {
    let h = Home::new("ssh");
    h.file(".config/ssh/config", "Host h\n  User fromxdg\n");
    let (out, stderr) = h.ssh_g();
    assert!(!stderr.contains("XDG"), "{stderr}");
    assert_eq!(value(&out, "user"), ["fromxdg"]);
    let ids = value(&out, "identityfile");
    assert_eq!(ids.len(), 14, "{ids:?}");
    assert_eq!(ids[0], "~/.config/ssh/id_rsa");
    assert_eq!(ids[6], "~/.config/ssh/id_mldsa87_p384");
    assert_eq!(ids[7], "~/.ssh/id_rsa");
    assert_eq!(
        value(&out, "userknownhostsfile"),
        [format!(
            "{} {} {}",
            h.path(".local/share/ssh/known_hosts").display(),
            h.path(".ssh/known_hosts").display(),
            h.path(".ssh/known_hosts2").display()
        )]
    );
}

#[test]
fn ssh_keeps_the_legacy_layout_when_dot_ssh_config_exists() {
    let h = Home::new("legacy");
    h.file(".config/ssh/config", "Host h\n  User fromxdg\n");
    h.file(".ssh/config", "Host h\n  User fromdotssh\n");
    let (out, _) = h.ssh_g();
    assert_eq!(value(&out, "user"), ["fromdotssh"]);
    let ids = value(&out, "identityfile");
    assert_eq!(ids.len(), 7, "{ids:?}");
    assert!(ids.iter().all(|i| i.starts_with("~/.ssh/id_")), "{ids:?}");
}

#[test]
fn ssh_refuses_a_group_writable_xdg_directory() {
    let h = Home::new("perm");
    h.file(".config/ssh/config", "Host h\n  User fromxdg\n");
    chmod(&h.path(".config/ssh"), 0o770);
    let (out, stderr) = h.ssh_g();
    assert!(
        stderr.contains("not using the XDG layout")
            && stderr.contains("writable by group or others"),
        "{stderr}"
    );
    // Said once, and the XDG config is not read.
    assert_eq!(stderr.matches("XDG layout").count(), 1, "{stderr}");
    assert_ne!(value(&out, "user"), ["fromxdg"]);
    assert!(value(&out, "identityfile")[0].starts_with("~/.ssh/"));
}

#[test]
fn ssh_keygen_writes_new_keys_in_the_xdg_directory() {
    let h = Home::new("keygen");
    h.file(".config/ssh/config", "");
    let keygen = env!("CARGO_BIN_EXE_ssh-keygen");
    // No -f: the default file is asked for; an empty answer takes it.
    let out = h.run(keygen, &["-t", "ed25519", "-N", ""], b"\n");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let key = h.path(".config/ssh/id_ed25519");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(&key.display().to_string()), "{stdout}");
    let mode = std::fs::metadata(&key).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(!h.path(".ssh").exists());

    // `-F` with no -f: a host only `~/.ssh/known_hosts` knows is found
    // there (ssh reads that file too).
    let pubkey = std::fs::read_to_string(format!("{}.pub", key.display())).unwrap();
    let blob: Vec<&str> = pubkey.split_whitespace().take(2).collect();
    h.file(
        ".ssh/known_hosts",
        &format!("old.example {}\n", blob.join(" ")),
    );
    let out = h.run(keygen, &["-F", "old.example"], b"");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("old.example"), "{stdout}");
}

#[test]
fn ssh_keygen_searches_and_updates_all_default_host_files() {
    let h = Home::new("hostfiles");
    let keygen = env!("CARGO_BIN_EXE_ssh-keygen");
    h.file(".config/ssh/config", "");
    let key = include_str!("fixtures/cert/h_ed25519.pub").trim();
    let entry = format!("old.example {key}\n");
    let keep = format!("other.example {key}\n");
    let xdg = h.file(".local/share/ssh/known_hosts", "");
    let legacy = h.file(".ssh/known_hosts", &format!("{entry}{keep}"));
    let out = h.run(keygen, &["-F", "old.example"], b"");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains(legacy.to_str().unwrap()));
    let out = h.run(
        keygen,
        &["-F", "old.example", "-f", xdg.to_str().unwrap()],
        b"",
    );
    assert_eq!(out.status.code(), Some(1));

    let second = h.file(".ssh/known_hosts2", &entry);
    h.file(".local/share/ssh/known_hosts", &entry);
    let out = h.run(keygen, &["-q", "-F", "old.example"], b"");
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), entry.repeat(3));
    let out = h.run(
        keygen,
        &["-R", "old.example", "-f", second.to_str().unwrap()],
        b"",
    );
    assert!(out.status.success());
    assert_eq!(std::fs::read_to_string(&second).unwrap(), "");
    assert_eq!(std::fs::read_to_string(&xdg).unwrap(), entry);

    // Malformed input in a later file must prevent earlier edits.
    h.file(".ssh/known_hosts2", "invalid\n");
    assert!(!h.run(keygen, &["-R", "old.example"], b"").status.success());
    assert!(!xdg.with_extension("old").exists());
    h.file(".ssh/known_hosts2", &entry);
    let out = h.run(keygen, &["-R", "old.example"], b"");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    for path in [&xdg, &legacy, &second] {
        let backup = std::fs::read_to_string(path.with_extension("old")).unwrap();
        assert!(backup.starts_with(&entry));
        let contents = std::fs::read_to_string(path).unwrap();
        assert_eq!(contents, backup.strip_prefix(&entry).unwrap());
    }
    assert_eq!(std::fs::read_to_string(legacy).unwrap(), keep);
    assert_eq!(
        h.run(keygen, &["-F", "old.example"], b"").status.code(),
        Some(1)
    );
}

/// `ssh-add` with no files adds the XDG default identities, then the
/// `~/.ssh` ones.
#[cfg(feature = "agent")]
#[test]
fn ssh_add_adds_the_xdg_then_the_legacy_default_identities() {
    let h = Home::new("add");
    h.file(".config/ssh/config", "");
    mkdir(&h.path(".ssh"));
    let keygen = env!("CARGO_BIN_EXE_ssh-keygen");
    for f in [".config/ssh/id_ed25519", ".ssh/id_ecdsa"] {
        let f = h.path(f);
        let out = h.run(
            keygen,
            &["-q", "-t", "ed25519", "-N", "", "-f", f.to_str().unwrap()],
            b"",
        );
        assert!(out.status.success());
    }
    let sock = h.path("agent.sock");
    let mut agent = Command::new(env!("CARGO_BIN_EXE_ssh-agent"))
        .args(["-D", "-a"])
        .arg(&sock)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let out = Command::new(env!("CARGO_BIN_EXE_ssh-add"))
        .env("HOME", &h.0)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_CACHE_HOME")
        .env("SSH_AUTH_SOCK", &sock)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let _ = agent.kill();
    let _ = agent.wait();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    let xdg = stderr
        .find(&format!(
            "Identity added: {}",
            h.path(".config/ssh/id_ed25519").display()
        ))
        .expect(&stderr);
    let legacy = stderr
        .find(&format!(
            "Identity added: {}",
            h.path(".ssh/id_ecdsa").display()
        ))
        .expect(&stderr);
    assert!(xdg < legacy, "{stderr}");
}
