//! Where the client tools keep the user's files: `~/.ssh`, or the XDG base
//! directories when the user has opted into them.
//!
//! One resolver for `ssh`, `ssh-keygen`, `ssh-add` (and `sftp` / `scp`,
//! which run `ssh`), so every tool agrees on the layout. The layout is
//! picked once per process ([`UserPaths::current`]):
//!
//! 1. `~/.ssh/config` exists: the **legacy** layout, exactly as OpenSSH.
//! 2. Otherwise, `$XDG_CONFIG_HOME/ssh/config` exists (`XDG_CONFIG_HOME`
//!    defaults to `~/.config`; an empty or relative value is ignored, as the
//!    XDG spec says): the **XDG** layout, if it passes the checks below.
//! 3. Otherwise: legacy, which is also where a new user starts.
//!
//! `ssh -F file` still reads only that file; the layout decides the other
//! paths. On non-Unix platforms the layout is always legacy.
//!
//! In the XDG layout:
//!
//! | file | path | also read |
//! |------|------|-----------|
//! | user config | `$XDG_CONFIG_HOME/ssh/config` | |
//! | default identities | `$XDG_CONFIG_HOME/ssh/id_*` | `~/.ssh/id_*` |
//! | `UserKnownHostsFile` default | `$XDG_DATA_HOME/ssh/known_hosts` | `~/.ssh/known_hosts`, `~/.ssh/known_hosts2` |
//! | relative `Include` | `$XDG_CONFIG_HOME/ssh/` | |
//! | puressh's knock caches | `$XDG_CACHE_HOME/puressh/` | |
//!
//! New files (`ssh-keygen` with no `-f`, hosts added to known_hosts) go to
//! the XDG paths; the legacy ones are only read, so switching layouts never
//! hides a key the user already has. `XDG_DATA_HOME` defaults to
//! `~/.local/share` and `XDG_CACHE_HOME` to `~/.cache`.
//!
//! The XDG layout is used only when it is as private as `~/.ssh` must be:
//! the `$XDG_CONFIG_HOME/ssh` directory (symlinks are followed and their
//! target checked, as OpenSSH allows a symlinked `~/.ssh`) must be a
//! directory owned by the user and writable by no one else; the config file
//! must be owned by the user or root and writable by no one else (OpenSSH's
//! rule for `~/.ssh/config`); the `$XDG_DATA_HOME/ssh` and
//! `$XDG_CACHE_HOME/puressh` directories, where they exist, are held to the
//! directory rule; and each base directory (`$XDG_CONFIG_HOME` and the
//! others, where they exist) must be owned by the user or root and writable
//! by no one else. When a check fails the legacy layout is used and
//! [`UserPaths::warning`] says why; the XDG files are then not read at all.
//!
//! Paths a configuration names (`IdentityFile ~/.ssh/x`,
//! `UserKnownHostsFile`) are never rewritten: `~` still means `$HOME`.
//! `sshd` does not use this module: the server never looks at a user's
//! environment, so `AuthorizedKeysFile` is unchanged (an administrator can
//! list a home-relative path such as `.config/ssh/authorized_keys` there).

#![cfg(feature = "std")]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

/// The default `IdentityFile` names, in OpenSSH's order. The `_sk` ones are
/// FIDO security keys; see [`UserPaths::default_identities`].
pub const DEFAULT_IDENTITY_NAMES: [&str; 7] = [
    "id_rsa",
    "id_ecdsa",
    "id_ecdsa_sk",
    "id_ed25519",
    "id_ed25519_sk",
    "id_mldsa44_ed25519",
    "id_mldsa87_p384",
];

/// The inputs of the layout choice: the home directory, the XDG variables
/// and the user id. [`PathEnv::from_process`] reads them from the process;
/// tests build one by hand.
#[derive(Clone, Debug, Default)]
pub struct PathEnv {
    /// `$HOME`.
    pub home: Option<PathBuf>,
    /// `$XDG_CONFIG_HOME`, as set (validated by the resolver).
    pub xdg_config_home: Option<OsString>,
    /// `$XDG_DATA_HOME`, as set.
    pub xdg_data_home: Option<OsString>,
    /// `$XDG_CACHE_HOME`, as set.
    pub xdg_cache_home: Option<OsString>,
    /// The uid the XDG directories must belong to; `None` rules the XDG
    /// layout out.
    pub uid: Option<u32>,
}

impl PathEnv {
    /// The environment of this process: `$HOME`, the XDG variables, and the
    /// effective uid (Unix).
    pub fn from_process() -> Self {
        #[cfg(unix)]
        let uid = crate::sys::effective_uid().ok();
        #[cfg(not(unix))]
        let uid = None;
        Self {
            home: std::env::var_os("HOME").map(PathBuf::from),
            xdg_config_home: std::env::var_os("XDG_CONFIG_HOME"),
            xdg_data_home: std::env::var_os("XDG_DATA_HOME"),
            xdg_cache_home: std::env::var_os("XDG_CACHE_HOME"),
            uid,
        }
    }
}

/// Which directory layout is in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Everything under `~/.ssh`, as OpenSSH.
    Legacy,
    /// The XDG base directories (see the [module docs](self)).
    Xdg,
}

/// The user's client paths under the chosen [`Layout`].
#[derive(Debug)]
pub struct UserPaths {
    layout: Layout,
    /// `~/.ssh` (`None` without a home directory).
    dot_ssh: Option<PathBuf>,
    /// Config and identities: `~/.ssh` or `$XDG_CONFIG_HOME/ssh`.
    config_dir: Option<PathBuf>,
    /// known_hosts: `~/.ssh` or `$XDG_DATA_HOME/ssh`.
    data_dir: Option<PathBuf>,
    /// puressh's caches: `~/.ssh/puressh` or `$XDG_CACHE_HOME/puressh`.
    cache_dir: Option<PathBuf>,
    warning: Option<String>,
    warned: AtomicBool,
}

impl UserPaths {
    /// The paths of this process, resolved on first use from
    /// [`PathEnv::from_process`] and the same for the rest of its life.
    pub fn current() -> &'static UserPaths {
        static CURRENT: OnceLock<UserPaths> = OnceLock::new();
        CURRENT.get_or_init(|| UserPaths::resolve(&PathEnv::from_process()))
    }

    /// Pick the layout for `env` (see the [module docs](self)), looking at
    /// the file system.
    pub fn resolve(env: &PathEnv) -> Self {
        let legacy = |warning: Option<String>| {
            let dot_ssh = env.home.as_ref().map(|h| h.join(".ssh"));
            UserPaths {
                layout: Layout::Legacy,
                config_dir: dot_ssh.clone(),
                data_dir: dot_ssh.clone(),
                cache_dir: dot_ssh.as_ref().map(|d| d.join("puressh")),
                dot_ssh,
                warning,
                warned: AtomicBool::new(false),
            }
        };
        if !cfg!(unix) {
            return legacy(None);
        }
        let Some(home) = env.home.as_ref().filter(|h| h.is_absolute()) else {
            return legacy(None);
        };
        // Anything at `~/.ssh/config` (a dangling link included) keeps the
        // legacy layout.
        if home.join(".ssh/config").symlink_metadata().is_ok() {
            return legacy(None);
        }
        let config_home = xdg_base(env.xdg_config_home.as_ref(), home, ".config");
        let config_dir = config_home.join("ssh");
        let config = config_dir.join("config");
        if config.symlink_metadata().is_err() {
            return legacy(None);
        }
        let data_home = xdg_base(env.xdg_data_home.as_ref(), home, ".local/share");
        let data_dir = data_home.join("ssh");
        let cache_home = xdg_base(env.xdg_cache_home.as_ref(), home, ".cache");
        let cache_dir = cache_home.join("puressh");
        let checked = (|| {
            let uid = env.uid.ok_or_else(|| {
                (
                    config_dir.clone(),
                    String::from("cannot determine the user id"),
                )
            })?;
            check::base_dir(&config_home, uid, true)?;
            check::own_dir(&config_dir, uid, true)?;
            check::config_file(&config, uid)?;
            check::base_dir(&data_home, uid, false)?;
            check::own_dir(&data_dir, uid, false)?;
            check::base_dir(&cache_home, uid, false)?;
            check::own_dir(&cache_dir, uid, false)
        })();
        if let Err((path, reason)) = checked {
            return legacy(Some(format!(
                "not using the XDG layout: {}: {reason}; using ~/.ssh instead",
                path.display()
            )));
        }
        UserPaths {
            layout: Layout::Xdg,
            dot_ssh: Some(home.join(".ssh")),
            config_dir: Some(config_dir),
            data_dir: Some(data_dir),
            cache_dir: Some(cache_dir),
            warning: None,
            warned: AtomicBool::new(false),
        }
    }

    /// The layout in use.
    pub fn layout(&self) -> Layout {
        self.layout
    }

    /// Why an XDG configuration the user has was not used (a failed check),
    /// if it wasn't.
    pub fn warning(&self) -> Option<&str> {
        self.warning.as_deref()
    }

    /// [`warning`](Self::warning), the first time it is asked for only, so
    /// a tool says it once whoever asks.
    pub fn take_warning(&self) -> Option<&str> {
        let w = self.warning.as_deref()?;
        (!self.warned.swap(true, Ordering::Relaxed)).then_some(w)
    }

    /// `~/.ssh`, whatever the layout (`None` without a home directory).
    pub fn legacy_dir(&self) -> Option<&Path> {
        self.dot_ssh.as_deref()
    }

    /// The directory of the user config and of new identities, which a
    /// relative `Include` in the user config starts from: `~/.ssh` or
    /// `$XDG_CONFIG_HOME/ssh`.
    pub fn config_dir(&self) -> Option<&Path> {
        self.config_dir.as_deref()
    }

    /// The user's `ssh_config`: `~/.ssh/config` or
    /// `$XDG_CONFIG_HOME/ssh/config`.
    pub fn user_config(&self) -> Option<PathBuf> {
        self.config_dir.as_ref().map(|d| d.join("config"))
    }

    /// Where a new identity file named `name` (`id_ed25519`, …) goes.
    pub fn identity_path(&self, name: &str) -> Option<PathBuf> {
        self.config_dir.as_ref().map(|d| d.join(name))
    }

    /// The default identity files, in the order they are tried: those of
    /// [`DEFAULT_IDENTITY_NAMES`] in the layout's directory, then, in the
    /// XDG layout, the same names in `~/.ssh`. The FIDO `_sk` names are left
    /// out unless `security_keys`. The files may not exist.
    pub fn default_identities(&self, security_keys: bool) -> Vec<PathBuf> {
        let names = DEFAULT_IDENTITY_NAMES
            .iter()
            .filter(|n| security_keys || !n.ends_with("_sk"));
        let mut out: Vec<PathBuf> = Vec::new();
        for dir in self.read_dirs(self.config_dir.as_deref()) {
            out.extend(names.clone().map(|n| dir.join(n)));
        }
        out
    }

    /// The known_hosts file new host keys are written to: `~/.ssh/known_hosts`
    /// or `$XDG_DATA_HOME/ssh/known_hosts`.
    pub fn known_hosts(&self) -> Option<PathBuf> {
        self.data_dir.as_ref().map(|d| d.join("known_hosts"))
    }

    /// The default `UserKnownHostsFile` list; the first is written to, all
    /// are read. Legacy: `~/.ssh/known_hosts ~/.ssh/known_hosts2`. XDG:
    /// `$XDG_DATA_HOME/ssh/known_hosts`, then those two.
    pub fn user_known_hosts_files(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = Vec::new();
        if self.layout == Layout::Xdg {
            out.extend(self.known_hosts());
        }
        if let Some(d) = &self.dot_ssh {
            out.push(d.join("known_hosts"));
            out.push(d.join("known_hosts2"));
        }
        out
    }

    /// Make the directory of [`known_hosts`](Self::known_hosts) (mode 0700)
    /// if the XDG layout is in use and it is missing, so a new host key can
    /// be saved there. The legacy layout is left as it is.
    pub fn ensure_data_dir(&self) -> std::io::Result<()> {
        match (&self.layout, &self.data_dir) {
            (Layout::Xdg, Some(dir)) => create_private_dir(dir),
            _ => Ok(()),
        }
    }

    /// puressh's own cache directory: `~/.ssh/puressh` or
    /// `$XDG_CACHE_HOME/puressh`. Its contents can be lost at no more cost
    /// than a slower next connection.
    pub fn cache_dir(&self) -> Option<&Path> {
        self.cache_dir.as_deref()
    }

    /// `primary`, then (XDG layout) `~/.ssh`.
    fn read_dirs<'a>(&'a self, primary: Option<&'a Path>) -> Vec<&'a Path> {
        let mut dirs: Vec<&Path> = primary.into_iter().collect();
        if self.layout == Layout::Xdg
            && let Some(d) = self.dot_ssh.as_deref()
            && Some(d) != primary
        {
            dirs.push(d);
        }
        dirs
    }
}

/// `$XDG_*_HOME` when it is set to an absolute path, else `home/default`.
fn xdg_base(var: Option<&OsString>, home: &Path, default: &str) -> PathBuf {
    match var.map(Path::new) {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        _ => home.join(default),
    }
}

/// `mkdir -p` with mode 0700 for what it creates (Unix).
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)
}

/// The ownership and permission checks of the XDG layout. Each failure names
/// the path and the reason.
mod check {
    use super::*;

    pub(super) type Failure = (PathBuf, String);

    #[cfg(unix)]
    fn stat(path: &Path, required: bool) -> Result<Option<std::fs::Metadata>, Failure> {
        // `metadata` follows symlinks: the target is what gets checked.
        match std::fs::metadata(path) {
            Ok(md) => Ok(Some(md)),
            Err(e) if !required && e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err((path.to_path_buf(), format!("{e}"))),
        }
    }

    #[cfg(unix)]
    fn mode_and_owner(
        path: &Path,
        md: &std::fs::Metadata,
        uid: u32,
        root_ok: bool,
    ) -> Result<(), Failure> {
        use std::os::unix::fs::MetadataExt;
        if md.uid() != uid && !(root_ok && md.uid() == 0) {
            return Err((path.to_path_buf(), String::from("bad owner")));
        }
        if md.mode() & 0o022 != 0 {
            return Err((
                path.to_path_buf(),
                String::from("writable by group or others"),
            ));
        }
        Ok(())
    }

    /// An `$XDG_*_HOME` directory: owned by the user or root, writable by
    /// no one else.
    #[cfg(unix)]
    pub(super) fn base_dir(path: &Path, uid: u32, required: bool) -> Result<(), Failure> {
        let Some(md) = stat(path, required)? else {
            return Ok(());
        };
        if !md.is_dir() {
            return Err((path.to_path_buf(), String::from("not a directory")));
        }
        mode_and_owner(path, &md, uid, true)
    }

    /// A directory of the user's own (`$XDG_CONFIG_HOME/ssh`, …): owned by
    /// the user, writable by no one else.
    #[cfg(unix)]
    pub(super) fn own_dir(path: &Path, uid: u32, required: bool) -> Result<(), Failure> {
        let Some(md) = stat(path, required)? else {
            return Ok(());
        };
        if !md.is_dir() {
            return Err((path.to_path_buf(), String::from("not a directory")));
        }
        mode_and_owner(path, &md, uid, false)
    }

    /// The user config: a regular file owned by the user or root, writable
    /// by no one else (OpenSSH's rule for `~/.ssh/config`).
    #[cfg(unix)]
    pub(super) fn config_file(path: &Path, uid: u32) -> Result<(), Failure> {
        let md = stat(path, true)?.ok_or_else(|| (path.to_path_buf(), String::new()))?;
        if !md.is_file() {
            return Err((path.to_path_buf(), String::from("not a regular file")));
        }
        mode_and_owner(path, &md, uid, true)
    }

    // The XDG layout is Unix-only: `resolve` returns before these.
    #[cfg(not(unix))]
    pub(super) fn base_dir(path: &Path, _: u32, _: bool) -> Result<(), Failure> {
        Err((path.to_path_buf(), String::from("unsupported")))
    }
    #[cfg(not(unix))]
    pub(super) fn own_dir(path: &Path, _: u32, _: bool) -> Result<(), Failure> {
        Err((path.to_path_buf(), String::from("unsupported")))
    }
    #[cfg(not(unix))]
    pub(super) fn config_file(path: &Path, _: u32) -> Result<(), Failure> {
        Err((path.to_path_buf(), String::from("unsupported")))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// A private scratch home, removed on drop.
    struct Home(PathBuf);

    impl Home {
        fn new(tag: &str) -> Self {
            use std::time::{SystemTime, UNIX_EPOCH};
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let p = std::env::temp_dir().join(format!(
                "puressh-paths-{tag}-{}-{nanos}",
                std::process::id()
            ));
            create_private_dir(&p).unwrap();
            Home(p)
        }

        fn path(&self, rel: &str) -> PathBuf {
            self.0.join(rel)
        }

        /// Write `rel` (mode 0600), making its directories 0700.
        fn file(&self, rel: &str, body: &str) -> PathBuf {
            let p = self.path(rel);
            create_private_dir(p.parent().unwrap()).unwrap();
            std::fs::write(&p, body).unwrap();
            chmod(&p, 0o600);
            p
        }

        fn env(&self) -> PathEnv {
            PathEnv {
                home: Some(self.0.clone()),
                uid: Some(std::fs::metadata(&self.0).unwrap().uid()),
                ..PathEnv::default()
            }
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn neither_config_is_legacy() {
        let h = Home::new("none");
        let p = UserPaths::resolve(&h.env());
        assert_eq!(p.layout(), Layout::Legacy);
        assert_eq!(p.warning(), None);
        assert_eq!(p.user_config(), Some(h.path(".ssh/config")));
        assert_eq!(p.known_hosts(), Some(h.path(".ssh/known_hosts")));
        assert_eq!(p.cache_dir(), Some(h.path(".ssh/puressh").as_path()));
        assert_eq!(
            p.user_known_hosts_files(),
            vec![h.path(".ssh/known_hosts"), h.path(".ssh/known_hosts2")]
        );
    }

    #[test]
    fn legacy_config_wins() {
        let h = Home::new("both");
        h.file(".ssh/config", "");
        h.file(".config/ssh/config", "");
        let p = UserPaths::resolve(&h.env());
        assert_eq!(p.layout(), Layout::Legacy);
        assert_eq!(p.config_dir(), Some(h.path(".ssh").as_path()));
        // Only `~/.ssh/config` present: legacy too.
        let h = Home::new("legacy");
        h.file(".ssh/config", "");
        assert_eq!(UserPaths::resolve(&h.env()).layout(), Layout::Legacy);
    }

    #[test]
    fn xdg_config_selects_xdg() {
        let h = Home::new("xdg");
        h.file(".config/ssh/config", "");
        let p = UserPaths::resolve(&h.env());
        assert_eq!(p.layout(), Layout::Xdg, "{:?}", p.warning());
        assert_eq!(p.user_config(), Some(h.path(".config/ssh/config")));
        assert_eq!(p.config_dir(), Some(h.path(".config/ssh").as_path()));
        assert_eq!(
            p.identity_path("id_ed25519"),
            Some(h.path(".config/ssh/id_ed25519"))
        );
        assert_eq!(
            p.known_hosts(),
            Some(h.path(".local/share/ssh/known_hosts"))
        );
        assert_eq!(p.cache_dir(), Some(h.path(".cache/puressh").as_path()));
        assert_eq!(p.legacy_dir(), Some(h.path(".ssh").as_path()));
    }

    #[test]
    fn xdg_variables_are_honoured_when_absolute() {
        let h = Home::new("vars");
        h.file("cfg/ssh/config", "");
        let mut env = h.env();
        env.xdg_config_home = Some(h.path("cfg").into_os_string());
        env.xdg_data_home = Some(h.path("data").into_os_string());
        env.xdg_cache_home = Some(h.path("cache").into_os_string());
        let p = UserPaths::resolve(&env);
        assert_eq!(p.layout(), Layout::Xdg, "{:?}", p.warning());
        assert_eq!(p.user_config(), Some(h.path("cfg/ssh/config")));
        assert_eq!(p.known_hosts(), Some(h.path("data/ssh/known_hosts")));
        assert_eq!(p.cache_dir(), Some(h.path("cache/puressh").as_path()));
    }

    #[test]
    fn relative_or_empty_xdg_variables_are_ignored() {
        let h = Home::new("relvar");
        h.file(".config/ssh/config", "");
        // A config in the relative directory must not be picked up.
        let mut env = h.env();
        env.xdg_config_home = Some(OsString::from("cfg"));
        env.xdg_data_home = Some(OsString::from(""));
        let p = UserPaths::resolve(&env);
        assert_eq!(p.layout(), Layout::Xdg, "{:?}", p.warning());
        assert_eq!(p.user_config(), Some(h.path(".config/ssh/config")));
        assert_eq!(
            p.known_hosts(),
            Some(h.path(".local/share/ssh/known_hosts"))
        );
        // And with only the relative one holding a config: legacy.
        let h = Home::new("relonly");
        h.file("cfg/ssh/config", "");
        let mut env = h.env();
        env.xdg_config_home = Some(OsString::from("cfg"));
        assert_eq!(UserPaths::resolve(&env).layout(), Layout::Legacy);
    }

    #[test]
    fn no_home_is_legacy_without_paths() {
        let p = UserPaths::resolve(&PathEnv::default());
        assert_eq!(p.layout(), Layout::Legacy);
        assert_eq!(p.user_config(), None);
        assert!(p.default_identities(true).is_empty());
        assert!(p.user_known_hosts_files().is_empty());
    }

    /// A failed check falls back to legacy, with a warning naming the path.
    fn assert_refused(h: &Home, env: &PathEnv, path: &str, reason: &str) {
        let p = UserPaths::resolve(env);
        assert_eq!(p.layout(), Layout::Legacy);
        assert_eq!(p.config_dir(), Some(h.path(".ssh").as_path()));
        let w = p.warning().expect("a warning");
        assert!(w.contains(&h.path(path).display().to_string()), "{w}");
        assert!(w.contains(reason), "{w}");
        assert_eq!(p.take_warning(), Some(w));
        assert_eq!(p.take_warning(), None);
    }

    #[test]
    fn group_writable_dirs_and_files_are_refused() {
        let h = Home::new("perm-dir");
        h.file(".config/ssh/config", "");
        chmod(&h.path(".config/ssh"), 0o770);
        assert_refused(&h, &h.env(), ".config/ssh", "writable");

        let h = Home::new("perm-file");
        h.file(".config/ssh/config", "");
        chmod(&h.path(".config/ssh/config"), 0o620);
        assert_refused(&h, &h.env(), ".config/ssh/config", "writable");

        let h = Home::new("perm-base");
        h.file(".config/ssh/config", "");
        chmod(&h.path(".config"), 0o777);
        assert_refused(&h, &h.env(), ".config", "writable");

        let h = Home::new("perm-data");
        h.file(".config/ssh/config", "");
        create_private_dir(&h.path(".local/share/ssh")).unwrap();
        chmod(&h.path(".local/share/ssh"), 0o757);
        assert_refused(&h, &h.env(), ".local/share/ssh", "writable");

        let h = Home::new("perm-cache");
        h.file(".config/ssh/config", "");
        create_private_dir(&h.path(".cache/puressh")).unwrap();
        chmod(&h.path(".cache/puressh"), 0o775);
        assert_refused(&h, &h.env(), ".cache/puressh", "writable");
    }

    #[test]
    fn wrong_owner_is_refused() {
        let h = Home::new("owner");
        h.file(".config/ssh/config", "");
        let mut env = h.env();
        // Another uid than the files' (nor root's).
        env.uid = env.uid.map(|u| if u == 4242 { 4243 } else { 4242 });
        // The base `~/.config` may be root's; owned by us, it is refused
        // first.
        assert_refused(&h, &env, ".config", "bad owner");
        env.uid = None;
        assert_refused(&h, &env, ".config/ssh", "user id");
    }

    #[test]
    fn not_a_directory_or_not_a_file_is_refused() {
        let h = Home::new("notfile");
        create_private_dir(&h.path(".config/ssh/config")).unwrap();
        assert_refused(&h, &h.env(), ".config/ssh/config", "not a regular file");

        let h = Home::new("notdir");
        h.file(".config/ssh/config", "");
        h.file(".local/share/ssh", "");
        assert_refused(&h, &h.env(), ".local/share/ssh", "not a directory");
    }

    #[test]
    fn symlinks_are_followed_and_their_target_checked() {
        let h = Home::new("symlink");
        h.file("real/config", "");
        create_private_dir(&h.path(".config")).unwrap();
        std::os::unix::fs::symlink(h.path("real"), h.path(".config/ssh")).unwrap();
        let p = UserPaths::resolve(&h.env());
        assert_eq!(p.layout(), Layout::Xdg, "{:?}", p.warning());

        chmod(&h.path("real"), 0o777);
        assert_refused(&h, &h.env(), ".config/ssh", "writable");

        // A dangling `~/.ssh/config` link still means legacy.
        let h = Home::new("dangling");
        h.file(".config/ssh/config", "");
        create_private_dir(&h.path(".ssh")).unwrap();
        std::os::unix::fs::symlink(h.path("nowhere"), h.path(".ssh/config")).unwrap();
        let p = UserPaths::resolve(&h.env());
        assert_eq!(p.layout(), Layout::Legacy);
        assert_eq!(p.warning(), None);
    }

    #[test]
    fn default_lists_read_legacy_files_after_xdg_ones() {
        let h = Home::new("lists");
        let legacy = UserPaths::resolve(&h.env());
        let names = |sk: bool| -> Vec<&str> {
            DEFAULT_IDENTITY_NAMES
                .iter()
                .copied()
                .filter(|n| sk || !n.ends_with("_sk"))
                .collect()
        };
        let in_dir = |dir: &str, sk: bool| -> Vec<PathBuf> {
            names(sk)
                .iter()
                .map(|n| h.path(dir).join(n))
                .collect::<Vec<_>>()
        };
        assert_eq!(legacy.default_identities(true), in_dir(".ssh", true));
        assert_eq!(legacy.default_identities(false), in_dir(".ssh", false));
        assert_eq!(legacy.default_identities(false).len(), 5);

        h.file(".config/ssh/config", "");
        let xdg = UserPaths::resolve(&h.env());
        assert_eq!(xdg.layout(), Layout::Xdg, "{:?}", xdg.warning());
        let mut want = in_dir(".config/ssh", true);
        want.extend(in_dir(".ssh", true));
        assert_eq!(xdg.default_identities(true), want);
        assert_eq!(
            xdg.user_known_hosts_files(),
            vec![
                h.path(".local/share/ssh/known_hosts"),
                h.path(".ssh/known_hosts"),
                h.path(".ssh/known_hosts2"),
            ]
        );
    }

    #[test]
    fn ensure_data_dir_makes_a_private_dir_in_the_xdg_layout_only() {
        let h = Home::new("ensure");
        UserPaths::resolve(&h.env()).ensure_data_dir().unwrap();
        assert!(!h.path(".ssh").exists());

        h.file(".config/ssh/config", "");
        let p = UserPaths::resolve(&h.env());
        p.ensure_data_dir().unwrap();
        let md = std::fs::metadata(h.path(".local/share/ssh")).unwrap();
        assert!(md.is_dir());
        assert_eq!(md.mode() & 0o777, 0o700);
        // The new directory passes the checks next time.
        assert_eq!(UserPaths::resolve(&h.env()).layout(), Layout::Xdg);
    }

    #[test]
    fn relative_include_resolves_in_the_xdg_config_dir() {
        let h = Home::new("include");
        h.file(".config/ssh/config", "Include extra.conf\n");
        h.file(".config/ssh/extra.conf", "Host gw\n  User fromxdg\n");
        let p = UserPaths::resolve(&h.env());
        assert_eq!(p.layout(), Layout::Xdg, "{:?}", p.warning());
        let cfg = crate::config::SshClientConfig::load(&p.user_config().unwrap()).unwrap();
        assert_eq!(cfg.lookup("gw").user.as_deref(), Some("fromxdg"));
    }
}
