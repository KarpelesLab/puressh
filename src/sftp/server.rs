//! In-process SFTP v3 server session.
//!
//! [`SftpServerSession::run`] takes any `Read+Write` transport (typically a
//! channel stream from the SSH connection layer) and serves SFTP requests
//! until the peer closes. Each session owns a private virtual cwd, so
//! concurrent SFTP channels on the same process never share `chdir()`
//! state.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, ReadDir};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use super::extensions::{
    ADVERTISED_EXTENSIONS, EXT_COPY_DATA, EXT_EXPAND_PATH, EXT_FSTATVFS, EXT_FSYNC, EXT_HARDLINK,
    EXT_HOME_DIRECTORY, EXT_LIMITS, EXT_LSETSTAT, EXT_POSIX_RENAME, EXT_STATVFS,
    EXT_USERS_GROUPS_BY_ID,
};
use super::packet::{self, Packet, read_packet, write_packet};
use super::path::{is_inside, lexically_clean, path_bytes, resolve_in, wire_path};
use super::types::{
    Attrs, FXF_APPEND, FXF_CREAT, FXF_EXCL, FXF_READ, FXF_TRUNC, FXF_WRITE, FxpStatus, NameEntry,
    SFTP_VERSION, SftpError,
};
use crate::format::Reader;

/// Default cap on client-requested `set_len` values (1 GiB). See
/// [`SftpServerOptions::max_set_len`].
pub const DEFAULT_MAX_SET_LEN: u64 = 1024 * 1024 * 1024;

/// Default cap on simultaneously open file/dir handles per session.
/// See [`SftpServerOptions::max_handles`].
pub const DEFAULT_MAX_HANDLES: usize = 256;

/// Tunables for a single SFTP server session.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SftpServerOptions {
    /// Initial virtual cwd for relative-path requests.
    pub cwd: PathBuf,
    /// Optional jail root.
    ///
    /// When set, every resolved path must lie inside this subtree.
    /// Operations that would open or stat through a symlink are additionally
    /// refused on Unix via `O_NOFOLLOW` / `symlink_metadata`, and symlinks
    /// whose target is absolute or contains a `..` component are refused at
    /// create time (so links made through the session only point downward).
    ///
    /// This is **best-effort** mitigation, not a full chroot. A confined
    /// daemon should still rely on operating-system mechanisms such as
    /// `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` or a real
    /// `chroot(2)` for hard isolation.
    pub root: Option<PathBuf>,
    /// If `true`, refuse every mutating operation.
    pub read_only: bool,
    /// Maximum file size a client may set via `setstat`/`fsetstat`. Larger
    /// requests are refused with [`FxpStatus::PermissionDenied`]. Defaults
    /// to `DEFAULT_MAX_SET_LEN` (1 GiB).
    pub max_set_len: u64,
    /// If `false` (the default), the high bits of an incoming `permissions`
    /// attribute are masked to `0o0777` — refusing to honour setuid/setgid/
    /// sticky bits supplied by an SFTP peer. Set `true` only for trusted
    /// callers that need to upload mode bits verbatim.
    pub allow_special_bits: bool,
    /// When `true` and a jail is configured, the client sees the jail as
    /// its root, as under a `chroot(2)`: `op_realpath` (and `readlink`,
    /// `expand-path@openssh.com`, `home-directory`) strip the jail prefix
    /// from what they return (`/foo/bar` rather than `/srv/jail/u/foo/bar`),
    /// and an absolute path the client sends is taken relative to the jail
    /// (`/foo/bar` is `/srv/jail/foo/bar`), so the paths a client builds
    /// from those answers, as every SFTP client does after `realpath`,
    /// resolve. Defaults to `true` so the host-side filesystem layout is
    /// not leaked to every client. When `false`, host paths are shown and
    /// an absolute client path is a host path (still confined to the jail).
    pub hide_jail_in_realpath: bool,
    /// Maximum number of simultaneously open file/dir handles per
    /// session. Once this is exceeded `op_open`/`op_opendir` return
    /// [`FxpStatus::Failure`] until the client closes some handles.
    /// Defaults to `DEFAULT_MAX_HANDLES`.
    pub max_handles: usize,
}

impl SftpServerOptions {
    /// Construct with the given virtual cwd. No jail; writable.
    pub fn new(cwd: impl Into<PathBuf>) -> Self {
        Self {
            cwd: cwd.into(),
            root: None,
            read_only: false,
            max_set_len: DEFAULT_MAX_SET_LEN,
            allow_special_bits: false,
            hide_jail_in_realpath: true,
            max_handles: DEFAULT_MAX_HANDLES,
        }
    }

    /// Apply a jail root.
    ///
    /// Best-effort mitigation only — see the field-level docs on
    /// [`SftpServerOptions::root`].
    pub fn with_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.root = Some(root.into());
        self
    }

    /// Refuse mutating operations.
    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    /// Override the cap on client-requested `set_len`. Pass `u64::MAX` to
    /// disable the cap (not recommended on hostile peers).
    pub fn with_max_set_len(mut self, max: u64) -> Self {
        self.max_set_len = max;
        self
    }

    /// Opt in to honouring setuid/setgid/sticky bits in incoming mode
    /// attributes. Off by default.
    pub fn allow_special_bits(mut self, allow: bool) -> Self {
        self.allow_special_bits = allow;
        self
    }

    /// Hide the jail prefix in `op_realpath` so the client sees paths
    /// relative to the jail root (`/foo/bar` instead of
    /// `/srv/jail/u/foo/bar`). On by default; set `false` only when an
    /// existing client requires the historical host-path behaviour.
    pub fn hide_jail_in_realpath(mut self, hide: bool) -> Self {
        self.hide_jail_in_realpath = hide;
        self
    }

    /// Override the per-session cap on simultaneously open file/dir
    /// handles. Set to `usize::MAX` to disable (not recommended on
    /// hostile peers — protects against EMFILE-style DoS).
    pub fn with_max_handles(mut self, max: usize) -> Self {
        self.max_handles = max;
        self
    }
}

// On Windows `std::fs::ReadDir` is much larger than on Unix (it carries the
// FindFirst handle + a 64 KiB-class `WIN32_FIND_DATA` buffer inline), which
// trips `clippy::large_enum_variant` even though the asymmetry is unavoidable
// at this layer. There's typically a single-digit number of open handles per
// SFTP session, so boxing the iterator just to silence the lint would cost an
// allocation per directory open with no measurable benefit.
#[allow(clippy::large_enum_variant)]
enum FileHandle {
    File {
        file: File,
        path: PathBuf,
        append: bool,
    },
    Dir {
        iter: Option<ReadDir>,
        path: PathBuf,
        eof_sent: bool,
    },
}

/// An SFTP server session. Holds open file/dir handles and the virtual cwd.
pub struct SftpServerSession {
    opts: SftpServerOptions,
    handles: BTreeMap<u64, FileHandle>,
    next: u64,
}

impl SftpServerSession {
    /// Construct a fresh session with the given options.
    pub fn new(opts: SftpServerOptions) -> Self {
        Self {
            opts,
            handles: BTreeMap::new(),
            next: 1,
        }
    }

    /// Drive the protocol on `t` until EOF or fatal error.
    ///
    /// The first packet must be `SSH_FXP_INIT`; this function replies with
    /// `SSH_FXP_VERSION` and then loops dispatching requests. Returns
    /// `Ok(())` on a clean peer-side EOF.
    pub fn run<T: Read + Write>(&mut self, mut t: T) -> Result<(), SftpError> {
        let body = read_packet(&mut t)?;
        match Packet::decode(&body)? {
            Packet::Init { version, .. } => {
                if version < 3 {
                    return Err(SftpError::Protocol("sftp: client version < 3"));
                }
            }
            _ => return Err(SftpError::Protocol("sftp: expected INIT")),
        }
        let extensions = ADVERTISED_EXTENSIONS
            .iter()
            .map(|(name, ver)| (name.as_bytes().to_vec(), ver.as_bytes().to_vec()))
            .collect();
        write_packet(
            &mut t,
            &Packet::Version {
                version: SFTP_VERSION,
                extensions,
            },
        )?;

        loop {
            // Deliver VERSION or the previous reply before waiting for the
            // next request. A buffered writer may otherwise hold it forever.
            t.flush()?;
            let body = match read_packet(&mut t) {
                Ok(b) => b,
                Err(SftpError::Io(e))
                    if matches!(
                        e.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            let pkt = Packet::decode(&body)?;
            let reply = self.handle_packet(pkt);
            write_packet(&mut t, &reply)?;
        }
    }

    fn handle_packet(&mut self, pkt: Packet) -> Packet {
        let id = pkt.id().unwrap_or(0);
        match self.dispatch(pkt) {
            Ok(reply) => reply,
            Err(e) => status_from_err(id, e),
        }
    }

    fn dispatch(&mut self, pkt: Packet) -> Result<Packet, SftpError> {
        match pkt {
            Packet::Open {
                id,
                path,
                pflags,
                attrs,
            } => self.op_open(id, path, pflags, attrs),
            Packet::Close { id, handle } => self.op_close(id, handle),
            Packet::Read {
                id,
                handle,
                offset,
                len,
            } => self.op_read(id, handle, offset, len),
            Packet::Write {
                id,
                handle,
                offset,
                data,
            } => self.op_write(id, handle, offset, data),
            Packet::Lstat { id, path } => self.op_stat(id, path, false),
            Packet::Stat { id, path } => self.op_stat(id, path, true),
            Packet::Fstat { id, handle } => self.op_fstat(id, handle),
            Packet::Setstat { id, path, attrs } => self.op_setstat(id, path, attrs),
            Packet::Fsetstat { id, handle, attrs } => self.op_fsetstat(id, handle, attrs),
            Packet::Opendir { id, path } => self.op_opendir(id, path),
            Packet::Readdir { id, handle } => self.op_readdir(id, handle),
            Packet::Remove { id, path } => self.op_remove(id, path),
            Packet::Mkdir { id, path, attrs } => self.op_mkdir(id, path, attrs),
            Packet::Rmdir { id, path } => self.op_rmdir(id, path),
            Packet::Realpath { id, path } => self.op_realpath(id, path),
            Packet::Rename {
                id,
                oldpath,
                newpath,
            } => self.op_rename(id, oldpath, newpath),
            Packet::Readlink { id, path } => self.op_readlink(id, path),
            Packet::Symlink {
                id,
                target_path,
                link_path,
            } => self.op_symlink(id, target_path, link_path),
            Packet::Extended { id, request, data } => self.op_extended(id, request, data),
            // INIT/VERSION mid-stream, or responses from a peer that should
            // be sending requests: both are protocol violations.
            _ => Err(SftpError::Protocol("sftp: unexpected packet from client")),
        }
    }

    fn alloc_handle(&mut self, h: FileHandle) -> Result<Vec<u8>, SftpError> {
        // Cap the open-handle table to bound the per-session FD cost and
        // refuse EMFILE-style DoS where a peer opens handles without
        // bound. The default is generous (DEFAULT_MAX_HANDLES) and the
        // operator can lift it via `with_max_handles`.
        if self.handles.len() >= self.opts.max_handles {
            return Err(SftpError::status_msg(
                FxpStatus::Failure,
                "too many open handles",
            ));
        }
        // Skip any wrapped id that's still live (extremely unlikely with a
        // u64 counter but the previous code could in theory overwrite an
        // existing entry on wraparound).
        let mut id;
        loop {
            id = self.next;
            self.next = self.next.wrapping_add(1).max(1);
            if !self.handles.contains_key(&id) {
                break;
            }
        }
        self.handles.insert(id, h);
        Ok(id.to_le_bytes().to_vec())
    }

    fn resolve(&self, raw: &[u8]) -> Result<PathBuf, SftpError> {
        resolve_in(
            &self.opts.cwd,
            raw,
            self.opts.root.as_deref(),
            self.opts.hide_jail_in_realpath,
        )
    }

    fn require_writable(&self) -> Result<(), SftpError> {
        if self.opts.read_only {
            Err(SftpError::status_msg(
                FxpStatus::PermissionDenied,
                "read-only server",
            ))
        } else {
            Ok(())
        }
    }

    /// When a jail is configured, reject a path whose final component is a
    /// symlink before performing a mutating fs operation on it. This mirrors
    /// the guard already used by `op_setstat`/`op_opendir`/`op_ext_hardlink`:
    /// `resolve()` only does a *lexical* jail check, so a symlink planted at
    /// the final component (or a symlinked intermediate directory) could
    /// otherwise redirect remove/rmdir/rename outside the jail. Reuses the
    /// identical `FxpStatus::NoSuchFile`/"symlink rejected" mapping so a probe
    /// can't distinguish "absent" from "symlinked", and so behaviour is
    /// consistent across all guarded ops. No-op when unjailed (`root` None).
    fn reject_symlink_when_jailed(&self, path: &std::path::Path) -> Result<(), SftpError> {
        if self.opts.root.is_some() {
            let md = fs::symlink_metadata(path)?;
            if md.file_type().is_symlink() {
                return Err(SftpError::status_msg(
                    FxpStatus::NoSuchFile,
                    "symlink rejected",
                ));
            }
        }
        Ok(())
    }

    fn op_open(
        &mut self,
        id: u32,
        path: Vec<u8>,
        pflags: u32,
        attrs: Attrs,
    ) -> Result<Packet, SftpError> {
        let p = self.resolve(&path)?;
        let want_write = pflags & (FXF_WRITE | FXF_APPEND) != 0;
        if want_write {
            self.require_writable()?;
        }
        let mut opt = OpenOptions::new();
        opt.read(pflags & FXF_READ != 0);
        if want_write {
            opt.write(true);
        }
        if pflags & FXF_APPEND != 0 {
            opt.append(true);
        }
        if pflags & FXF_TRUNC != 0 {
            opt.truncate(true);
        }
        if pflags & FXF_EXCL != 0 {
            opt.create_new(true);
        } else if pflags & FXF_CREAT != 0 {
            opt.create(true);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // Inside a jail, refuse to traverse a symlink at the final
            // component. Combined with the lexical jail check on the
            // resolved path, this prevents an attacker who planted (or
            // received-uploaded) a symlink inside the jail from escaping
            // via open. Best-effort: TOCTOU on intermediate components is
            // still possible — see SftpServerOptions::root for the real
            // confinement caveat.
            if self.opts.root.is_some() {
                opt.custom_flags(nix::libc::O_NOFOLLOW);
            }
            if let Some(perm) = attrs.permissions {
                let masked = mask_mode(perm, self.opts.allow_special_bits);
                opt.mode(masked);
            }
        }
        let _ = &attrs;

        let file = match opt.open(&p) {
            Ok(f) => f,
            Err(e) => return Err(map_open_err(e)),
        };
        let handle = self.alloc_handle(FileHandle::File {
            file,
            path: p,
            append: pflags & FXF_APPEND != 0,
        })?;
        Ok(Packet::Handle { id, handle })
    }

    fn op_close(&mut self, id: u32, handle: Vec<u8>) -> Result<Packet, SftpError> {
        let h = parse_handle(&handle)?;
        if self.handles.remove(&h).is_none() {
            return Ok(status_pkt(id, FxpStatus::Failure, "invalid handle"));
        }
        Ok(status_ok(id))
    }

    fn op_read(
        &mut self,
        id: u32,
        handle: Vec<u8>,
        offset: u64,
        len: u32,
    ) -> Result<Packet, SftpError> {
        let h = parse_handle(&handle)?;
        let entry = self
            .handles
            .get_mut(&h)
            .ok_or_else(|| SftpError::status_msg(FxpStatus::Failure, "invalid handle"))?;
        let file = match entry {
            FileHandle::File { file, .. } => file,
            _ => return Ok(status_pkt(id, FxpStatus::Failure, "handle is not a file")),
        };
        file.seek(SeekFrom::Start(offset))?;
        let cap = (len as usize).min((packet::MAX_PACKET_SIZE / 2) as usize);
        let mut buf = vec![0u8; cap];
        let n = file.read(&mut buf)?;
        if n == 0 {
            return Ok(status_pkt(id, FxpStatus::Eof, "eof"));
        }
        buf.truncate(n);
        Ok(Packet::Data { id, data: buf })
    }

    fn op_write(
        &mut self,
        id: u32,
        handle: Vec<u8>,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Packet, SftpError> {
        self.require_writable()?;
        let h = parse_handle(&handle)?;
        let entry = self
            .handles
            .get_mut(&h)
            .ok_or_else(|| SftpError::status_msg(FxpStatus::Failure, "invalid handle"))?;
        let (file, append) = match entry {
            FileHandle::File { file, append, .. } => (file, *append),
            _ => return Ok(status_pkt(id, FxpStatus::Failure, "handle is not a file")),
        };
        if !append {
            file.seek(SeekFrom::Start(offset))?;
        }
        file.write_all(&data)?;
        Ok(status_ok(id))
    }

    fn op_stat(&mut self, id: u32, path: Vec<u8>, follow: bool) -> Result<Packet, SftpError> {
        let p = self.resolve(&path)?;
        // Inside a jail, never traverse the final symlink: a symlink
        // pointing outside the jail would otherwise leak attributes.
        // (op_lstat below also lands here with `follow=false`.)
        let jailed = self.opts.root.is_some();
        let md = if follow && !jailed {
            fs::metadata(&p)?
        } else {
            fs::symlink_metadata(&p)?
        };
        Ok(Packet::Attrs {
            id,
            attrs: attrs_from_metadata(&md),
        })
    }

    fn op_fstat(&mut self, id: u32, handle: Vec<u8>) -> Result<Packet, SftpError> {
        let h = parse_handle(&handle)?;
        let jailed = self.opts.root.is_some();
        let entry = self
            .handles
            .get(&h)
            .ok_or_else(|| SftpError::status_msg(FxpStatus::Failure, "invalid handle"))?;
        let md = match entry {
            FileHandle::File { file, .. } => file.metadata()?,
            // When jailed, never traverse the final symlink — `fs::metadata`
            // would follow it and leak attributes of a target outside the
            // jail. Matches the behaviour of op_stat with `follow=false`
            // under a jail.
            FileHandle::Dir { path, .. } if jailed => fs::symlink_metadata(path)?,
            FileHandle::Dir { path, .. } => fs::metadata(path)?,
        };
        Ok(Packet::Attrs {
            id,
            attrs: attrs_from_metadata(&md),
        })
    }

    fn op_setstat(&mut self, id: u32, path: Vec<u8>, attrs: Attrs) -> Result<Packet, SftpError> {
        self.require_writable()?;
        let p = self.resolve(&path)?;
        apply_attrs(
            &p,
            &attrs,
            self.opts.root.is_some(),
            self.opts.max_set_len,
            self.opts.allow_special_bits,
        )?;
        Ok(status_ok(id))
    }

    fn op_fsetstat(&mut self, id: u32, handle: Vec<u8>, attrs: Attrs) -> Result<Packet, SftpError> {
        self.require_writable()?;
        let h = parse_handle(&handle)?;
        match self
            .handles
            .get(&h)
            .ok_or_else(|| SftpError::status_msg(FxpStatus::Failure, "invalid handle"))?
        {
            // A rename can leave the original name pointing at a different
            // file. Use the same open file as READ, WRITE and FSTAT.
            FileHandle::File { file, .. } => apply_file_attrs(file, &attrs, &self.opts)?,
            FileHandle::Dir { path, .. } => apply_attrs(
                path,
                &attrs,
                self.opts.root.is_some(),
                self.opts.max_set_len,
                self.opts.allow_special_bits,
            )?,
        }
        Ok(status_ok(id))
    }

    fn op_opendir(&mut self, id: u32, path: Vec<u8>) -> Result<Packet, SftpError> {
        let p = self.resolve(&path)?;
        // Inside a jail, refuse to traverse a symlink at the final
        // component for directories too — otherwise a writable jail
        // could host a symlink pointing outside, letting `read_dir`
        // enumerate the target. op_open already does this with
        // O_NOFOLLOW; symlink_metadata is the equivalent for dirs
        // (we can't pass O_NOFOLLOW to read_dir directly without
        // dropping to openat2 / fdopendir). Match the wording used by
        // `map_open_err` so a probe can't distinguish "absent" from
        // "symlinked".
        if self.opts.root.is_some() {
            let md = fs::symlink_metadata(&p)?;
            if md.file_type().is_symlink() {
                return Err(SftpError::status_msg(
                    FxpStatus::NoSuchFile,
                    "symlink rejected",
                ));
            }
        }
        let iter = fs::read_dir(&p)?;
        let handle = self.alloc_handle(FileHandle::Dir {
            iter: Some(iter),
            path: p,
            eof_sent: false,
        })?;
        Ok(Packet::Handle { id, handle })
    }

    fn op_readdir(&mut self, id: u32, handle: Vec<u8>) -> Result<Packet, SftpError> {
        let h = parse_handle(&handle)?;
        let entry = self
            .handles
            .get_mut(&h)
            .ok_or_else(|| SftpError::status_msg(FxpStatus::Failure, "invalid handle"))?;
        let (iter, eof_sent) = match entry {
            FileHandle::Dir { iter, eof_sent, .. } => (iter, eof_sent),
            _ => return Ok(status_pkt(id, FxpStatus::Failure, "handle is not a dir")),
        };
        if *eof_sent {
            return Ok(status_pkt(id, FxpStatus::Eof, "eof"));
        }
        let mut entries = Vec::new();
        if let Some(it) = iter.as_mut() {
            for _ in 0..128 {
                match it.next() {
                    Some(Ok(de)) => {
                        let filename = path_bytes(de.file_name())?;
                        let md = match de.metadata() {
                            Ok(m) => m,
                            Err(_) => continue,
                        };
                        let attrs = attrs_from_metadata(&md);
                        let longname = format_long_name(&filename, &attrs);
                        entries.push(NameEntry {
                            filename,
                            longname,
                            attrs,
                        });
                    }
                    Some(Err(_)) => continue,
                    None => {
                        *eof_sent = true;
                        break;
                    }
                }
            }
        }
        if entries.is_empty() {
            *eof_sent = true;
            return Ok(status_pkt(id, FxpStatus::Eof, "eof"));
        }
        Ok(Packet::Name { id, entries })
    }

    fn op_remove(&mut self, id: u32, path: Vec<u8>) -> Result<Packet, SftpError> {
        self.require_writable()?;
        let p = self.resolve(&path)?;
        // Jail consistency: reject a symlinked final component before unlinking
        // (matches op_setstat/op_opendir). `resolve()` is only a lexical check.
        self.reject_symlink_when_jailed(&p)?;
        fs::remove_file(&p)?;
        Ok(status_ok(id))
    }

    fn op_mkdir(&mut self, id: u32, path: Vec<u8>, attrs: Attrs) -> Result<Packet, SftpError> {
        self.require_writable()?;
        let p = self.resolve(&path)?;
        fs::create_dir(&p)?;
        let _ = apply_attrs(
            &p,
            &attrs,
            self.opts.root.is_some(),
            self.opts.max_set_len,
            self.opts.allow_special_bits,
        );
        Ok(status_ok(id))
    }

    fn op_rmdir(&mut self, id: u32, path: Vec<u8>) -> Result<Packet, SftpError> {
        self.require_writable()?;
        let p = self.resolve(&path)?;
        // Jail consistency: reject a symlinked final component before removing
        // (matches op_setstat/op_opendir). `resolve()` is only a lexical check.
        self.reject_symlink_when_jailed(&p)?;
        fs::remove_dir(&p)?;
        Ok(status_ok(id))
    }

    fn op_realpath(&mut self, id: u32, path: Vec<u8>) -> Result<Packet, SftpError> {
        let p = self.resolve(&path)?;
        // When a jail is configured AND the operator opted in via
        // `hide_jail_in_realpath`, present paths to the client relative
        // to the jail root so the absolute filesystem layout doesn't
        // leak (e.g. the client sees `/u/foo` rather than
        // `/srv/jail/u/foo`). Default is off to preserve historical
        // behaviour for existing callers that still depend on the
        // unconfined path.
        let display = if self.opts.hide_jail_in_realpath {
            if let Some(root) = self.opts.root.as_deref() {
                let root_clean = lexically_clean(root);
                match p.strip_prefix(&root_clean) {
                    Ok(suffix) => {
                        let mut out = PathBuf::from("/");
                        if suffix.as_os_str().is_empty() {
                            out
                        } else {
                            out.push(suffix);
                            out
                        }
                    }
                    Err(_) => PathBuf::from("/"),
                }
            } else {
                p
            }
        } else {
            p
        };
        let bytes = path_bytes(display.into_os_string())?;
        let entry = NameEntry {
            filename: bytes.clone(),
            longname: bytes,
            attrs: Attrs::default(),
        };
        Ok(Packet::Name {
            id,
            entries: vec![entry],
        })
    }

    fn op_rename(
        &mut self,
        id: u32,
        oldpath: Vec<u8>,
        newpath: Vec<u8>,
    ) -> Result<Packet, SftpError> {
        self.require_writable()?;
        let from = self.resolve(&oldpath)?;
        let to = self.resolve(&newpath)?;
        // Jail consistency: reject a symlinked final component on either
        // operand before renaming (matches op_setstat/op_opendir). `resolve()`
        // is only a lexical check, so a symlink at `from`/`to` could otherwise
        // redirect the rename outside the jail.
        self.reject_symlink_when_jailed(&from)?;
        // A rename destination normally doesn't exist yet; only a present
        // one can be a symlink.
        if fs::symlink_metadata(&to).is_ok() {
            self.reject_symlink_when_jailed(&to)?;
        }
        // SFTP v3 RENAME refuses to overwrite the destination.
        if to.exists() {
            return Ok(status_pkt(id, FxpStatus::Failure, "destination exists"));
        }
        fs::rename(&from, &to)?;
        Ok(status_ok(id))
    }

    fn op_readlink(&mut self, id: u32, path: Vec<u8>) -> Result<Packet, SftpError> {
        let p = self.resolve(&path)?;
        let tgt = fs::read_link(&p)?;
        // Jail: never echo a target that leaves the jail (that would disclose
        // host paths to the client and describe exactly what the jail hides),
        // and present in-jail absolute targets relative to the jail root the
        // same way `op_realpath` does under `hide_jail_in_realpath`.
        let display = match self.opts.root.as_deref() {
            None => tgt,
            Some(root) => {
                let root_clean = lexically_clean(root);
                if tgt.is_absolute() {
                    let cleaned = lexically_clean(&tgt);
                    if !is_inside(&cleaned, &root_clean) {
                        return Ok(status_pkt(
                            id,
                            FxpStatus::PermissionDenied,
                            "symlink target escapes jail",
                        ));
                    }
                    if self.opts.hide_jail_in_realpath {
                        let mut out = PathBuf::from("/");
                        if let Ok(suffix) = cleaned.strip_prefix(&root_clean) {
                            out.push(suffix);
                        }
                        out
                    } else {
                        cleaned
                    }
                } else {
                    // Relative target: resolve lexically against the link's
                    // parent (where it will be followed from) and refuse it if
                    // it walks above the jail — for links planted
                    // out-of-band (`op_symlink` refuses any `..` target).
                    let link_parent = p.parent().unwrap_or(Path::new("/"));
                    let cleaned = lexically_clean(&link_parent.join(&tgt));
                    let has_parent_residue = cleaned
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir));
                    if has_parent_residue || !is_inside(&cleaned, &root_clean) {
                        return Ok(status_pkt(
                            id,
                            FxpStatus::PermissionDenied,
                            "symlink target escapes jail",
                        ));
                    }
                    tgt
                }
            }
        };
        let bytes = path_bytes(display.into_os_string())?;
        Ok(Packet::Name {
            id,
            entries: vec![NameEntry {
                filename: bytes.clone(),
                longname: bytes,
                attrs: Attrs::default(),
            }],
        })
    }

    fn op_symlink(
        &mut self,
        id: u32,
        target_path: Vec<u8>,
        link_path: Vec<u8>,
    ) -> Result<Packet, SftpError> {
        self.require_writable()?;
        // OpenSSH order: (target, link). We resolve only link_path against
        // the jail; the target is stored verbatim in the symlink, as POSIX
        // doesn't require it to exist or be inside any tree.
        let link = self.resolve(&link_path)?;
        let target = wire_path(&target_path)?;
        // When a jail is configured, refuse absolute targets and any
        // relative target containing a `..` component, so every symlink
        // created through this session points strictly *downward* from
        // the directory it sits in.
        //
        // A lexical "does `parent/target` stay inside the jail" check is
        // not enough: the kernel resolves `..` after following
        // intermediate symlinks, so a chain of individually-lexically-safe
        // links (`a/s -> ..`, then `a/t -> s/../..`) or a later rename of
        // the directory holding a `..` link (`a/b/s -> ../..`, then
        // `mv a/b b`) lands outside the jail, and the final-component
        // `O_NOFOLLOW`/`symlink_metadata` guards never see the
        // intermediate hops. Downward-only links cannot escape whatever
        // they are chained with or wherever they are moved. A full fix
        // would resolve every path with `openat2(RESOLVE_BENEATH)`.
        if self.opts.root.is_some() {
            if target.is_absolute() {
                return Ok(status_pkt(
                    id,
                    FxpStatus::PermissionDenied,
                    "absolute symlink target rejected by jail",
                ));
            }
            if target
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Ok(status_pkt(
                    id,
                    FxpStatus::PermissionDenied,
                    "symlink target escapes jail",
                ));
            }
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, &link)?;
            Ok(status_ok(id))
        }
        #[cfg(not(unix))]
        {
            let _ = (target, link);
            Ok(status_pkt(id, FxpStatus::OpUnsupported, "symlink"))
        }
    }

    fn op_extended(
        &mut self,
        id: u32,
        request: Vec<u8>,
        data: Vec<u8>,
    ) -> Result<Packet, SftpError> {
        // OpenSSH extension names are ASCII; non-UTF-8 ones can't match any
        // known extension and fall through to the OpUnsupported tail.
        let name = match std::str::from_utf8(&request) {
            Ok(s) => s,
            Err(_) => {
                return Ok(status_pkt(
                    id,
                    FxpStatus::OpUnsupported,
                    "unknown extension",
                ));
            }
        };
        match name {
            EXT_POSIX_RENAME => self.op_ext_posix_rename(id, &data),
            EXT_HARDLINK => self.op_ext_hardlink(id, &data),
            EXT_FSYNC => self.op_ext_fsync(id, &data),
            EXT_STATVFS => self.op_ext_statvfs(id, &data),
            EXT_FSTATVFS => self.op_ext_fstatvfs(id, &data),
            EXT_USERS_GROUPS_BY_ID => self.op_ext_users_groups_by_id(id, &data),
            EXT_LSETSTAT => self.op_ext_lsetstat(id, &data),
            EXT_LIMITS => self.op_ext_limits(id),
            EXT_EXPAND_PATH => self.op_ext_expand_path(id, &data),
            EXT_COPY_DATA => self.op_ext_copy_data(id, &data),
            EXT_HOME_DIRECTORY => self.op_ext_home_directory(id, &data),
            _ => Ok(status_pkt(
                id,
                FxpStatus::OpUnsupported,
                "unknown extension",
            )),
        }
    }

    /// `users-groups-by-id@openssh.com`: two strings of packed `uint32` ids
    /// in, two strings of name strings out (empty for an unknown id).
    fn op_ext_users_groups_by_id(&mut self, id: u32, data: &[u8]) -> Result<Packet, SftpError> {
        /// Ids per request: what one `ls -l` needs, bounded.
        const MAX_IDS: usize = 1024;
        let mut r = Reader::new(data);
        let uids = r.read_string()?.to_vec();
        let gids = r.read_string()?.to_vec();
        if uids.len() % 4 != 0 || gids.len() % 4 != 0 || (uids.len() + gids.len()) / 4 > MAX_IDS {
            return Ok(status_pkt(id, FxpStatus::BadMessage, "bad id list"));
        }
        let names = |ids: &[u8], lookup: &dyn Fn(u32) -> Option<String>| {
            let mut out = Vec::new();
            for c in ids.chunks(4) {
                let n = lookup(u32::from_be_bytes([c[0], c[1], c[2], c[3]])).unwrap_or_default();
                out.extend_from_slice(&(n.len() as u32).to_be_bytes());
                out.extend_from_slice(n.as_bytes());
            }
            out
        };
        // A jailed session must not learn which accounts the host has (as
        // for `home-directory` / `expand-path`): every id is unknown, which
        // clients show as the number.
        let jailed = self.opts.root.is_some();
        #[cfg(unix)]
        let (users, groups) = (
            names(&uids, &|u| {
                if jailed {
                    return None;
                }
                nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(u))
                    .ok()
                    .flatten()
                    .map(|u| u.name)
            }),
            names(&gids, &|g| {
                if jailed {
                    return None;
                }
                nix::unistd::Group::from_gid(nix::unistd::Gid::from_raw(g))
                    .ok()
                    .flatten()
                    .map(|g| g.name)
            }),
        );
        #[cfg(not(unix))]
        let (users, groups) = {
            let _ = jailed;
            (names(&uids, &|_| None), names(&gids, &|_| None))
        };
        let mut reply = Vec::with_capacity(8 + users.len() + groups.len());
        reply.extend_from_slice(&(users.len() as u32).to_be_bytes());
        reply.extend_from_slice(&users);
        reply.extend_from_slice(&(groups.len() as u32).to_be_bytes());
        reply.extend_from_slice(&groups);
        Ok(Packet::ExtendedReply { id, data: reply })
    }

    /// `limits@openssh.com`: maximum packet, read and write lengths, and
    /// open handles.
    fn op_ext_limits(&mut self, id: u32) -> Result<Packet, SftpError> {
        let max_packet = u64::from(packet::MAX_PACKET_SIZE);
        let max_read = u64::from(packet::MAX_PACKET_SIZE / 2);
        let mut reply = Vec::with_capacity(32);
        reply.extend_from_slice(&max_packet.to_be_bytes());
        reply.extend_from_slice(&max_read.to_be_bytes());
        reply.extend_from_slice(&max_read.to_be_bytes());
        reply.extend_from_slice(&(self.opts.max_handles as u64).to_be_bytes());
        Ok(Packet::ExtendedReply { id, data: reply })
    }

    /// A user's home directory, from the password database (`None` for
    /// an unknown user; the session user's own when `user` is empty).
    fn home_of(user: &str) -> Option<PathBuf> {
        #[cfg(unix)]
        {
            let u = if user.is_empty() {
                nix::unistd::User::from_uid(nix::unistd::getuid())
            } else {
                nix::unistd::User::from_name(user)
            };
            u.ok().flatten().map(|u| u.dir)
        }
        #[cfg(not(unix))]
        {
            let _ = user;
            std::env::var_os("USERPROFILE").map(PathBuf::from)
        }
    }

    /// [`Self::home_of`], except that under a jail a home outside it is
    /// reported exactly like an unknown user, so a jailed client can
    /// neither learn host paths nor probe which accounts exist.
    fn home_in_jail(&self, user: &str) -> Option<PathBuf> {
        let home = lexically_clean(&Self::home_of(user)?);
        match self.opts.root.as_deref() {
            Some(root) if !is_inside(&home, &lexically_clean(root)) => None,
            _ => Some(home),
        }
    }

    /// `expand-path@openssh.com`: `~` and `~user` expanded, then as
    /// `realpath`.
    fn op_ext_expand_path(&mut self, id: u32, data: &[u8]) -> Result<Packet, SftpError> {
        let mut r = Reader::new(data);
        let path = r.read_string()?.to_vec();
        let expanded = match path.strip_prefix(b"~") {
            Some(rest) => {
                let (user, tail) = match rest.iter().position(|c| *c == b'/') {
                    Some(i) => (&rest[..i], &rest[i + 1..]),
                    None => (rest, &b""[..]),
                };
                let home = self
                    .home_in_jail(&String::from_utf8_lossy(user))
                    .ok_or_else(|| SftpError::status_msg(FxpStatus::NoSuchFile, "no such user"))?;
                let mut p = path_bytes(home.into_os_string())?;
                if !tail.is_empty() {
                    p.push(b'/');
                    p.extend_from_slice(tail);
                }
                p
            }
            None => path,
        };
        self.op_realpath(id, expanded)
    }

    /// `home-directory`: a user's home directory.
    fn op_ext_home_directory(&mut self, id: u32, data: &[u8]) -> Result<Packet, SftpError> {
        let mut r = Reader::new(data);
        let user = String::from_utf8_lossy(r.read_string()?).into_owned();
        match self.home_in_jail(&user) {
            // Through `realpath`, so a jailed client sees the home relative
            // to the jail root (under `hide_jail_in_realpath`).
            Some(home) => self.op_realpath(id, path_bytes(home.into_os_string())?),
            None => Ok(status_pkt(id, FxpStatus::NoSuchFile, "no such user")),
        }
    }

    /// `copy-data`: copy `len` bytes (0: to the end of file) from one open
    /// file to another, as OpenSSH's sftp-server (not within one file).
    fn op_ext_copy_data(&mut self, id: u32, data: &[u8]) -> Result<Packet, SftpError> {
        self.require_writable()?;
        let mut r = Reader::new(data);
        let rh = parse_handle(r.read_string()?)?;
        let mut roff = r.read_u64()?;
        let len = r.read_u64()?;
        let wh = parse_handle(r.read_string()?)?;
        let mut woff = r.read_u64()?;
        let file_of = |h: u64| match self.handles.get(&h) {
            Some(FileHandle::File { file, path, .. }) => Some((file, path)),
            _ => None,
        };
        let (Some((rf, rp)), Some((wf, wp))) = (file_of(rh), file_of(wh)) else {
            return Ok(status_pkt(id, FxpStatus::Failure, "invalid handle"));
        };
        // Compare the open files themselves, not the path text: a hard link
        // or a symlinked directory names the same inode under another path,
        // and copying a file onto itself ahead of the read offset never
        // reaches EOF.
        let (rmd, wmd) = (rf.metadata()?, wf.metadata()?);
        #[cfg(unix)]
        let same = {
            use std::os::unix::fs::MetadataExt;
            let _ = (rp, wp);
            (rmd.dev(), rmd.ino()) == (wmd.dev(), wmd.ino())
        };
        #[cfg(not(unix))]
        let same = {
            let _ = &wmd;
            rp == wp
        };
        if rh == wh || same {
            return Ok(status_pkt(id, FxpStatus::Failure, "same file"));
        }
        // Only a regular file has a size to stop at (`/dev/zero` or a FIFO
        // would keep the session copying forever).
        if !rmd.is_file() {
            return Ok(status_pkt(
                id,
                FxpStatus::Failure,
                "copy source is not a regular file",
            ));
        }
        let (mut rf, mut wf) = (rf.try_clone()?, wf.try_clone()?);
        // Never copy past the source's size as of now, so a source that
        // grows meanwhile cannot keep the copy going.
        let avail = rmd.len().saturating_sub(roff);
        let mut left = if len == 0 { avail } else { len.min(avail) };
        let mut buf = vec![0u8; 64 * 1024];
        while left > 0 {
            let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
            rf.seek(SeekFrom::Start(roff))?;
            let n = rf.read(&mut buf[..want])?;
            if n == 0 {
                break;
            }
            wf.seek(SeekFrom::Start(woff))?;
            wf.write_all(&buf[..n])?;
            roff += n as u64;
            woff += n as u64;
            left -= n as u64;
        }
        Ok(status_ok(id))
    }

    /// `lsetstat@openssh.com`: `setstat` on the path itself, a symlink
    /// included (whose mode cannot be changed on Linux).
    fn op_ext_lsetstat(&mut self, id: u32, data: &[u8]) -> Result<Packet, SftpError> {
        self.require_writable()?;
        let mut r = Reader::new(data);
        let path = r.read_string()?.to_vec();
        let attrs = packet::decode_attrs(&mut r)?;
        let p = self.resolve(&path)?;
        let is_link = fs::symlink_metadata(&p)?.file_type().is_symlink();
        if !is_link {
            // No symlink to follow: setstat, refusing to follow one that
            // appears meanwhile.
            apply_attrs(
                &p,
                &attrs,
                true,
                self.opts.max_set_len,
                self.opts.allow_special_bits,
            )?;
            return Ok(status_ok(id));
        }
        if attrs.size.is_some() || attrs.permissions.is_some() {
            return Ok(status_pkt(
                id,
                FxpStatus::OpUnsupported,
                "cannot set the size or mode of a symlink",
            ));
        }
        #[cfg(unix)]
        {
            use nix::fcntl::AtFlags;
            if let Some((uid, gid)) = attrs.uid_gid {
                nix::unistd::fchownat(
                    nix::fcntl::AT_FDCWD,
                    &p,
                    Some(nix::unistd::Uid::from_raw(uid)),
                    Some(nix::unistd::Gid::from_raw(gid)),
                    AtFlags::AT_SYMLINK_NOFOLLOW,
                )
                .map_err(|e| {
                    SftpError::status_msg(
                        super::extensions::fxp_status_from_errno(e),
                        "lchown failed",
                    )
                })?;
            }
            if let Some((atime, mtime)) = attrs.atime_mtime {
                use nix::sys::stat::{UtimensatFlags, utimensat};
                use nix::sys::time::TimeSpec;
                let ts = |t: u32| TimeSpec::new(i64::from(t) as _, 0);
                utimensat(
                    nix::fcntl::AT_FDCWD,
                    &p,
                    &ts(atime),
                    &ts(mtime),
                    UtimensatFlags::NoFollowSymlink,
                )
                .map_err(|e| {
                    SftpError::status_msg(
                        super::extensions::fxp_status_from_errno(e),
                        "lutimes failed",
                    )
                })?;
            }
        }
        Ok(status_ok(id))
    }

    fn op_ext_posix_rename(&mut self, id: u32, data: &[u8]) -> Result<Packet, SftpError> {
        self.require_writable()?;
        let mut r = Reader::new(data);
        let oldpath = r.read_string()?.to_vec();
        let newpath = r.read_string()?.to_vec();
        let from = self.resolve(&oldpath)?;
        let to = self.resolve(&newpath)?;
        // Jail consistency: reject a symlinked final component on either
        // operand before renaming (matches op_setstat/op_opendir). `resolve()`
        // is only a lexical check, so a symlink at `from`/`to` could otherwise
        // redirect the rename outside the jail.
        self.reject_symlink_when_jailed(&from)?;
        // A rename destination normally doesn't exist yet; only a present
        // one can be a symlink.
        if fs::symlink_metadata(&to).is_ok() {
            self.reject_symlink_when_jailed(&to)?;
        }
        // OpenSSH posix-rename intentionally overwrites the destination —
        // that's the whole reason it exists alongside SFTP v3 RENAME.
        fs::rename(&from, &to)?;
        Ok(status_ok(id))
    }

    fn op_ext_hardlink(&mut self, id: u32, data: &[u8]) -> Result<Packet, SftpError> {
        self.require_writable()?;
        let mut r = Reader::new(data);
        let oldpath = r.read_string()?.to_vec();
        let newpath = r.read_string()?.to_vec();
        let src = self.resolve(&oldpath)?;
        let dst = self.resolve(&newpath)?;
        // `std::fs::hard_link` follows symlinks at `src` on most platforms.
        // When jailed, refuse if either path's final component is a symlink
        // so a planted symlink can't be the lever to materialise an
        // outside-the-jail inode reference inside the jail.
        if self.opts.root.is_some() {
            let src_md = fs::symlink_metadata(&src)?;
            if src_md.file_type().is_symlink() {
                return Err(SftpError::status_msg(
                    FxpStatus::NoSuchFile,
                    "symlink rejected",
                ));
            }
        }
        fs::hard_link(&src, &dst)?;
        Ok(status_ok(id))
    }

    fn op_ext_fsync(&mut self, id: u32, data: &[u8]) -> Result<Packet, SftpError> {
        let mut r = Reader::new(data);
        let handle = r.read_string()?.to_vec();
        let h = parse_handle(&handle)?;
        let entry = self
            .handles
            .get(&h)
            .ok_or_else(|| SftpError::status_msg(FxpStatus::Failure, "invalid handle"))?;
        let file = match entry {
            FileHandle::File { file, .. } => file,
            _ => return Ok(status_pkt(id, FxpStatus::Failure, "handle is not a file")),
        };
        file.sync_all()?;
        Ok(status_ok(id))
    }

    #[cfg(unix)]
    fn op_ext_statvfs(&mut self, id: u32, data: &[u8]) -> Result<Packet, SftpError> {
        let mut r = Reader::new(data);
        let path = r.read_string()?.to_vec();
        let p = self.resolve(&path)?;
        let s = nix::sys::statvfs::statvfs(&p).map_err(|e| {
            SftpError::status_msg(
                super::extensions::fxp_status_from_errno(e),
                "statvfs failed",
            )
        })?;
        let reply = super::extensions::StatvfsReply::from_nix(&s);
        Ok(Packet::ExtendedReply {
            id,
            data: reply.encode(),
        })
    }

    #[cfg(not(unix))]
    fn op_ext_statvfs(&mut self, id: u32, _data: &[u8]) -> Result<Packet, SftpError> {
        Ok(status_pkt(
            id,
            FxpStatus::OpUnsupported,
            "statvfs not supported on this platform",
        ))
    }

    #[cfg(unix)]
    fn op_ext_fstatvfs(&mut self, id: u32, data: &[u8]) -> Result<Packet, SftpError> {
        let mut r = Reader::new(data);
        let handle = r.read_string()?.to_vec();
        let h = parse_handle(&handle)?;
        let entry = self
            .handles
            .get(&h)
            .ok_or_else(|| SftpError::status_msg(FxpStatus::Failure, "invalid handle"))?;
        // fstatvfs needs an `AsFd`. Both File and ReadDir implement it on
        // Unix; on dir handles we already keep the ReadDir wrapper, but its
        // AsFd impl isn't guaranteed across libc versions — fall back to
        // statvfs(path) for directories.
        let s = match entry {
            FileHandle::File { file, .. } => nix::sys::statvfs::fstatvfs(file),
            FileHandle::Dir { path, .. } => nix::sys::statvfs::statvfs(path),
        }
        .map_err(|e| {
            SftpError::status_msg(
                super::extensions::fxp_status_from_errno(e),
                "fstatvfs failed",
            )
        })?;
        let reply = super::extensions::StatvfsReply::from_nix(&s);
        Ok(Packet::ExtendedReply {
            id,
            data: reply.encode(),
        })
    }

    #[cfg(not(unix))]
    fn op_ext_fstatvfs(&mut self, id: u32, _data: &[u8]) -> Result<Packet, SftpError> {
        Ok(status_pkt(
            id,
            FxpStatus::OpUnsupported,
            "fstatvfs not supported on this platform",
        ))
    }
}

fn parse_handle(raw: &[u8]) -> Result<u64, SftpError> {
    if raw.len() != 8 {
        return Err(SftpError::status_msg(FxpStatus::Failure, "invalid handle"));
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(raw);
    Ok(u64::from_le_bytes(bytes))
}

fn attrs_from_metadata(md: &fs::Metadata) -> Attrs {
    let mut a = Attrs {
        size: Some(md.len()),
        ..Default::default()
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.uid_gid = Some((md.uid(), md.gid()));
        a.permissions = Some(md.mode());
        let atime = md.atime().clamp(0, u32::MAX as i64) as u32;
        let mtime = md.mtime().clamp(0, u32::MAX as i64) as u32;
        a.atime_mtime = Some((atime, mtime));
    }
    #[cfg(not(unix))]
    {
        let mode = if md.is_dir() { 0o040755 } else { 0o100644 };
        a.permissions = Some(mode);
    }
    a
}

/// Mask the file-type and special bits out of a mode supplied by an SFTP
/// peer. By default we strip setuid/setgid/sticky (0o7000) to prevent a
/// hostile uploader from planting suid binaries; the high file-type bits
/// (0o170000) are always stripped because the syscalls below take just the
/// permission portion.
///
/// Only the Unix code paths apply uploaded modes (Windows ignores the
/// permission bits entirely), so gate the helper to `cfg(unix)` to avoid a
/// dead-code lint on Windows.
#[cfg(unix)]
fn mask_mode(mode: u32, allow_special_bits: bool) -> u32 {
    if allow_special_bits {
        mode & 0o7777
    } else {
        mode & 0o0777
    }
}

/// Translate an `open(2)` error into an `SftpError`, mapping the `ELOOP`
/// raised by `O_NOFOLLOW` to `FX_NO_SUCH_FILE` so a client probing for a
/// planted symlink can't distinguish "absent" from "is a symlink".
fn map_open_err(e: io::Error) -> SftpError {
    #[cfg(unix)]
    {
        if let Some(40) = e.raw_os_error() {
            // ELOOP on Linux
            return SftpError::status_msg(FxpStatus::NoSuchFile, "symlink rejected");
        }
        if let Some(62) = e.raw_os_error() {
            // ELOOP on macOS/BSD
            return SftpError::status_msg(FxpStatus::NoSuchFile, "symlink rejected");
        }
    }
    SftpError::Io(e)
}

fn check_set_len(size: u64, max_set_len: u64) -> Result<(), SftpError> {
    if size > max_set_len {
        return Err(SftpError::status_msg(
            FxpStatus::PermissionDenied,
            "set_len above configured maximum",
        ));
    }
    Ok(())
}

fn apply_file_attrs(file: &File, a: &Attrs, opts: &SftpServerOptions) -> Result<(), SftpError> {
    if let Some(size) = a.size {
        check_set_len(size, opts.max_set_len)?;
        file.set_len(size)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, fchown};
        if let Some(mode) = a.permissions {
            file.set_permissions(fs::Permissions::from_mode(mask_mode(
                mode,
                opts.allow_special_bits,
            )))?;
        }
        if let Some((uid, gid)) = a.uid_gid {
            fchown(file, Some(uid), Some(gid))?;
        }
    }
    if let Some((atime, mtime)) = a.atime_mtime {
        use std::time::{Duration, UNIX_EPOCH};
        let times = fs::FileTimes::new()
            .set_accessed(UNIX_EPOCH + Duration::from_secs(atime.into()))
            .set_modified(UNIX_EPOCH + Duration::from_secs(mtime.into()));
        file.set_times(times)?;
    }
    Ok(())
}

fn apply_attrs(
    path: &Path,
    a: &Attrs,
    jailed: bool,
    max_set_len: u64,
    allow_special_bits: bool,
) -> Result<(), SftpError> {
    if let Some(size) = a.size {
        check_set_len(size, max_set_len)?;
        // Open with O_NOFOLLOW when jailed so we can't be lured into
        // truncating a file outside the jail through a planted symlink.
        let mut opt = OpenOptions::new();
        opt.write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if jailed {
                opt.custom_flags(nix::libc::O_NOFOLLOW);
            }
        }
        let _ = jailed;
        match opt.open(path) {
            Ok(f) => f.set_len(size)?,
            Err(e) => return Err(map_open_err(e)),
        }
    }
    #[cfg(unix)]
    {
        use nix::sys::stat::{FchmodatFlags, Mode, fchmodat};
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::fs::PermissionsExt;
        if let Some(mode) = a.permissions {
            let masked = mask_mode(mode, allow_special_bits);
            if jailed {
                // To prevent traversal through a symlink, open the target
                // with O_NOFOLLOW first and apply permissions via the fd
                // (fchmod). If open fails (typically ELOOP on a planted
                // symlink), refuse — falling back to a path-based chmod
                // would defeat the safety.
                let mut opt = OpenOptions::new();
                opt.read(true);
                opt.custom_flags(nix::libc::O_NOFOLLOW);
                match opt.open(path) {
                    Ok(f) => f.set_permissions(fs::Permissions::from_mode(masked))?,
                    Err(e) => {
                        // ELOOP from O_NOFOLLOW means the final component
                        // is a symlink — reject before we try anything
                        // else. `map_open_err` turns ELOOP into
                        // `FxpStatus::NoSuchFile` so a probe can't
                        // distinguish "absent" from "symlinked".
                        let code = e.raw_os_error();
                        if matches!(code, Some(40) | Some(62)) {
                            return Err(map_open_err(e));
                        }
                        // Otherwise: directories can't always be opened
                        // O_RDONLY. Fall back to `fchmodat(AT_SYMLINK_NOFOLLOW)`,
                        // which atomically refuses to follow a symlink at
                        // the final component. The old code did
                        // `symlink_metadata` then `set_permissions(path,...)`,
                        // which is racy — an attacker who swapped in a
                        // symlink between the two syscalls would retarget
                        // the chmod onto the symlink's victim. fchmodat
                        // collapses both into a single atomic check.
                        let mode_bits = Mode::from_bits_truncate(masked as nix::libc::mode_t);
                        fchmodat(
                            nix::fcntl::AT_FDCWD,
                            path,
                            mode_bits,
                            FchmodatFlags::NoFollowSymlink,
                        )
                        .map_err(|e| match e {
                            // ELOOP, or EOPNOTSUPP on Linux where chmod
                            // on a symlink is unsupported: treat as a
                            // rejected symlink (same NoSuchFile mapping
                            // as map_open_err).
                            nix::errno::Errno::ELOOP | nix::errno::Errno::EOPNOTSUPP => {
                                SftpError::status_msg(FxpStatus::NoSuchFile, "symlink rejected")
                            }
                            other => SftpError::Io(io::Error::from_raw_os_error(other as i32)),
                        })?;
                    }
                }
            } else {
                fs::set_permissions(path, fs::Permissions::from_mode(masked))?;
            }
        }
        // Ownership and times, as OpenSSH's sftp-server applies them
        // (`scp -p`, `put -p`, `chown`). Jailed sessions never follow a
        // symlink at the final component.
        let follow = if jailed {
            nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW
        } else {
            nix::fcntl::AtFlags::empty()
        };
        let errno_to_sftp = |e: nix::errno::Errno| match e {
            nix::errno::Errno::EPERM | nix::errno::Errno::EACCES => {
                SftpError::status_msg(FxpStatus::PermissionDenied, "permission denied")
            }
            nix::errno::Errno::ELOOP => {
                SftpError::status_msg(FxpStatus::NoSuchFile, "symlink rejected")
            }
            other => SftpError::Io(io::Error::from_raw_os_error(other as i32)),
        };
        if let Some((uid, gid)) = a.uid_gid {
            nix::unistd::fchownat(
                nix::fcntl::AT_FDCWD,
                path,
                Some(nix::unistd::Uid::from_raw(uid)),
                Some(nix::unistd::Gid::from_raw(gid)),
                follow,
            )
            .map_err(errno_to_sftp)?;
        }
        if let Some((atime, mtime)) = a.atime_mtime {
            use nix::sys::time::TimeSpec;
            let at = TimeSpec::new(i64::from(atime) as _, 0);
            let mt = TimeSpec::new(i64::from(mtime) as _, 0);
            let flags = if jailed {
                nix::sys::stat::UtimensatFlags::NoFollowSymlink
            } else {
                nix::sys::stat::UtimensatFlags::FollowSymlink
            };
            nix::sys::stat::utimensat(nix::fcntl::AT_FDCWD, path, &at, &mt, flags)
                .map_err(errno_to_sftp)?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (a, allow_special_bits);
    }
    Ok(())
}

fn format_long_name(name: &[u8], a: &Attrs) -> Vec<u8> {
    let mode = a.permissions.unwrap_or(0);
    let kind_ch = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o020000 => 'c',
        0o060000 => 'b',
        0o010000 => 'p',
        0o140000 => 's',
        _ => '-',
    };
    let perm = |bit: u32, ch: char| -> char { if mode & bit != 0 { ch } else { '-' } };
    let p = format!(
        "{}{}{}{}{}{}{}{}{}{}",
        kind_ch,
        perm(0o400, 'r'),
        perm(0o200, 'w'),
        perm(0o100, 'x'),
        perm(0o040, 'r'),
        perm(0o020, 'w'),
        perm(0o010, 'x'),
        perm(0o004, 'r'),
        perm(0o002, 'w'),
        perm(0o001, 'x'),
    );
    let size = a.size.unwrap_or(0);
    let (uid, gid) = a.uid_gid.unwrap_or((0, 0));
    // The `longname` is human-readable text rendered directly by clients
    // (e.g. `ls`). A filename containing terminal control sequences (ANSI/OSC
    // escapes, carriage returns, etc.) could hijack the client's terminal.
    // Replace control bytes (C0 < 0x20 and DEL 0x7f) with '?' in this display
    // string only. The actual `filename` field is left untouched so it
    // round-trips for subsequent operations.
    let name_str = sanitize_display(name);
    format!("{p} 1 {uid:>8} {gid:>8} {size:>10} Jan  1 00:00 {name_str}").into_bytes()
}

/// Replace ASCII control bytes (C0 range `< 0x20` and DEL `0x7f`) with '?' in
/// a lossy-decoded string, for inclusion in human-readable display output that
/// a client may render to a terminal. Non-control bytes (including valid
/// multibyte UTF-8) are preserved.
fn sanitize_display(name: &[u8]) -> String {
    String::from_utf8_lossy(name)
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn status_ok(id: u32) -> Packet {
    Packet::Status {
        id,
        code: FxpStatus::Ok,
        message: b"ok".to_vec(),
        lang: vec![],
    }
}

fn status_pkt(id: u32, code: FxpStatus, msg: &str) -> Packet {
    Packet::Status {
        id,
        code,
        message: msg.as_bytes().to_vec(),
        lang: vec![],
    }
}

fn status_from_err(id: u32, e: SftpError) -> Packet {
    match e {
        SftpError::Status { code, message } => Packet::Status {
            id,
            code,
            message: message.into_bytes(),
            lang: vec![],
        },
        SftpError::Io(io_err) => {
            let code = FxpStatus::from_io(&io_err);
            Packet::Status {
                id,
                code,
                message: io_err.to_string().into_bytes(),
                lang: vec![],
            }
        }
        SftpError::Format(s) => status_pkt(id, FxpStatus::BadMessage, s),
        SftpError::Protocol(s) => status_pkt(id, FxpStatus::BadMessage, s),
    }
}

#[cfg(test)]
mod server_tests {
    use super::*;

    #[test]
    fn format_long_name_strips_terminal_control_bytes() {
        // A hostile filename embedding an ANSI escape (ESC = 0x1b) and OSC
        // sequence plus a carriage return / DEL must not survive into the
        // human-readable `longname` a client renders on `ls`.
        let hostile = b"evil\x1b[31m\x1b]0;pwn\x07\rbad\x7f.txt";
        let attrs = Attrs {
            permissions: Some(0o100644),
            size: Some(0),
            uid_gid: Some((0, 0)),
            ..Attrs::default()
        };
        let out = format_long_name(hostile, &attrs);
        // No control byte (< 0x20 or 0x7f) may appear anywhere in the output.
        assert!(
            !out.iter().any(|&b| b < 0x20 || b == 0x7f),
            "longname must contain no control bytes: {out:?}"
        );
        // The visible (non-control) characters of the name are preserved.
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("evil"));
        assert!(s.contains("bad"));
        assert!(s.contains(".txt"));
    }

    #[test]
    fn sanitize_display_preserves_utf8_and_replaces_controls() {
        // Valid multibyte UTF-8 is kept; only control characters become '?'.
        assert_eq!(sanitize_display("café\t\nx".as_bytes()), "café??x");
        assert_eq!(sanitize_display(b"plain.txt"), "plain.txt");
    }
}
