//! Unix helpers shared by the client binaries. Keep native fallbacks for
//! targets that oscall does not yet support.

#![allow(dead_code)]

#[cfg(not(has_oscall))]
use std::os::fd::AsRawFd;
use std::os::fd::{AsFd, BorrowedFd};

/// The effective uid.
pub fn geteuid() -> u32 {
    #[cfg(has_oscall)]
    return oscall::process::unix::accounts::effective_user_id();
    #[cfg(not(has_oscall))]
    // SAFETY: geteuid(2) has no preconditions and cannot fail.
    unsafe {
        libc::geteuid()
    }
}

/// The real uid.
pub fn getuid() -> u32 {
    #[cfg(has_oscall)]
    return oscall::process::unix::accounts::user_id();
    #[cfg(not(has_oscall))]
    // SAFETY: getuid(2) has no preconditions and cannot fail.
    unsafe {
        libc::getuid()
    }
}

#[cfg(any(target_os = "fullrust", all(target_os = "macos", has_oscall)))]
pub fn passwd_entry(uid: u32) -> Option<(String, String)> {
    let mut buf = vec![0; 1024];
    loop {
        let size = buf.len();
        match oscall::process::unix::accounts::user_by_id(uid, &mut buf) {
            Ok(user) => {
                return Some((
                    String::from_utf8_lossy(user.name).into_owned(),
                    String::from_utf8_lossy(user.home).into_owned(),
                ));
            }
            Err(e) if e.kind() == oscall::ErrorKind::BufferTooSmall && size < 1 << 20 => {
                buf.resize(size * 2, 0);
            }
            Err(_) => return None,
        }
    }
}

// On hosted Linux getpwuid_r also consults configured NSS providers.
// oscall reads only local accounts there.
#[cfg(not(any(target_os = "fullrust", all(target_os = "macos", has_oscall))))]
/// The password database entry for `uid`: its login name and home directory.
pub fn passwd_entry(uid: u32) -> Option<(String, String)> {
    let mut buf = vec![0u8; 1024];
    loop {
        // SAFETY: `pw` and `buf` outlive the call and `buf.len()` is its
        // size; on success `result` points at `pw`, whose strings point
        // into `buf`, and both are read before either is dropped.
        let mut pw: libc::passwd = unsafe { core::mem::zeroed() };
        let mut result: *mut libc::passwd = core::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut pw,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        let field = |p: *const libc::c_char| {
            // SAFETY: getpwuid_r stored NUL-terminated strings in `buf`.
            (!p.is_null()).then(|| {
                unsafe { std::ffi::CStr::from_ptr(p) }
                    .to_string_lossy()
                    .into_owned()
            })
        };
        return Some((field(pw.pw_name)?, field(pw.pw_dir).unwrap_or_default()));
    }
}

/// Redirect one of this process's standard descriptors.
pub fn dup2(f: &impl AsFd, fd: i32) -> std::io::Result<()> {
    assert!((0..=2).contains(&fd));
    // SAFETY: the CLI owns the standard descriptor it redirects. The
    // source stays open and the process retains the target until exit.
    #[cfg(has_oscall)]
    unsafe {
        oscall::io::unix::dup2(&oscall::BorrowedHandle::from(f.as_fd()), fd).map_err(Into::into)
    }
    #[cfg(not(has_oscall))]
    if unsafe { libc::dup2(f.as_fd().as_raw_fd(), fd) } == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Best-effort detachment in the background child.
pub fn detach_session() {
    #[cfg(has_oscall)]
    let _ = oscall::process::unix::create_session();
    #[cfg(not(has_oscall))]
    // SAFETY: setsid has no preconditions.
    let _ = unsafe { libc::setsid() };
}

#[cfg(not(has_oscall))]
use libc::termios as Termios;
#[cfg(has_oscall)]
use oscall::io::unix::termios::{self, Termios};

/// Restore the terminal's original settings when a prompt finishes.
pub struct EchoGuard<'a> {
    fd: BorrowedFd<'a>,
    original: Termios,
}

impl<'a> EchoGuard<'a> {
    pub fn disable(tty: &'a impl AsFd) -> Option<Self> {
        let fd = tty.as_fd();
        #[cfg(has_oscall)]
        let original = termios::tcgetattr(oscall::BorrowedHandle::from(fd)).ok()?;
        #[cfg(not(has_oscall))]
        let original = {
            let mut attr = core::mem::MaybeUninit::uninit();
            // SAFETY: tcgetattr initializes the output on success.
            unsafe {
                if libc::tcgetattr(fd.as_raw_fd(), attr.as_mut_ptr()) != 0 {
                    return None;
                }
                attr.assume_init()
            }
        };
        let mut quiet = original;
        #[cfg(has_oscall)]
        {
            quiet.c_lflag &= !termios::ECHO;
            termios::tcsetattr(oscall::BorrowedHandle::from(fd), termios::TCSANOW, &quiet).ok()?;
        }
        #[cfg(not(has_oscall))]
        {
            quiet.c_lflag &= !libc::ECHO;
            // SAFETY: the settings came from this open terminal.
            if unsafe { libc::tcsetattr(fd.as_raw_fd(), libc::TCSANOW, &quiet) } != 0 {
                return None;
            }
        }
        Some(Self { fd, original })
    }
}

impl Drop for EchoGuard<'_> {
    fn drop(&mut self) {
        #[cfg(has_oscall)]
        let _ = termios::tcsetattr(
            oscall::BorrowedHandle::from(self.fd),
            termios::TCSANOW,
            &self.original,
        );
        #[cfg(not(has_oscall))]
        // SAFETY: the borrow keeps the original terminal open.
        unsafe {
            libc::tcsetattr(self.fd.as_raw_fd(), libc::TCSANOW, &self.original)
        };
    }
}
