//! Shared SCP and SFTP file opens. Unix opens can refuse a final symlink
//! atomically, including on targets where oscall is unavailable.

use std::fs::File;
use std::io;
use std::path::Path;

#[derive(Default)]
pub(crate) struct OpenOptions {
    pub read: bool,
    pub write: bool,
    pub append: bool,
    pub create: bool,
    pub create_new: bool,
    pub truncate: bool,
    // Unix only. The default creation mode is 0o666 before applying umask.
    pub mode: Option<u32>,
    pub no_follow: bool,
    pub directory: bool,
}

impl OpenOptions {
    #[cfg(all(unix, has_oscall))]
    pub(crate) fn open(&self, path: &Path) -> io::Result<File> {
        use std::os::fd::OwnedFd;

        let options = oscall::fs::OpenOptions::new()
            .read(self.read)
            .write(self.write)
            .append(self.append)
            .create(self.create)
            .create_new(self.create_new)
            .truncate(self.truncate)
            .mode(self.mode.unwrap_or(0o666))
            .no_follow(self.no_follow)
            .directory(self.directory);
        // Match std::fs::OpenOptions' retry on interrupted opens.
        loop {
            match oscall::fs::open(path, &options) {
                Ok(handle) => return Ok(File::from(OwnedFd::from(handle))),
                Err(e) if e.kind() == oscall::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    #[cfg(not(all(unix, has_oscall)))]
    pub(crate) fn open(&self, path: &Path) -> io::Result<File> {
        let mut options = File::options();
        options
            .read(self.read)
            .write(self.write)
            .append(self.append)
            .create(self.create)
            .create_new(self.create_new)
            .truncate(self.truncate);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut flags = 0;
            if self.no_follow {
                flags |= libc::O_NOFOLLOW;
            }
            if self.directory {
                flags |= libc::O_DIRECTORY;
            }
            options.custom_flags(flags).mode(self.mode.unwrap_or(0o666));
        }
        #[cfg(not(unix))]
        let _ = (self.mode, self.no_follow, self.directory);
        options.open(path)
    }
}
