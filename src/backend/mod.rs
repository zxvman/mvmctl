use anyhow::{anyhow, Context, Result};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use crate::config::VmConfig;
use crate::control;
use crate::log;
use crate::settings::GlobalConfig;

/// One `run` boots an extra ISO. Nothing is written back to the VM JSON.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsoMode {
    /// Installer. A guest reboot ends this run instead of returning to the ISO.
    Install,
    /// Rescue. A guest reboot boots this ISO again.
    Rescue,
}

impl IsoMode {
    pub fn as_str(self) -> &'static str {
        match self {
            IsoMode::Install => "install",
            IsoMode::Rescue => "rescue",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsoBoot {
    pub mode: IsoMode,
    pub path: PathBuf,
}

impl IsoBoot {
    pub fn prepare(mode: IsoMode, path: &Path) -> Result<Self> {
        let meta = fs::metadata(path)
            .with_context(|| format!("ISO '{}' does not exist", path.display()))?;
        if !meta.is_file() {
            return Err(anyhow!("ISO '{}' is not a regular file", path.display()));
        }
        let path = fs::canonicalize(path)
            .with_context(|| format!("Failed to resolve ISO '{}'", path.display()))?;
        Ok(Self { mode, path })
    }
}

pub fn iso_restart_ends_run(iso: Option<&IsoBoot>) -> bool {
    iso.is_some_and(|spec| spec.mode == IsoMode::Install)
}

pub fn startup_message(backend: &str, config: &VmConfig, iso: Option<&IsoBoot>) -> String {
    match iso {
        Some(spec) => {
            let policy = match spec.mode {
                IsoMode::Install => "guest reboot ends this run",
                IsoMode::Rescue => "guest reboot stays on this ISO",
            };
            format!(
                "starting {backend} VM '{}' from ISO {} ({}; {policy})",
                config.name,
                spec.path.display(),
                spec.mode.as_str()
            )
        }
        None => format!("starting {backend} VM '{}'", config.name),
    }
}

pub fn iso_install_ended(name: &str) {
    log::info(format!(
        "guest rebooted; ISO install of VM '{name}' ended. Start it again without --install to boot the disk"
    ));
}

pub trait HypervisorBackend {
    fn run(&self, config: &VmConfig, global: &GlobalConfig, iso: Option<&IsoBoot>) -> Result<()>;
    fn stop(&self, config: &VmConfig, global: &GlobalConfig) -> Result<()>;
    fn clean(&self, config: &VmConfig, global: &GlobalConfig) -> Result<()>;
}

/// Non-blocking exclusive lock on every writable disk.
///
/// The returned files hold the lock until they are dropped. Cloud-Hypervisor
/// v46 and later takes this same lock itself, so that backend must drop the
/// guard before spawn. QEMU does not lock, so the guard stays alive until the
/// process exits.
pub fn lock_writable_disks(config: &VmConfig) -> Result<Vec<File>> {
    let mut locks = Vec::new();
    for disk in &config.disks {
        if disk.readonly {
            continue;
        }
        if !disk.path.exists() {
            return Err(anyhow!("Disk '{}' does not exist", disk.path.display()));
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&disk.path)
            .with_context(|| {
                format!("Failed to open disk '{}' for locking", disk.path.display())
            })?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err(anyhow!(
                "Disk '{}' is locked by another process. Refusing to start to avoid filesystem corruption.",
                disk.path.display()
            ));
        }
        locks.push(file);
    }
    Ok(locks)
}

/// Ignore SIGINT in the parent only. Call this after `spawn`: the child keeps
/// the default disposition, dies on Ctrl+C, and `wait` returns so network
/// cleanup still runs.
pub fn ignore_sigint() {
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
    }
}

pub fn ensure_runtime_dir(global: &GlobalConfig) -> Result<()> {
    fs::create_dir_all(&global.runtime_dir)
        .with_context(|| format!("Failed to create '{}'", global.runtime_dir.display()))?;
    let mode = global.runtime_mode()?;
    fs::set_permissions(&global.runtime_dir, fs::Permissions::from_mode(mode))?;
    Ok(())
}

/// Exclusive lock for one VM's `run`. Held until the process leaves `run`,
/// including across an in-process hypervisor restart. `clean` takes the same
/// lock so it cannot delete interfaces that a live `run` still owns.
pub struct VmLock {
    _file: File,
}

impl VmLock {
    pub fn acquire(global: &GlobalConfig, config: &VmConfig) -> Result<Self> {
        ensure_runtime_dir(global)?;
        let path = global.runtime_dir.join(format!("{}.run.lock", config.name));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&path)
            .with_context(|| format!("Failed to open lock '{}'", path.display()))?;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN)
            {
                return Err(anyhow!("VM '{}' is already running", config.name));
            }
            return Err(err).with_context(|| format!("Failed to lock VM '{}'", config.name));
        }
        Ok(Self { _file: file })
    }
}

pub fn refuse_if_listening(global: &GlobalConfig, config: &VmConfig) -> Result<()> {
    let sock = global.control_socket(&config.backend, &config.name);
    if control::socket_is_open(&sock) {
        return Err(anyhow!("VM '{}' is already running", config.name));
    }
    Ok(())
}

pub mod ch;
pub mod qemu;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_path_must_be_an_existing_file() {
        let dir = std::env::temp_dir().join(format!("mvmctl-iso-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("boot.iso");
        fs::write(&file, b"iso").unwrap();

        let spec = IsoBoot::prepare(IsoMode::Install, &file).unwrap();
        assert_eq!(spec.mode, IsoMode::Install);
        assert!(spec.path.is_absolute());
        assert!(spec.path.ends_with("boot.iso"));

        let rescue = IsoBoot::prepare(IsoMode::Rescue, &file).unwrap();
        assert_eq!(rescue.mode, IsoMode::Rescue);
        assert!(IsoBoot::prepare(IsoMode::Install, &dir).is_err());
        assert!(IsoBoot::prepare(IsoMode::Rescue, &dir.join("missing.iso")).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
