use anyhow::{anyhow, Context, Result};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::backend::{
    ensure_runtime_dir, ignore_sigint, iso_install_ended, iso_restart_ends_run,
    lock_writable_disks, refuse_if_listening, startup_message, HypervisorBackend, IsoBoot, VmLock,
};
use crate::config::{BootMode, DiskConfig, VmConfig};
use crate::control::{self, ch_request};
use crate::log;
use crate::network::NetworkManager;
use crate::settings::{self, firmware_path, GlobalConfig, SerialTarget};

pub struct CloudHypervisorBackend;

impl CloudHypervisorBackend {
    fn find_binary(global: &GlobalConfig, config: &VmConfig) -> Result<PathBuf> {
        if let Some(path) = &config.hypervisor_path {
            if path.is_file() {
                return Ok(path.clone());
            }
            return Err(anyhow!(
                "Cloud-Hypervisor binary '{}' not found",
                path.display()
            ));
        }
        for candidate in &global.cloud_hypervisor.binaries {
            if candidate.is_file() {
                return Ok(candidate.clone());
            }
        }
        if let Some(path) = settings::which("cloud-hypervisor") {
            return Ok(path);
        }
        Err(anyhow!(
            "Cloud-Hypervisor binary not found. Install it or set cloud_hypervisor.binaries in config.json"
        ))
    }
}

fn ch_disk_option(global: &GlobalConfig, disk: &DiskConfig) -> String {
    let mut parts = vec![
        format!("path={}", disk.path.display()),
        format!("direct={}", if disk.direct { "on" } else { "off" }),
        format!("num_queues={}", global.cloud_hypervisor.disk_num_queues),
        format!("queue_size={}", global.cloud_hypervisor.disk_queue_size),
    ];
    if global.cloud_hypervisor.pass_image_type {
        parts.insert(1, format!("image_type={}", disk.format));
    }
    if disk.readonly {
        parts.push("readonly=on".to_string());
    }
    parts.join(",")
}

/// ISO is not opened with `O_DIRECT`. Installers look at the first disk when
/// firmware has no separate CD-ROM boot entry.
fn ch_iso_option(global: &GlobalConfig, iso: &Path) -> String {
    let mut parts = vec![
        format!("path={}", iso.display()),
        "readonly=on".to_string(),
        "direct=off".to_string(),
    ];
    if global.cloud_hypervisor.pass_image_type {
        parts.insert(1, "image_type=raw".to_string());
    }
    parts.join(",")
}

fn ch_boot_args(
    global: &GlobalConfig,
    config: &VmConfig,
    iso: Option<&IsoBoot>,
) -> Result<Vec<String>> {
    if iso.is_some() {
        let firmware = firmware_path(global, config).ok_or_else(|| {
            anyhow!(
                "ISO boot needs cloud-hypervisor firmware. Set boot.uefi_code or cloud_hypervisor.uefi_firmware"
            )
        })?;
        return Ok(vec![
            "--firmware".to_string(),
            firmware.display().to_string(),
        ]);
    }
    match config.boot.mode {
        BootMode::Direct => {
            let kernel =
                config.boot.kernel.as_ref().ok_or_else(|| {
                    anyhow!("Cloud-Hypervisor direct boot requires 'boot.kernel'")
                })?;
            let mut args = vec!["--kernel".to_string(), kernel.display().to_string()];
            if let Some(initrd) = &config.boot.initrd {
                args.push("--initramfs".to_string());
                args.push(initrd.display().to_string());
            }
            let cmdline = config
                .boot
                .cmdline
                .as_deref()
                .unwrap_or(global.cloud_hypervisor.default_cmdline.as_str());
            args.push("--cmdline".to_string());
            args.push(cmdline.to_string());
            Ok(args)
        }
        BootMode::Uefi => {
            let firmware = firmware_path(global, config).ok_or_else(|| {
                anyhow!(
                    "Cloud-Hypervisor UEFI boot requires 'boot.uefi_code' or cloud_hypervisor.uefi_firmware"
                )
            })?;
            Ok(vec![
                "--firmware".to_string(),
                firmware.display().to_string(),
            ])
        }
    }
}

fn ch_disk_args(global: &GlobalConfig, config: &VmConfig, iso: Option<&Path>) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(iso) = iso {
        args.push("--disk".to_string());
        args.push(ch_iso_option(global, iso));
    }
    for disk in &config.disks {
        args.push("--disk".to_string());
        args.push(ch_disk_option(global, disk));
    }
    args
}

fn supervise_ch(
    cmd: &mut Command,
    bin_path: &Path,
    config: &VmConfig,
    global: &GlobalConfig,
    tap_names: &[String],
    iso: Option<&IsoBoot>,
) -> Result<()> {
    let mut restarts = Vec::new();
    loop {
        log::info(startup_message("cloud-hypervisor", config, iso));
        let mut child = cmd.spawn().with_context(|| {
            format!("Failed to spawn Cloud-Hypervisor '{}'", bin_path.display())
        })?;
        ignore_sigint();
        NetworkManager::ensure_tap_tx_offload_off(child.id(), tap_names);
        if let Ok(mode) = global.socket_mode_bits() {
            if let Ok(paths) = control::socket_paths(global, config) {
                control::tighten_sockets(paths, mode);
            }
        }

        let signal = Arc::new(Mutex::new(None));
        let reset_epoch = Arc::new(AtomicU64::new(0));
        let install_reboot = Arc::new(AtomicBool::new(false));
        let install = iso_restart_ends_run(iso);
        let pid = child.id();
        let reader = log::spawn_stderr_pump(child.stderr.take(), "cloud-hypervisor", {
            let signal = Arc::clone(&signal);
            let reset_epoch = Arc::clone(&reset_epoch);
            let install_reboot = Arc::clone(&install_reboot);
            move |line| {
                let arm_expiry = {
                    let mut state = signal.lock().unwrap_or_else(|poison| poison.into_inner());
                    let arm =
                        control::ch_lifecycle_signal(line) == Some(control::ChLifecycle::Reset);
                    control::observe_ch_line(&mut state, line);
                    arm
                };
                if !arm_expiry {
                    return;
                }
                if install {
                    // The ISO is still attached, so an in-process reboot would
                    // enter the installer again. Stop the VMM and end this run.
                    install_reboot.store(true, Ordering::Relaxed);
                    unsafe {
                        libc::kill(pid as i32, libc::SIGTERM);
                    }
                    return;
                }
                // A reset line that is not followed by the process exiting is an
                // in-process reboot. Drop it once the hypervisor is still alive.
                let epoch = reset_epoch.fetch_add(1, Ordering::Relaxed) + 1;
                let signal = Arc::clone(&signal);
                let reset_epoch = Arc::clone(&reset_epoch);
                thread::spawn(move || {
                    thread::sleep(Duration::from_secs(2));
                    if reset_epoch.load(Ordering::Relaxed) != epoch {
                        return;
                    }
                    if !Path::new(&format!("/proc/{pid}")).exists() {
                        return;
                    }
                    let mut state = signal.lock().unwrap_or_else(|poison| poison.into_inner());
                    control::clear_lived_reset(&mut state);
                });
            }
        });
        let status = child.wait().context("Cloud-Hypervisor process failed")?;
        let _ = reader.join();
        let last = *signal.lock().unwrap_or_else(|poison| poison.into_inner());
        let install_ended = install_reboot.load(Ordering::Relaxed);

        match control::classify_ch_exit(last, status.success()) {
            control::VmExit::Stopped => return Ok(()),
            control::VmExit::Failed if install_ended => {
                iso_install_ended(&config.name);
                return Ok(());
            }
            control::VmExit::Failed => {
                return Err(anyhow!("Cloud-Hypervisor exited with {status}"));
            }
            control::VmExit::Restart if install_ended || iso_restart_ends_run(iso) => {
                iso_install_ended(&config.name);
                return Ok(());
            }
            control::VmExit::Restart => {
                control::note_restart(&mut restarts)
                    .with_context(|| format!("VM '{}' reset too often", config.name))?;
                log::info(format!(
                    "cloud-hypervisor exited during guest reset; restarting VM '{}'",
                    config.name
                ));
                control::unlink_runtime_sockets(global, config);
            }
        }
    }
}

/// `vm.shutdown` leaves the daemon up. `vmm.shutdown` exits it.
fn force_ch_poweroff(sock: &Path, name: &str) -> Result<()> {
    if sock.exists() {
        if let Err(err) = ch_request(sock, "PUT", "/api/v1/vm.shutdown") {
            log::warn(format!(
                "cloud-hypervisor vm.shutdown failed for VM '{name}': {err:#}"
            ));
        }
    }
    if !sock.exists() {
        log::info(format!("VM '{name}' powered off"));
        return Ok(());
    }
    if let Err(err) = ch_request(sock, "PUT", "/api/v1/vmm.shutdown") {
        log::warn(format!(
            "cloud-hypervisor vmm.shutdown failed for VM '{name}': {err:#}"
        ));
    }
    if control::wait_for_removal(sock, Duration::from_secs(5)) {
        log::info(format!("VM '{name}' powered off"));
        return Ok(());
    }
    Err(anyhow!(
        "VM '{name}' is still running after forced power-off"
    ))
}

impl HypervisorBackend for CloudHypervisorBackend {
    fn run(&self, config: &VmConfig, global: &GlobalConfig, iso: Option<&IsoBoot>) -> Result<()> {
        ensure_runtime_dir(global)?;
        refuse_if_listening(global, config)?;
        let _vm_lock = VmLock::acquire(global, config)?;
        refuse_if_listening(global, config)?;
        let bin_path = Self::find_binary(global, config)?;

        // Probe the lock, then release it. cloud-hypervisor >= v46 flocks the
        // disk itself and fails if this process still holds LOCK_EX.
        drop(lock_writable_disks(config)?);

        let (prep_nets, _net_guard) = NetworkManager::prepare_networks(global, config)?;

        let mut cmd = Command::new(&bin_path);
        cmd.arg("--cpus").arg(format!("boot={}", config.cpus));
        cmd.arg("--memory").arg(format!("size={}", config.memory));

        cmd.args(ch_boot_args(global, config, iso)?);

        let api_socket = global.control_socket(&config.backend, &config.name);
        cmd.arg("--api-socket")
            .arg(format!("path={}", api_socket.display()));

        cmd.args(ch_disk_args(
            global,
            config,
            iso.map(|spec| spec.path.as_path()),
        ));

        match settings::resolve_serial(global, config)? {
            SerialTarget::None => {
                cmd.arg("--serial").arg("off");
            }
            SerialTarget::Socket(path) => {
                cmd.arg("--serial")
                    .arg(format!("socket={}", path.display()));
            }
            SerialTarget::File(path) => {
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                cmd.arg("--serial").arg(format!("file={}", path.display()));
            }
            SerialTarget::Stdio => {
                cmd.arg("--serial").arg("tty");
            }
        }

        for extra in &config.extra_args {
            cmd.arg(extra);
        }

        let mut fd_mappings = Vec::new();
        let mut current_target_fd = 3i32;

        for net in &prep_nets {
            if net.mode == "macvtap" {
                let tap_raw = net.tap_file.as_ref().map(|f| f.as_raw_fd()).unwrap_or(-1);
                let tap_target = current_target_fd;
                current_target_fd += 1;
                fd_mappings.push((tap_raw, tap_target));

                if let Some(mac) = &net.mac {
                    cmd.arg("--net").arg(format!(
                        "fd={tap_target},mac={mac},offload_csum=off,offload_tso=off,offload_ufo=off"
                    ));
                } else {
                    cmd.arg("--net").arg(format!(
                        "fd={tap_target},offload_csum=off,offload_tso=off,offload_ufo=off"
                    ));
                }
            } else if net.mode == "bridge" || net.mode == "tap" {
                if let Some(mac) = &net.mac {
                    cmd.arg("--net").arg(format!(
                        "tap={},mac={mac},offload_csum=off,offload_tso=off,offload_ufo=off",
                        net.interface_name
                    ));
                } else {
                    cmd.arg("--net").arg(format!(
                        "tap={},offload_csum=off,offload_tso=off,offload_ufo=off",
                        net.interface_name
                    ));
                }
            }
        }

        unsafe {
            cmd.pre_exec(move || {
                // Runs in the forked child before exec. SIG_DFL undoes the parent's
                // SIGINT ignore so a restarted process still dies on Ctrl+C.
                libc::signal(libc::SIGINT, libc::SIG_DFL);
                libc::umask(0o077);
                for &(src_fd, target_fd) in &fd_mappings {
                    if src_fd >= 0 && src_fd != target_fd && libc::dup2(src_fd, target_fd) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let flags = libc::fcntl(target_fd, libc::F_GETFD);
                    if flags >= 0 {
                        libc::fcntl(target_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                    }
                }
                Ok(())
            });
        }

        cmd.stderr(Stdio::piped());
        let tap_names: Vec<String> = prep_nets
            .iter()
            .filter(|net| net.mode == "bridge" || net.mode == "tap")
            .map(|net| net.interface_name.clone())
            .collect();
        supervise_ch(&mut cmd, &bin_path, config, global, &tap_names, iso)
    }

    fn stop(&self, config: &VmConfig, global: &GlobalConfig) -> Result<()> {
        let sock = global.control_socket(&config.backend, &config.name);
        if !sock.exists() {
            log::info(format!(
                "API socket '{}' not found, VM might already be stopped",
                sock.display()
            ));
            return Ok(());
        }

        log::info(format!(
            "sending ACPI power-button to cloud-hypervisor VM '{}'",
            config.name
        ));
        match ch_request(&sock, "PUT", "/api/v1/vm.power-button") {
            Ok((code, _)) if (200..300).contains(&code) => {
                let timeout = Duration::from_secs(global.stop_timeout_secs);
                if control::wait_for_removal(&sock, timeout) {
                    log::info(format!("VM '{}' stopped", config.name));
                    return Ok(());
                }
                log::warn(format!(
                    "VM '{}' did not stop within {} seconds; forcing power-off",
                    config.name, global.stop_timeout_secs
                ));
            }
            Ok((code, body)) => {
                log::warn(format!(
                    "cloud-hypervisor power-button returned HTTP {code}: {body}; forcing power-off"
                ));
            }
            Err(err) => {
                log::warn(format!(
                    "ACPI power-button failed for VM '{}': {err:#}; forcing power-off",
                    config.name
                ));
            }
        }
        force_ch_poweroff(&sock, &config.name)
    }

    fn clean(&self, config: &VmConfig, global: &GlobalConfig) -> Result<()> {
        refuse_if_listening(global, config)?;
        let _vm_lock = VmLock::acquire(global, config)?;
        refuse_if_listening(global, config)?;
        log::info(format!(
            "cleaning network interfaces and sockets for VM '{}'",
            config.name
        ));
        NetworkManager::cleanup(global, config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::IsoMode;
    use crate::settings::GlobalConfig;

    fn vm() -> VmConfig {
        serde_json::from_str(
            r#"{
                "name":"app",
                "backend":"cloud-hypervisor",
                "boot":{
                    "mode":"direct",
                    "kernel":"/tmp/vmlinuz",
                    "initrd":"/tmp/initrd",
                    "cmdline":"console=ttyS0 root=/dev/vda"
                },
                "disks":[{"path":"/tmp/disk.raw"}]
            }"#,
        )
        .unwrap()
    }

    fn iso(mode: IsoMode) -> IsoBoot {
        IsoBoot {
            mode,
            path: PathBuf::from("/tmp/install.iso"),
        }
    }

    #[test]
    fn direct_boot_without_iso_keeps_kernel_and_disk() {
        let global = GlobalConfig::default();
        let boot = ch_boot_args(&global, &vm(), None).unwrap();
        assert_eq!(
            boot,
            vec![
                "--kernel",
                "/tmp/vmlinuz",
                "--initramfs",
                "/tmp/initrd",
                "--cmdline",
                "console=ttyS0 root=/dev/vda",
            ]
        );
        assert_eq!(
            ch_disk_args(&global, &vm(), None),
            vec![
                "--disk",
                "path=/tmp/disk.raw,image_type=raw,direct=on,num_queues=2,queue_size=256",
            ]
        );
    }

    #[test]
    fn iso_boot_uses_firmware_and_puts_the_iso_first() {
        let mut global = GlobalConfig::default();
        global.cloud_hypervisor.uefi_firmware = Some(PathBuf::from("/fw/CLOUDHV.fd"));
        let spec = iso(IsoMode::Install);
        assert_eq!(
            ch_boot_args(&global, &vm(), Some(&spec)).unwrap(),
            vec!["--firmware", "/fw/CLOUDHV.fd"]
        );
        assert_eq!(
            ch_disk_args(&global, &vm(), Some(spec.path.as_path())),
            vec![
                "--disk",
                "path=/tmp/install.iso,image_type=raw,readonly=on,direct=off",
                "--disk",
                "path=/tmp/disk.raw,image_type=raw,direct=on,num_queues=2,queue_size=256",
            ]
        );
    }

    #[test]
    fn iso_boot_without_firmware_is_rejected() {
        let err =
            ch_boot_args(&GlobalConfig::default(), &vm(), Some(&iso(IsoMode::Rescue))).unwrap_err();
        assert!(err.to_string().contains("firmware"));
    }

    #[test]
    fn iso_omits_image_type_when_disabled() {
        let mut global = GlobalConfig::default();
        global.cloud_hypervisor.pass_image_type = false;
        let args = ch_disk_args(&global, &vm(), Some(Path::new("/tmp/install.iso")));
        assert_eq!(args[1], "path=/tmp/install.iso,readonly=on,direct=off");
    }
}
