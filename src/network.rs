use anyhow::{anyhow, Context, Result};
use std::fs::{self, File, OpenOptions};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use crate::config::{BackendType, VmConfig};
use crate::netlink;
use crate::settings::{self, GlobalConfig};

#[derive(Debug)]
pub struct PreparedNetwork {
    pub interface_name: String,
    pub mode: String,
    pub mac: Option<String>,
    pub tap_file: Option<File>,
    pub vhost_file: Option<File>,
}

/// Deletes the interfaces it owns when dropped, including on setup failure.
pub struct NetworkCleanupGuard {
    names: Vec<String>,
}

impl NetworkCleanupGuard {
    pub fn new(names: Vec<String>) -> Self {
        Self { names }
    }
}

impl Drop for NetworkCleanupGuard {
    fn drop(&mut self) {
        delete_interfaces(&self.names);
    }
}

pub struct NetworkManager;

impl NetworkManager {
    pub fn prepare_networks(
        global: &GlobalConfig,
        config: &VmConfig,
    ) -> Result<(Vec<PreparedNetwork>, NetworkCleanupGuard)> {
        let mut results = Vec::new();
        let mut guard = NetworkCleanupGuard::new(Vec::new());
        let total = config.networks.len();

        for (idx, cfg) in config.networks.iter().enumerate() {
            let ifname = settings::interface_name(
                global,
                &config.backend,
                &config.name,
                cfg.name.as_deref(),
                idx,
                total,
            )?;
            let mode = cfg.mode.to_lowercase();
            match mode.as_str() {
                "macvtap" => {
                    Self::setup_macvtap(&ifname, &cfg.parent, cfg.mac.as_deref())?;
                    guard.names.push(ifname.clone());

                    let ifindex = Self::get_ifindex(&ifname)?;
                    let tap_dev = format!("/dev/tap{ifindex}");
                    let tap_file = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&tap_dev)
                        .with_context(|| format!("Failed to open tap device '{tap_dev}'"))?;

                    let vhost_file = if config.backend == BackendType::Qemu {
                        OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open("/dev/vhost-net")
                            .ok()
                    } else {
                        None
                    };

                    results.push(PreparedNetwork {
                        interface_name: ifname,
                        mode,
                        mac: cfg.mac.clone(),
                        tap_file: Some(tap_file),
                        vhost_file,
                    });
                }
                "bridge" | "tap" => {
                    Self::setup_bridge_tap(&ifname, &cfg.parent)?;
                    guard.names.push(ifname.clone());
                    results.push(PreparedNetwork {
                        interface_name: ifname,
                        mode,
                        mac: cfg.mac.clone(),
                        tap_file: None,
                        vhost_file: None,
                    });
                }
                other => {
                    return Err(anyhow!(
                        "Unsupported network mode '{other}' for interface '{ifname}'"
                    ));
                }
            }
        }

        Ok((results, guard))
    }

    fn setup_macvtap(ifname: &str, parent: &str, mac: Option<&str>) -> Result<()> {
        let created = !interface_exists(ifname);
        if created {
            netlink::create_macvtap(ifname, parent, mac)?;
        } else if !is_macvtap(ifname) {
            return Err(anyhow!(
                "interface '{ifname}' exists but is not a macvtap device"
            ));
        } else if let Some(mac) = mac.filter(|value| !value.trim().is_empty()) {
            netlink::set_mac(ifname, mac)?;
        }
        if let Err(err) = netlink::set_up(ifname) {
            if created {
                delete_interfaces([ifname]);
            }
            return Err(err);
        }
        Ok(())
    }

    fn setup_bridge_tap(ifname: &str, parent: &str) -> Result<()> {
        let created = !interface_exists(ifname);
        if created {
            netlink::create_tap(ifname)?;
        } else if !is_tap(ifname) {
            return Err(anyhow!(
                "interface '{ifname}' exists but is not a tap device"
            ));
        }
        if let Err(err) = netlink::set_master(ifname, parent) {
            if created {
                delete_interfaces([ifname]);
            }
            return Err(err);
        }
        if let Err(err) = netlink::set_up(ifname) {
            if created {
                delete_interfaces([ifname]);
            }
            return Err(err);
        }
        if let Err(err) = netlink::disable_tap_tx_offload(ifname) {
            if created {
                delete_interfaces([ifname]);
            }
            return Err(err);
        }
        Ok(())
    }

    /// QEMU and cloud-hypervisor call TUNSETOFFLOAD after they open the TAP,
    /// which turns TX checksum back on. The bit is already off before spawn,
    /// so the first "off" reading is our own. Wait until this process has a
    /// tun fd, then turn the bit off and check that it stays off. Once the
    /// bit has been seen on and a later disable holds, return. If no tun fd
    /// appears, keep trying until the deadline and accept only a final off.
    pub fn ensure_tap_tx_offload_off(pid: u32, names: &[String]) {
        if names.is_empty() {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut tun_fds = tun_fd_count(pid);
        while tun_fds < names.len() && Instant::now() < deadline {
            for name in names {
                let _ = netlink::disable_tap_tx_offload(name);
            }
            thread::sleep(Duration::from_millis(20));
            tun_fds = tun_fd_count(pid);
        }
        let opened = tun_fds > 0;
        for name in names {
            let confirm_until = if opened {
                Instant::now() + Duration::from_millis(500)
            } else {
                Instant::now()
            };
            let mut saw_on = false;
            let off = loop {
                if netlink::tx_checksum_enabled(name).ok() == Some(true) {
                    saw_on = true;
                }
                let disabled = netlink::disable_tap_tx_offload(name).is_ok();
                thread::sleep(Duration::from_millis(50));
                let still_off = disabled
                    && netlink::disable_tap_tx_offload(name).is_ok()
                    && netlink::tx_checksum_enabled(name).ok() == Some(false);
                if saw_on && still_off {
                    break true;
                }
                if Instant::now() >= confirm_until {
                    break still_off;
                }
            };
            if off {
                crate::log::info(format!("TAP {name} TX checksum offload is off"));
            } else {
                crate::log::warn(format!(
                    "TAP {name} TX checksum offload is still on after hypervisor start"
                ));
            }
        }
    }

    fn get_ifindex(ifname: &str) -> Result<u32> {
        let ifindex_path = format!("/sys/class/net/{ifname}/ifindex");
        let s = fs::read_to_string(&ifindex_path)
            .with_context(|| format!("Failed to read ifindex for '{ifname}'"))?;
        s.trim().parse::<u32>().context("Invalid ifindex number")
    }

    pub fn cleanup(global: &GlobalConfig, config: &VmConfig) -> Result<()> {
        let names = settings::interface_names(global, config)?;
        delete_interfaces(&names);

        for path in global.runtime_ipc_sockets(&config.backend, &config.name) {
            let _ = fs::remove_file(path);
        }
        if let settings::SerialTarget::Socket(path) = settings::resolve_serial(global, config)? {
            let _ = fs::remove_file(path);
        }
        Ok(())
    }
}

fn interface_exists(ifname: &str) -> bool {
    Path::new(&format!("/sys/class/net/{ifname}")).exists()
}

fn is_tap(ifname: &str) -> bool {
    Path::new(&format!("/sys/class/net/{ifname}/tun_flags")).exists()
}

fn is_macvtap(ifname: &str) -> bool {
    let Ok(text) = fs::read_to_string(format!("/sys/class/net/{ifname}/ifindex")) else {
        return false;
    };
    let Ok(index) = text.trim().parse::<u32>() else {
        return false;
    };
    Path::new(&format!("/sys/class/macvtap/tap{index}")).exists()
}

pub(crate) fn fd_target_is_tun(target: &str) -> bool {
    target == "anon_inode:[tun]" || target == "anon_inode:tun" || target.ends_with("/tun")
}

fn tun_fd_count(pid: u32) -> usize {
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|entry| {
            fs::read_link(entry.path())
                .ok()
                .is_some_and(|target| fd_target_is_tun(&target.to_string_lossy()))
        })
        .count()
}

pub fn delete_interfaces<I, S>(names: I)
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for name in names {
        let _ = netlink::delete_link(name.as_ref());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_is_not_a_tap_or_macvtap() {
        assert!(!is_tap("lo"));
        assert!(!is_macvtap("lo"));
    }

    #[test]
    fn tun_fd_targets_are_recognized() {
        assert!(fd_target_is_tun("anon_inode:[tun]"));
        assert!(fd_target_is_tun("anon_inode:tun"));
        assert!(fd_target_is_tun("/dev/net/tun"));
        assert!(!fd_target_is_tun("anon_inode:[tun]extra"));
        assert!(!fd_target_is_tun("anon_inode:tuntap"));
        assert!(!fd_target_is_tun("/dev/tap3"));
        assert!(!fd_target_is_tun("socket:[12]"));
    }
}
