// SPDX-License-Identifier: GPL-2.0-only

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// ARPHRD_NONE control interfaces reference their PON netdev through iflink; OAM uses the parent MAC.
pub fn parent_interface_mac(interface: &str) -> io::Result<[u8; 6]> {
    let path = parent_interface_path(interface)?;

    parse_mac(&read_trimmed(path.join("address"))?)
}

pub fn parent_xpon_attribute(interface: &str, attribute: &str) -> io::Result<Option<PathBuf>> {
    let path = parent_interface_path(interface)?
        .join("xpon")
        .join(attribute);

    Ok(path.is_file().then_some(path))
}

fn parent_interface_path(interface: &str) -> io::Result<PathBuf> {
    let iflink = read_trimmed(format!("/sys/class/net/{interface}/iflink"))?;

    for entry in fs::read_dir("/sys/class/net")? {
        let entry = entry?;
        let ifindex = match read_trimmed(entry.path().join("ifindex")) {
            Ok(value) => value,
            Err(_) => continue,
        };
        if ifindex == iflink {
            return Ok(entry.path());
        }
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("parent interface for {interface} was not found"),
    ))
}

fn read_trimmed(path: impl AsRef<Path>) -> io::Result<String> {
    Ok(fs::read_to_string(path)?.trim().to_owned())
}

fn parse_mac(value: &str) -> io::Result<[u8; 6]> {
    let mut mac = [0u8; 6];
    let fields: Vec<&str> = value.split(':').collect();
    if fields.len() != mac.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid MAC address",
        ));
    }
    for (destination, field) in mac.iter_mut().zip(fields) {
        *destination = u8::from_str_radix(field, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid MAC address"))?;
    }
    Ok(mac)
}

use std::ffi::{c_int, c_short};
#[cfg(not(target_env = "musl"))]
use std::ffi::c_ulong;
use std::thread;
use std::time::Duration;

const AF_INET: c_int = 2;
const SOCK_DGRAM: c_int = 2;
const IFNAMSIZ: usize = 16;
const IFF_UP: c_short = 0x1;

#[cfg(target_env = "musl")]
type IoctlRequest = c_int;
#[cfg(not(target_env = "musl"))]
type IoctlRequest = c_ulong;

const SIOCGIFFLAGS: IoctlRequest = 0x8913;
const SIOCSIFFLAGS: IoctlRequest = 0x8914;

#[repr(C)]
struct IfReqFlags {
    ifr_name: [u8; IFNAMSIZ],
    ifr_flags: c_short,
    _pad: [u8; 22],
}

extern "C" {
    fn socket(domain: c_int, socket_type: c_int, protocol: c_int) -> c_int;
    fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
}

pub fn parent_interface_name(interface: &str) -> io::Result<String> {
    let path = parent_interface_path(interface)?;
    path.file_name()
        .and_then(|name| name.to_str())
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("parent interface name for {interface} is not valid UTF-8"),
            )
        })
}

/// Fail-closed check of whether a network interface currently reports carrier up.
pub fn interface_carrier_up(interface: &str) -> bool {
    matches!(
        read_trimmed(format!("/sys/class/net/{interface}/carrier")),
        Ok(value) if value == "1"
    )
}

/// Bounce the parent PON netdev (IFF_UP off -> 300ms -> IFF_UP on) to re-register the PON link
/// without rebooting the router. Returns Ok(false) if the PON interface is already administratively down.
pub fn reregister_pon_interface(pon_interface: &str) -> io::Result<bool> {
    let name_bytes = pon_interface.as_bytes();
    if name_bytes.is_empty() || name_bytes.len() >= IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid interface name: {pon_interface}"),
        ));
    }

    let fd = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    struct FdGuard(c_int);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            unsafe {
                close(self.0);
            }
        }
    }
    let _guard = FdGuard(fd);

    let mut req = IfReqFlags {
        ifr_name: [0u8; IFNAMSIZ],
        ifr_flags: 0,
        _pad: [0u8; 22],
    };
    req.ifr_name[..name_bytes.len()].copy_from_slice(name_bytes);

    if unsafe { ioctl(fd, SIOCGIFFLAGS, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if (req.ifr_flags & IFF_UP) == 0 {
        /* Fail-closed: never re-enable a laser that was already administratively stopped. */
        return Ok(false);
    }

    let up_flags = req.ifr_flags;
    req.ifr_flags = up_flags & !IFF_UP;
    if unsafe { ioctl(fd, SIOCSIFFLAGS, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }

    /* Leave TX laser down briefly so the OLT cleanly registers ONU absence before re-ranging. */
    thread::sleep(Duration::from_millis(300));

    req.ifr_flags = up_flags | IFF_UP;
    if unsafe { ioctl(fd, SIOCSIFFLAGS, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(true)
}
