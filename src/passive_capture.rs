use std::ffi::CString;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::os::fd::RawFd;
use std::os::raw::{c_char, c_int, c_short, c_uint, c_void};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PCAP_SNAPLEN: u32 = 65_535;
const LINKTYPE_ETHERNET: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassiveCaptureConfig {
    pub interface: String,
    pub duration: Duration,
    pub max_bytes: u64,
    pub max_packets: u64,
    pub output_pcap: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassiveCaptureSummary {
    pub interface: String,
    pub output_pcap: PathBuf,
    pub packets_captured: u64,
    pub bytes_captured: u64,
    pub duration: Duration,
}

pub fn capture_passive(
    config: &PassiveCaptureConfig,
) -> Result<PassiveCaptureSummary, PassiveCaptureError> {
    if config.interface.trim().is_empty() {
        return Err(PassiveCaptureError::InvalidConfig(
            "interface must not be empty".to_owned(),
        ));
    }
    if config.duration.is_zero() {
        return Err(PassiveCaptureError::InvalidConfig(
            "duration must be greater than zero".to_owned(),
        ));
    }
    if config.max_bytes == 0 || config.max_packets == 0 {
        return Err(PassiveCaptureError::InvalidConfig(
            "max bytes and max packets must be greater than zero".to_owned(),
        ));
    }

    platform::capture_passive(config)
}

#[derive(Debug)]
pub enum PassiveCaptureError {
    InvalidConfig(String),
    UnsupportedPlatform,
    InterfaceNotFound(String),
    PermissionDenied(String),
    Socket(String),
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

impl std::fmt::Display for PassiveCaptureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig(err) => write!(f, "invalid passive capture config: {err}"),
            Self::UnsupportedPlatform => {
                write!(f, "passive capture is only implemented on Linux in MVP 0.1")
            }
            Self::InterfaceNotFound(interface) => {
                write!(f, "network interface not found: {interface}")
            }
            Self::PermissionDenied(err) => write!(
                f,
                "passive capture requires permission to open a raw packet socket: {err}"
            ),
            Self::Socket(err) => write!(f, "passive capture socket error: {err}"),
            Self::Io { path, source } => {
                write!(f, "could not write capture {}: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for PassiveCaptureError {}

fn write_pcap_global_header(writer: &mut impl Write) -> std::io::Result<()> {
    writer.write_all(&0xa1b2c3d4_u32.to_le_bytes())?;
    writer.write_all(&2_u16.to_le_bytes())?;
    writer.write_all(&4_u16.to_le_bytes())?;
    writer.write_all(&0_i32.to_le_bytes())?;
    writer.write_all(&0_u32.to_le_bytes())?;
    writer.write_all(&PCAP_SNAPLEN.to_le_bytes())?;
    writer.write_all(&LINKTYPE_ETHERNET.to_le_bytes())?;
    Ok(())
}

fn write_pcap_packet(writer: &mut impl Write, packet: &[u8]) -> std::io::Result<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0));
    let caplen = packet.len().min(PCAP_SNAPLEN as usize) as u32;
    writer.write_all(&(now.as_secs() as u32).to_le_bytes())?;
    writer.write_all(&now.subsec_micros().to_le_bytes())?;
    writer.write_all(&caplen.to_le_bytes())?;
    writer.write_all(&caplen.to_le_bytes())?;
    writer.write_all(&packet[..caplen as usize])?;
    Ok(())
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;

    const AF_PACKET: c_int = 17;
    const SOCK_RAW: c_int = 3;
    const ETH_P_ALL: u16 = 0x0003;
    const POLLIN: c_short = 0x0001;

    #[repr(C)]
    struct SockAddr {
        sa_family: u16,
        sa_data: [u8; 14],
    }

    #[repr(C)]
    struct SockAddrLl {
        sll_family: u16,
        sll_protocol: u16,
        sll_ifindex: i32,
        sll_hatype: u16,
        sll_pkttype: u8,
        sll_halen: u8,
        sll_addr: [u8; 8],
    }

    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: c_short,
        revents: c_short,
    }

    extern "C" {
        fn socket(domain: c_int, socket_type: c_int, protocol: c_int) -> c_int;
        fn bind(sockfd: c_int, addr: *const SockAddr, addrlen: u32) -> c_int;
        fn recv(sockfd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
        fn close(fd: c_int) -> c_int;
        fn if_nametoindex(ifname: *const c_char) -> c_uint;
        fn poll(fds: *mut PollFd, nfds: c_uint, timeout: c_int) -> c_int;
    }

    pub(super) fn capture_passive(
        config: &PassiveCaptureConfig,
    ) -> Result<PassiveCaptureSummary, PassiveCaptureError> {
        let interface = CString::new(config.interface.as_str()).map_err(|_| {
            PassiveCaptureError::InvalidConfig("interface contains a NUL byte".to_owned())
        })?;
        let ifindex = unsafe { if_nametoindex(interface.as_ptr()) };
        if ifindex == 0 {
            return Err(PassiveCaptureError::InterfaceNotFound(
                config.interface.clone(),
            ));
        }

        let fd = unsafe { socket(AF_PACKET, SOCK_RAW, i32::from(htons(ETH_P_ALL))) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                return Err(PassiveCaptureError::PermissionDenied(err.to_string()));
            }
            return Err(PassiveCaptureError::Socket(err.to_string()));
        }
        let socket = PacketSocket(fd);

        let sockaddr = SockAddrLl {
            sll_family: AF_PACKET as u16,
            sll_protocol: htons(ETH_P_ALL),
            sll_ifindex: ifindex as i32,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        let bind_result = unsafe {
            bind(
                socket.0,
                (&sockaddr as *const SockAddrLl).cast::<SockAddr>(),
                std::mem::size_of::<SockAddrLl>() as u32,
            )
        };
        if bind_result < 0 {
            return Err(PassiveCaptureError::Socket(
                std::io::Error::last_os_error().to_string(),
            ));
        }

        capture_loop(config, socket.0)
    }

    fn capture_loop(
        config: &PassiveCaptureConfig,
        fd: RawFd,
    ) -> Result<PassiveCaptureSummary, PassiveCaptureError> {
        let file = File::create(&config.output_pcap).map_err(|source| PassiveCaptureError::Io {
            path: config.output_pcap.clone(),
            source,
        })?;
        let mut writer = BufWriter::new(file);
        write_pcap_global_header(&mut writer).map_err(|source| PassiveCaptureError::Io {
            path: config.output_pcap.clone(),
            source,
        })?;

        let started = Instant::now();
        let deadline = started + config.duration;
        let mut buffer = vec![0_u8; PCAP_SNAPLEN as usize];
        let mut packets_captured = 0_u64;
        let mut bytes_captured = 0_u64;

        while Instant::now() < deadline
            && packets_captured < config.max_packets
            && bytes_captured < config.max_bytes
        {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let timeout_ms = remaining.as_millis().min(250) as c_int;
            let mut poll_fd = PollFd {
                fd,
                events: POLLIN,
                revents: 0,
            };
            let poll_result = unsafe { poll(&mut poll_fd, 1, timeout_ms) };
            if poll_result < 0 {
                return Err(PassiveCaptureError::Socket(
                    std::io::Error::last_os_error().to_string(),
                ));
            }
            if poll_result == 0 || poll_fd.revents & POLLIN == 0 {
                continue;
            }

            let read_len =
                unsafe { recv(fd, buffer.as_mut_ptr().cast::<c_void>(), buffer.len(), 0) };
            if read_len < 0 {
                return Err(PassiveCaptureError::Socket(
                    std::io::Error::last_os_error().to_string(),
                ));
            }
            let read_len = read_len as usize;
            let allowed_len = read_len.min((config.max_bytes - bytes_captured) as usize);
            if allowed_len == 0 {
                break;
            }
            write_pcap_packet(&mut writer, &buffer[..allowed_len]).map_err(|source| {
                PassiveCaptureError::Io {
                    path: config.output_pcap.clone(),
                    source,
                }
            })?;
            packets_captured += 1;
            bytes_captured += allowed_len as u64;
        }

        writer.flush().map_err(|source| PassiveCaptureError::Io {
            path: config.output_pcap.clone(),
            source,
        })?;

        Ok(PassiveCaptureSummary {
            interface: config.interface.clone(),
            output_pcap: config.output_pcap.clone(),
            packets_captured,
            bytes_captured,
            duration: started.elapsed(),
        })
    }

    fn htons(value: u16) -> u16 {
        value.to_be()
    }

    struct PacketSocket(RawFd);

    impl Drop for PacketSocket {
        fn drop(&mut self) {
            unsafe {
                close(self.0);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::*;

    pub(super) fn capture_passive(
        _config: &PassiveCaptureConfig,
    ) -> Result<PassiveCaptureSummary, PassiveCaptureError> {
        Err(PassiveCaptureError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_interface() {
        let config = PassiveCaptureConfig {
            interface: String::new(),
            duration: Duration::from_secs(1),
            max_bytes: 1024,
            max_packets: 1,
            output_pcap: PathBuf::from("capture.pcap"),
        };

        assert!(matches!(
            capture_passive(&config).unwrap_err(),
            PassiveCaptureError::InvalidConfig(_)
        ));
    }

    #[test]
    fn rejects_zero_limits_before_opening_socket() {
        let config = PassiveCaptureConfig {
            interface: "lo".to_owned(),
            duration: Duration::from_secs(1),
            max_bytes: 0,
            max_packets: 1,
            output_pcap: PathBuf::from("capture.pcap"),
        };

        assert!(matches!(
            capture_passive(&config).unwrap_err(),
            PassiveCaptureError::InvalidConfig(_)
        ));
    }
}
