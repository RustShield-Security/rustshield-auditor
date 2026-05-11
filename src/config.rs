#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationMode {
    OfflinePcap,
    ListenOnly,
}

impl std::fmt::Display for OperationMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OfflinePcap => write!(f, "offline-pcap"),
            Self::ListenOnly => write!(f, "listen-only"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeConfig {
    pub operation_mode: OperationMode,
    pub live_capture_enabled: bool,
    pub network_transmit_enabled: bool,
    pub payload_logging_enabled: bool,
    pub log_level: LogLevel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            operation_mode: OperationMode::OfflinePcap,
            live_capture_enabled: false,
            network_transmit_enabled: false,
            payload_logging_enabled: false,
            log_level: LogLevel::Info,
        }
    }
}

impl RuntimeConfig {
    pub fn validate_passive_defaults(&self) -> bool {
        self.operation_mode == OperationMode::OfflinePcap
            && !self.live_capture_enabled
            && !self.network_transmit_enabled
            && !self.payload_logging_enabled
    }

    pub fn listen_only() -> Self {
        Self {
            operation_mode: OperationMode::ListenOnly,
            live_capture_enabled: true,
            network_transmit_enabled: false,
            payload_logging_enabled: false,
            log_level: LogLevel::Info,
        }
    }

    pub fn validate_listen_only(&self) -> bool {
        self.operation_mode == OperationMode::ListenOnly
            && self.live_capture_enabled
            && !self.network_transmit_enabled
            && !self.payload_logging_enabled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_passive_and_offline() {
        assert!(RuntimeConfig::default().validate_passive_defaults());
    }

    #[test]
    fn listen_only_is_receive_only() {
        assert!(RuntimeConfig::listen_only().validate_listen_only());
        assert!(!RuntimeConfig::listen_only().network_transmit_enabled);
    }
}
