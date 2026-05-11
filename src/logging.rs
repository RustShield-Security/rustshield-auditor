use crate::config::{LogLevel, RuntimeConfig};

pub fn init(config: &RuntimeConfig) {
    match config.log_level {
        LogLevel::Info => {}
    }
}
