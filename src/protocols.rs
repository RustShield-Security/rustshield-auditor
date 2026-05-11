pub mod mavlink {
    pub const MAVLINK_V1_MAGIC: u8 = 0xFE;
    pub const MAVLINK_V2_MAGIC: u8 = 0xFD;
    pub const MSG_HEARTBEAT: u32 = 0;
    pub const MSG_SET_MODE: u32 = 11;
    pub const MSG_PARAM_SET: u32 = 23;
    pub const MSG_MISSION_COUNT: u32 = 44;
    pub const MSG_MANUAL_CONTROL: u32 = 69;
    pub const MSG_RC_CHANNELS_OVERRIDE: u32 = 70;
    pub const MSG_MISSION_ITEM_INT: u32 = 73;
    pub const MSG_COMMAND_INT: u32 = 75;
    pub const MSG_COMMAND_LONG: u32 = 76;
    pub const MSG_SETUP_SIGNING: u32 = 256;

    pub const MAV_CMD_NAV_LAND: u16 = 21;
    pub const MAV_CMD_NAV_TAKEOFF: u16 = 22;
    pub const MAV_CMD_DO_SET_MODE: u16 = 176;
    pub const MAV_CMD_COMPONENT_ARM_DISARM: u16 = 400;
    pub const MAV_CMD_MISSION_START: u16 = 300;
    pub const MAV_CMD_DO_REPOSITION: u16 = 192;
    pub const MAV_CMD_PREFLIGHT_REBOOT_SHUTDOWN: u16 = 246;

    const MAVLINK_V2_SIGNED_FLAG: u8 = 0x01;

    #[derive(Debug, Clone, PartialEq)]
    pub struct MavlinkFrame {
        pub version: MavlinkVersion,
        pub sequence: u8,
        pub system_id: u8,
        pub component_id: u8,
        pub message_id: u32,
        pub payload: Vec<u8>,
        pub signed: bool,
    }

    impl MavlinkFrame {
        pub fn message_name(&self) -> &'static str {
            message_name(self.message_id)
        }

        pub fn heartbeat(&self) -> Option<Heartbeat> {
            if self.message_id != MSG_HEARTBEAT || self.payload.len() < 9 {
                return None;
            }

            Some(Heartbeat {
                custom_mode: u32::from_le_bytes([
                    self.payload[0],
                    self.payload[1],
                    self.payload[2],
                    self.payload[3],
                ]),
                vehicle_type: self.payload[4],
                autopilot: self.payload[5],
                base_mode: self.payload[6],
                system_status: self.payload[7],
            })
        }

        pub fn command(&self) -> Option<Command> {
            match self.message_id {
                MSG_COMMAND_LONG if self.payload.len() >= 33 => Some(Command {
                    carrier: "COMMAND_LONG",
                    command_id: u16::from_le_bytes([self.payload[28], self.payload[29]]),
                    target_system: self.payload[30],
                    target_component: self.payload[31],
                    param1: f32::from_le_bytes([
                        self.payload[0],
                        self.payload[1],
                        self.payload[2],
                        self.payload[3],
                    ]),
                    param2: f32::from_le_bytes([
                        self.payload[4],
                        self.payload[5],
                        self.payload[6],
                        self.payload[7],
                    ]),
                }),
                MSG_COMMAND_INT if self.payload.len() >= 35 => Some(Command {
                    carrier: "COMMAND_INT",
                    command_id: u16::from_le_bytes([self.payload[28], self.payload[29]]),
                    target_system: self.payload[30],
                    target_component: self.payload[31],
                    param1: f32::from_le_bytes([
                        self.payload[0],
                        self.payload[1],
                        self.payload[2],
                        self.payload[3],
                    ]),
                    param2: f32::from_le_bytes([
                        self.payload[4],
                        self.payload[5],
                        self.payload[6],
                        self.payload[7],
                    ]),
                }),
                _ => None,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MavlinkVersion {
        V1,
        V2,
    }

    impl MavlinkVersion {
        pub fn as_str(self) -> &'static str {
            match self {
                Self::V1 => "v1",
                Self::V2 => "v2",
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ParseError {
        Empty,
        InvalidMagic(u8),
        Incomplete,
        TrailingBytes,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FlightModeClassification {
        Automatic,
        NotAutomatic,
        Unknown,
    }

    impl FlightModeClassification {
        pub fn as_str(self) -> &'static str {
            match self {
                Self::Automatic => "Automatic",
                Self::NotAutomatic => "NotAutomatic",
                Self::Unknown => "Unknown",
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Criticality {
        Critical,
        High,
        Medium,
        Low,
    }

    impl Criticality {
        pub fn as_str(self) -> &'static str {
            match self {
                Self::Critical => "critical",
                Self::High => "high",
                Self::Medium => "medium",
                Self::Low => "low",
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct Heartbeat {
        pub custom_mode: u32,
        pub vehicle_type: u8,
        pub autopilot: u8,
        pub base_mode: u8,
        pub system_status: u8,
    }

    impl Heartbeat {
        pub fn mode_classification(&self) -> FlightModeClassification {
            classify_arducopter_mode(self.autopilot, self.vehicle_type, self.custom_mode)
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct Command {
        pub carrier: &'static str,
        pub command_id: u16,
        pub target_system: u8,
        pub target_component: u8,
        pub param1: f32,
        pub param2: f32,
    }

    impl Command {
        pub fn command_name(&self) -> &'static str {
            command_name(self.command_id)
        }

        pub fn criticality(&self) -> Option<Criticality> {
            command_criticality(self.command_id)
        }

        pub fn is_arm_attempt(&self) -> bool {
            self.command_id == MAV_CMD_COMPONENT_ARM_DISARM && (self.param1 - 1.0).abs() < 0.001
        }

        pub fn is_force_arm(&self) -> bool {
            self.is_arm_attempt() && (self.param2 - 21196.0).abs() < 0.001
        }
    }

    pub fn parse_frames(data: &[u8]) -> Result<Vec<MavlinkFrame>, ParseError> {
        if data.is_empty() {
            return Err(ParseError::Empty);
        }

        let mut frames = Vec::new();
        let mut offset = 0;
        while offset < data.len() {
            let magic = data[offset];
            match magic {
                MAVLINK_V1_MAGIC => {
                    let frame_len = parse_v1_frame(data, offset, &mut frames)?;
                    offset += frame_len;
                }
                MAVLINK_V2_MAGIC => {
                    let frame_len = parse_v2_frame(data, offset, &mut frames)?;
                    offset += frame_len;
                }
                _ if frames.is_empty() => return Err(ParseError::InvalidMagic(magic)),
                _ => return Err(ParseError::TrailingBytes),
            }
        }

        Ok(frames)
    }

    pub fn looks_like_mavlink(data: &[u8]) -> bool {
        matches!(data.first(), Some(&MAVLINK_V1_MAGIC | &MAVLINK_V2_MAGIC))
    }

    pub fn message_name(message_id: u32) -> &'static str {
        match message_id {
            MSG_HEARTBEAT => "HEARTBEAT",
            MSG_SET_MODE => "SET_MODE",
            MSG_PARAM_SET => "PARAM_SET",
            MSG_MISSION_COUNT => "MISSION_COUNT",
            MSG_MANUAL_CONTROL => "MANUAL_CONTROL",
            MSG_RC_CHANNELS_OVERRIDE => "RC_CHANNELS_OVERRIDE",
            MSG_MISSION_ITEM_INT => "MISSION_ITEM_INT",
            MSG_COMMAND_INT => "COMMAND_INT",
            MSG_COMMAND_LONG => "COMMAND_LONG",
            MSG_SETUP_SIGNING => "SETUP_SIGNING",
            _ => "UNKNOWN",
        }
    }

    pub fn command_name(command_id: u16) -> &'static str {
        match command_id {
            MAV_CMD_NAV_LAND => "MAV_CMD_NAV_LAND",
            MAV_CMD_NAV_TAKEOFF => "MAV_CMD_NAV_TAKEOFF",
            MAV_CMD_DO_SET_MODE => "MAV_CMD_DO_SET_MODE",
            MAV_CMD_COMPONENT_ARM_DISARM => "MAV_CMD_COMPONENT_ARM_DISARM",
            MAV_CMD_MISSION_START => "MAV_CMD_MISSION_START",
            MAV_CMD_DO_REPOSITION => "MAV_CMD_DO_REPOSITION",
            MAV_CMD_PREFLIGHT_REBOOT_SHUTDOWN => "MAV_CMD_PREFLIGHT_REBOOT_SHUTDOWN",
            _ => "UNKNOWN",
        }
    }

    pub fn message_criticality(message_id: u32) -> Option<Criticality> {
        match message_id {
            MSG_COMMAND_LONG
            | MSG_COMMAND_INT
            | MSG_SET_MODE
            | MSG_MANUAL_CONTROL
            | MSG_RC_CHANNELS_OVERRIDE => Some(Criticality::Critical),
            MSG_MISSION_COUNT | MSG_MISSION_ITEM_INT | MSG_PARAM_SET | MSG_SETUP_SIGNING => {
                Some(Criticality::High)
            }
            MSG_HEARTBEAT => Some(Criticality::Low),
            _ => None,
        }
    }

    pub fn command_criticality(command_id: u16) -> Option<Criticality> {
        match command_id {
            MAV_CMD_COMPONENT_ARM_DISARM
            | MAV_CMD_NAV_TAKEOFF
            | MAV_CMD_NAV_LAND
            | MAV_CMD_DO_SET_MODE
            | MAV_CMD_DO_REPOSITION => Some(Criticality::Critical),
            MAV_CMD_MISSION_START | MAV_CMD_PREFLIGHT_REBOOT_SHUTDOWN => Some(Criticality::High),
            _ => None,
        }
    }

    pub fn classify_arducopter_mode(
        autopilot: u8,
        vehicle_type: u8,
        custom_mode: u32,
    ) -> FlightModeClassification {
        const MAV_TYPE_QUADROTOR: u8 = 2;
        const MAV_TYPE_HEXAROTOR: u8 = 13;
        const MAV_TYPE_OCTOROTOR: u8 = 14;
        const MAV_TYPE_TRICOPTER: u8 = 15;
        const MAV_TYPE_COAXIAL: u8 = 3;
        const MAV_AUTOPILOT_ARDUPILOTMEGA: u8 = 3;
        const KNOWN_COPTER_MODES: &[u32] = &[
            0, 1, 2, 3, 4, 5, 6, 7, 9, 11, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
            27, 28,
        ];

        let is_ardupilot = autopilot == MAV_AUTOPILOT_ARDUPILOTMEGA;
        let is_copter = matches!(
            vehicle_type,
            MAV_TYPE_QUADROTOR
                | MAV_TYPE_HEXAROTOR
                | MAV_TYPE_OCTOROTOR
                | MAV_TYPE_TRICOPTER
                | MAV_TYPE_COAXIAL
        );

        if !is_ardupilot || !is_copter {
            return FlightModeClassification::Unknown;
        }
        if custom_mode == 3 {
            return FlightModeClassification::Automatic;
        }
        if KNOWN_COPTER_MODES.contains(&custom_mode) {
            return FlightModeClassification::NotAutomatic;
        }
        FlightModeClassification::Unknown
    }

    fn parse_v1_frame(
        data: &[u8],
        offset: usize,
        frames: &mut Vec<MavlinkFrame>,
    ) -> Result<usize, ParseError> {
        if data.len() - offset < 8 {
            return Err(ParseError::Incomplete);
        }
        let payload_len = usize::from(data[offset + 1]);
        let frame_len = 6 + payload_len + 2;
        if data.len() - offset < frame_len {
            return Err(ParseError::Incomplete);
        }

        frames.push(MavlinkFrame {
            version: MavlinkVersion::V1,
            sequence: data[offset + 2],
            system_id: data[offset + 3],
            component_id: data[offset + 4],
            message_id: u32::from(data[offset + 5]),
            payload: data[offset + 6..offset + 6 + payload_len].to_vec(),
            signed: false,
        });
        Ok(frame_len)
    }

    fn parse_v2_frame(
        data: &[u8],
        offset: usize,
        frames: &mut Vec<MavlinkFrame>,
    ) -> Result<usize, ParseError> {
        if data.len() - offset < 12 {
            return Err(ParseError::Incomplete);
        }
        let payload_len = usize::from(data[offset + 1]);
        let signed = data[offset + 2] & MAVLINK_V2_SIGNED_FLAG != 0;
        let signature_len = if signed { 13 } else { 0 };
        let frame_len = 10 + payload_len + 2 + signature_len;
        if data.len() - offset < frame_len {
            return Err(ParseError::Incomplete);
        }

        let message_id = u32::from(data[offset + 7])
            | (u32::from(data[offset + 8]) << 8)
            | (u32::from(data[offset + 9]) << 16);
        frames.push(MavlinkFrame {
            version: MavlinkVersion::V2,
            sequence: data[offset + 4],
            system_id: data[offset + 5],
            component_id: data[offset + 6],
            message_id,
            payload: data[offset + 10..offset + 10 + payload_len].to_vec(),
            signed,
        });
        Ok(frame_len)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_v2_heartbeat_and_classifies_auto() {
            let frames = parse_frames(&v2_frame(
                MSG_HEARTBEAT,
                1,
                1,
                &heartbeat_payload(3, 2, 3),
                false,
            ))
            .unwrap();

            let heartbeat = frames[0].heartbeat().unwrap();
            assert_eq!(frames[0].message_name(), "HEARTBEAT");
            assert_eq!(
                heartbeat.mode_classification(),
                FlightModeClassification::Automatic
            );
        }

        #[test]
        fn parses_command_long_arm_attempt() {
            let frames = parse_frames(&v2_frame(
                MSG_COMMAND_LONG,
                255,
                190,
                &command_long_payload(MAV_CMD_COMPONENT_ARM_DISARM, 1.0, 21196.0),
                false,
            ))
            .unwrap();

            let command = frames[0].command().unwrap();
            assert!(command.is_arm_attempt());
            assert!(command.is_force_arm());
            assert_eq!(command.command_name(), "MAV_CMD_COMPONENT_ARM_DISARM");
        }

        #[test]
        fn parses_signed_v2_frame_as_observed_only() {
            let frames = parse_frames(&v2_frame(
                MSG_HEARTBEAT,
                1,
                1,
                &heartbeat_payload(0, 2, 3),
                true,
            ))
            .unwrap();

            assert!(frames[0].signed);
        }

        #[test]
        fn rejects_malformed_frame_without_panic() {
            assert_eq!(
                parse_frames(&[MAVLINK_V2_MAGIC, 9, 0]).unwrap_err(),
                ParseError::Incomplete
            );
        }

        fn heartbeat_payload(custom_mode: u32, vehicle_type: u8, autopilot: u8) -> Vec<u8> {
            let mut payload = Vec::new();
            payload.extend_from_slice(&custom_mode.to_le_bytes());
            payload.push(vehicle_type);
            payload.push(autopilot);
            payload.push(0);
            payload.push(4);
            payload.push(3);
            payload
        }

        fn command_long_payload(command: u16, param1: f32, param2: f32) -> Vec<u8> {
            let mut payload = Vec::new();
            payload.extend_from_slice(&param1.to_le_bytes());
            payload.extend_from_slice(&param2.to_le_bytes());
            for _ in 0..5 {
                payload.extend_from_slice(&0.0_f32.to_le_bytes());
            }
            payload.extend_from_slice(&command.to_le_bytes());
            payload.push(1);
            payload.push(1);
            payload.push(0);
            payload
        }

        fn v2_frame(
            message_id: u32,
            system_id: u8,
            component_id: u8,
            payload: &[u8],
            signed: bool,
        ) -> Vec<u8> {
            let mut frame = vec![
                MAVLINK_V2_MAGIC,
                payload.len() as u8,
                if signed { MAVLINK_V2_SIGNED_FLAG } else { 0 },
                0,
                7,
                system_id,
                component_id,
                message_id as u8,
                (message_id >> 8) as u8,
                (message_id >> 16) as u8,
            ];
            frame.extend_from_slice(payload);
            frame.extend_from_slice(&[0, 0]);
            if signed {
                frame.extend_from_slice(&[0; 13]);
            }
            frame
        }
    }
}

pub mod modbus {
    pub const MODBUS_TCP_PORT: u16 = 502;
    const MBAP_PREFIX_LEN: usize = 6;
    const MBAP_HEADER_LEN: usize = 7;
    const MIN_LENGTH_FIELD: u16 = 2;
    const MAX_LENGTH_FIELD: u16 = 254;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ModbusFrame {
        pub transaction_id: u16,
        pub protocol_id: u16,
        pub length: u16,
        pub unit_id: u8,
        pub function_code: u8,
        pub logical_address: Option<u16>,
        pub quantity_or_value: Option<u16>,
    }

    impl ModbusFrame {
        pub fn function_code_hex(&self) -> String {
            format!("0x{:02X}", self.function_code)
        }

        pub fn function_name(&self) -> &'static str {
            function_name(self.function_code)
        }

        pub fn access_kind(&self) -> AccessKind {
            access_kind(self.function_code)
        }

        pub fn target(&self) -> Option<String> {
            let address = self.logical_address?;
            let prefix = match self.function_code {
                0x01 | 0x05 | 0x0F => "coil",
                0x02 => "discrete-input",
                0x03 | 0x06 | 0x10 => "holding-register",
                0x04 => "input-register",
                _ => return Some(format!("address:0x{address:04X}")),
            };
            Some(format!("{prefix}:0x{address:04X}"))
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AccessKind {
        Read,
        Write,
        Exception,
        Other,
    }

    impl AccessKind {
        pub fn as_str(self) -> &'static str {
            match self {
                Self::Read => "read",
                Self::Write => "write",
                Self::Exception => "exception",
                Self::Other => "other",
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ParseError {
        Incomplete,
        InvalidProtocolId(u16),
        InvalidLength(u16),
        AduTooLarge(usize),
    }

    pub fn parse_complete_adus(data: &[u8]) -> Result<Vec<ModbusFrame>, ParseError> {
        let mut frames = Vec::new();
        let mut offset = 0;

        while offset < data.len() {
            if data.len() - offset < MBAP_HEADER_LEN {
                return if frames.is_empty() {
                    Err(ParseError::Incomplete)
                } else {
                    Ok(frames)
                };
            }

            let protocol_id = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
            if protocol_id != 0 {
                return Err(ParseError::InvalidProtocolId(protocol_id));
            }

            let length = u16::from_be_bytes([data[offset + 4], data[offset + 5]]);
            if !(MIN_LENGTH_FIELD..=MAX_LENGTH_FIELD).contains(&length) {
                return Err(ParseError::InvalidLength(length));
            }

            let adu_len = MBAP_PREFIX_LEN + usize::from(length);
            if adu_len > 260 {
                return Err(ParseError::AduTooLarge(adu_len));
            }
            if data.len() - offset < adu_len {
                return if frames.is_empty() {
                    Err(ParseError::Incomplete)
                } else {
                    Ok(frames)
                };
            }

            let adu = &data[offset..offset + adu_len];
            let function_code = adu[7];
            let (logical_address, quantity_or_value) = parse_address_and_value(function_code, adu);
            frames.push(ModbusFrame {
                transaction_id: u16::from_be_bytes([adu[0], adu[1]]),
                protocol_id,
                length,
                unit_id: adu[6],
                function_code,
                logical_address,
                quantity_or_value,
            });
            offset += adu_len;
        }

        Ok(frames)
    }

    pub fn looks_like_modbus_tcp(data: &[u8]) -> bool {
        if data.len() < MBAP_HEADER_LEN {
            return false;
        }

        let protocol_id = u16::from_be_bytes([data[2], data[3]]);
        let length = u16::from_be_bytes([data[4], data[5]]);
        protocol_id == 0
            && (MIN_LENGTH_FIELD..=MAX_LENGTH_FIELD).contains(&length)
            && data.len() >= MBAP_PREFIX_LEN + usize::from(length)
    }

    fn parse_address_and_value(function_code: u8, adu: &[u8]) -> (Option<u16>, Option<u16>) {
        match function_code {
            0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x0F | 0x10 if adu.len() >= 12 => (
                Some(u16::from_be_bytes([adu[8], adu[9]])),
                Some(u16::from_be_bytes([adu[10], adu[11]])),
            ),
            _ => (None, None),
        }
    }

    pub fn access_kind(function_code: u8) -> AccessKind {
        if function_code & 0x80 != 0 {
            return AccessKind::Exception;
        }

        match function_code {
            0x01..=0x04 => AccessKind::Read,
            0x05 | 0x06 | 0x0F | 0x10 => AccessKind::Write,
            _ => AccessKind::Other,
        }
    }

    pub fn function_name(function_code: u8) -> &'static str {
        match function_code {
            0x01 => "read-coils",
            0x02 => "read-discrete-inputs",
            0x03 => "read-holding-registers",
            0x04 => "read-input-registers",
            0x05 => "write-single-coil",
            0x06 => "write-single-register",
            0x0F => "write-multiple-coils",
            0x10 => "write-multiple-registers",
            _ if function_code & 0x80 != 0 => "exception-response",
            _ => "unknown-or-unsupported",
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_read_holding_registers_request() {
            let frame = parse_complete_adus(&read_holding_registers()).unwrap();

            assert_eq!(frame.len(), 1);
            assert_eq!(frame[0].transaction_id, 0x1234);
            assert_eq!(frame[0].unit_id, 1);
            assert_eq!(frame[0].function_code, 0x03);
            assert_eq!(frame[0].access_kind(), AccessKind::Read);
            assert_eq!(frame[0].target().unwrap(), "holding-register:0x0010");
        }

        #[test]
        fn parses_write_single_coil_request() {
            let frame = parse_complete_adus(&write_single_coil()).unwrap();

            assert_eq!(frame[0].function_name(), "write-single-coil");
            assert_eq!(frame[0].access_kind(), AccessKind::Write);
            assert_eq!(frame[0].target().unwrap(), "coil:0x0001");
            assert_eq!(frame[0].quantity_or_value, Some(0xFF00));
        }

        #[test]
        fn parses_concatenated_adus() {
            let mut bytes = read_holding_registers();
            bytes.extend_from_slice(&write_single_coil());

            let frames = parse_complete_adus(&bytes).unwrap();

            assert_eq!(frames.len(), 2);
            assert_eq!(frames[0].function_code, 0x03);
            assert_eq!(frames[1].function_code, 0x05);
        }

        #[test]
        fn rejects_invalid_protocol_id() {
            let mut bytes = read_holding_registers();
            bytes[3] = 1;

            assert_eq!(
                parse_complete_adus(&bytes).unwrap_err(),
                ParseError::InvalidProtocolId(1)
            );
        }

        fn read_holding_registers() -> Vec<u8> {
            let mut adu = Vec::new();
            adu.extend_from_slice(&0x1234_u16.to_be_bytes());
            adu.extend_from_slice(&0_u16.to_be_bytes());
            adu.extend_from_slice(&6_u16.to_be_bytes());
            adu.push(1);
            adu.push(0x03);
            adu.extend_from_slice(&0x0010_u16.to_be_bytes());
            adu.extend_from_slice(&2_u16.to_be_bytes());
            adu
        }

        fn write_single_coil() -> Vec<u8> {
            let mut adu = Vec::new();
            adu.extend_from_slice(&0x1235_u16.to_be_bytes());
            adu.extend_from_slice(&0_u16.to_be_bytes());
            adu.extend_from_slice(&6_u16.to_be_bytes());
            adu.push(1);
            adu.push(0x05);
            adu.extend_from_slice(&0x0001_u16.to_be_bytes());
            adu.extend_from_slice(&0xFF00_u16.to_be_bytes());
            adu
        }
    }
}
