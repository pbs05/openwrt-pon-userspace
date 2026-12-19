// SPDX-License-Identifier: GPL-2.0-only

use std::io;

use crate::config::{LoidPadding, Section};

#[derive(Clone, Debug)]
pub struct OamConfig {
    pub operator: String,
    pub ctc_oui: [u8; 3],
    pub ctc_versions: Vec<u8>,
    pub vendor_id: Vec<u8>,
    pub model: Vec<u8>,
    pub equipment_id: Vec<u8>,
    pub hardware_version: Vec<u8>,
    pub software_version: Vec<u8>,
    pub firmware_version: Vec<u8>,
    pub chipset_id: [u8; 8],
    pub loid: Vec<u8>,
    pub loid_password: Vec<u8>,
    /// CTC AUTH_RESPONSE has always right aligned the LOID; keep that default.
    pub loid_padding: LoidPadding,
    pub ge_ports: u8,
    /// Region/area code carried in the 54-byte CTC identity block.
    pub region_code: Vec<u8>,
    /// Payload returned for the CTC c7/0005 authentication-info query.
    pub auth_info: [u8; 10],
    /// Optional raw 54-byte CTC identity block (c7/0001); overrides the fields above.
    pub identity_block: Option<[u8; 54]>,
    /// Publish service_ready once CTC discovery is operational, even if the OLT
    /// never performs LOID authentication (SN/MAC-only lines).
    pub force_service_ready: bool,
    /// Enable Huawei CTC OLT interoperability quirks: 54-byte c7/0001 identity
    /// block, c7/0002 = 0x0001, c7/0005 auth info, legacy profile SET acks and
    /// replies to private organization OUIs.
    pub huawei_compat: bool,
    pub active_serial_number: Option<[u8; 8]>,
}

impl Default for OamConfig {
    fn default() -> Self {
        Self {
            operator: "ctc".to_owned(),
            ctc_oui: [0x11, 0x11, 0x11],
            ctc_versions: vec![0x21, 0x30],
            vendor_id: b"OWRT".to_vec(),
            model: b"AN75".to_vec(),
            equipment_id: b"AN75".to_vec(),
            hardware_version: b"AN7581".to_vec(),
            software_version: b"OpenWrt".to_vec(),
            firmware_version: b"OpenWrt".to_vec(),
            chipset_id: [0x00, 0x00, 0x75, 0x81, 0x00, 0x00, 0x00, 0x00],
            loid: Vec::new(),
            loid_password: Vec::new(),
            loid_padding: LoidPadding::Leading,
            ge_ports: 1,
            region_code: Vec::new(),
            auth_info: [0; 10],
            identity_block: None,
            force_service_ready: false,
            huawei_compat: false,
            active_serial_number: None,
        }
    }
}

impl OamConfig {
    pub fn from_section(section: &Section) -> io::Result<Self> {
        let mut config = Self::default();

        if let Some(value) = section.option("operator").filter(|value| !value.is_empty()) {
            config.operator = value.to_owned();
        }
        if config.ctc_enabled() {
            if let Some(value) = section.option("ctc_oui").filter(|value| !value.is_empty()) {
                config.ctc_oui = parse_oui(value.as_bytes())?;
            }
            if let Some(value) = section
                .option("ctc_versions")
                .filter(|value| !value.is_empty())
            {
                config.ctc_versions = parse_versions(value.as_bytes())?;
            }
        }
        for (name, destination) in [
            ("vendor_id", &mut config.vendor_id),
            ("model", &mut config.model),
            ("equipment_id", &mut config.equipment_id),
            ("hardware_version", &mut config.hardware_version),
            ("software_version", &mut config.software_version),
            ("firmware_version", &mut config.firmware_version),
            ("loid", &mut config.loid),
            ("loid_password", &mut config.loid_password),
            ("region_code", &mut config.region_code),
        ] {
            if let Some(value) = section.option(name).filter(|value| !value.is_empty()) {
                *destination = value.as_bytes().to_vec();
            }
        }
        if let Some(value) = section
            .option("chipset_id")
            .filter(|value| !value.is_empty())
        {
            config.chipset_id = parse_hex_array(value.as_bytes(), "chipset_id")?;
        }
        if let Some(value) = section.option("ge_ports").filter(|value| !value.is_empty()) {
            config.ge_ports = value.parse::<u8>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "ge_ports must be an integer")
            })?;
        }
        if let Some(value) = section
            .option("auth_info")
            .filter(|value| !value.is_empty())
        {
            config.auth_info = parse_hex_array(value.as_bytes(), "auth_info")?;
        }
        if let Some(value) = section
            .option("identity_block")
            .filter(|value| !value.is_empty())
        {
            config.identity_block = Some(parse_hex_array(value.as_bytes(), "identity_block")?);
        }
        if let Some(value) = section
            .option("force_service_ready")
            .filter(|value| !value.is_empty())
        {
            config.force_service_ready = matches!(value, "1" | "true" | "yes" | "on");
        }
        if let Some(value) = section
            .option("huawei_compat")
            .filter(|value| !value.is_empty())
        {
            config.huawei_compat = matches!(value, "1" | "true" | "yes" | "on");
        }
        config.loid_padding =
            LoidPadding::from_option(section.option("loid_padding"), config.loid_padding);

        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> io::Result<()> {
        if self.operator != "ieee" && self.operator != "ctc" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "operator must be ieee or ctc",
            ));
        }
        if self.ctc_enabled() && self.ctc_versions.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ctc_versions is empty",
            ));
        }
        Ok(())
    }

    pub fn ctc_enabled(&self) -> bool {
        self.operator == "ctc"
    }

    pub fn onu_serial(&self, source_mac: [u8; 6]) -> [u8; 8] {
        if let Some(serial) = self.active_serial_number {
            return serial;
        }

        let mut serial = [0u8; 8];
        let vendor = fixed_width(&self.vendor_id, 4);
        serial[..4].copy_from_slice(&vendor);
        serial[4..].copy_from_slice(&source_mac[2..]);
        serial
    }
}

pub fn fixed_width(value: &[u8], width: usize) -> Vec<u8> {
    let mut output = vec![0; width];
    let copied = value.len().min(width);
    output[..copied].copy_from_slice(&value[..copied]);
    output
}

fn string_value(value: &[u8], key: &str) -> io::Result<String> {
    String::from_utf8(value.to_vec()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{key} is not valid UTF-8"),
        )
    })
}

fn parse_oui(value: &[u8]) -> io::Result<[u8; 3]> {
    parse_hex_array(value, "ctc_oui")
}

fn parse_hex_array<const N: usize>(value: &[u8], key: &str) -> io::Result<[u8; N]> {
    let text = string_value(value, key)?;
    let text = text.trim_start_matches("0x");
    if !text.is_ascii() || text.len() != N * 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{key} must contain {} hexadecimal digits", N * 2),
        ));
    }

    let mut output = [0u8; N];
    for (index, destination) in output.iter_mut().enumerate() {
        *destination = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{key} contains a non-hex digit"),
            )
        })?;
    }
    Ok(output)
}

fn parse_versions(value: &[u8]) -> io::Result<Vec<u8>> {
    let text = string_value(value, "ctc_versions")?;
    let mut versions = Vec::new();
    for field in text.split(|character: char| character.is_ascii_whitespace() || character == ',') {
        if field.is_empty() {
            continue;
        }
        let field = field.trim_start_matches("0x");
        let version = u8::from_str_radix(field, 16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "ctc_versions contains a non-hex value",
            )
        })?;
        if !versions.contains(&version) {
            versions.push(version);
        }
    }
    Ok(versions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PonConfig;

    #[test]
    fn chipset_id_uses_network_byte_order() {
        assert_eq!(
            parse_hex_array::<8>(b"01f2cce4010c060e", "chipset_id").unwrap(),
            [0x01, 0xf2, 0xcc, 0xe4, 0x01, 0x0c, 0x06, 0x0e]
        );
    }

    #[test]
    fn chipset_id_requires_eight_bytes() {
        assert!(parse_hex_array::<8>(b"7581", "chipset_id").is_err());
        assert!(parse_hex_array::<8>(b"01f2cce4010c06zz", "chipset_id").is_err());
    }

    #[test]
    fn loid_padding_defaults_to_the_historical_alignment() {
        let config = PonConfig::parse(
            "config oam 'line0_oam'\n\
             \toption line 'line0'\n",
        )
        .unwrap();
        let oam = OamConfig::from_section(config.linked_section("oam", "line0").unwrap()).unwrap();
        assert_eq!(oam.loid_padding, crate::config::LoidPadding::Leading);

        let config = PonConfig::parse(
            "config oam 'line0_oam'\n\
             \toption line 'line0'\n\
             \toption loid_padding 'trailing'\n",
        )
        .unwrap();
        let oam = OamConfig::from_section(config.linked_section("oam", "line0").unwrap()).unwrap();
        assert_eq!(oam.loid_padding, crate::config::LoidPadding::Trailing);
    }

    #[test]
    fn empty_uci_values_keep_protocol_defaults() {
        let config = PonConfig::parse(
            "config oam 'line0_oam'\n\
             \toption line 'line0'\n\
             \toption vendor_id ''\n\
             \toption chipset_id ''\n",
        )
        .unwrap();
        let oam = OamConfig::from_section(config.linked_section("oam", "line0").unwrap()).unwrap();

        assert_eq!(oam.vendor_id, b"OWRT");
        assert_eq!(oam.chipset_id, [0x00, 0x00, 0x75, 0x81, 0, 0, 0, 0]);
        assert_eq!(oam.auth_info, [0; 10]);
        assert!(oam.identity_block.is_none());
    }

    #[test]
    fn ieee_mode_ignores_ctc_parameters() {
        let config = PonConfig::parse(
            "config oam 'line0_oam'\n\
             \toption line 'line0'\n\
             \toption operator 'ieee'\n\
             \toption ctc_oui 'invalid'\n\
             \toption ctc_versions 'invalid'\n",
        )
        .unwrap();
        let oam = OamConfig::from_section(config.linked_section("oam", "line0").unwrap()).unwrap();

        assert!(!oam.ctc_enabled());
        assert_eq!(oam.ctc_oui, OamConfig::default().ctc_oui);
        assert_eq!(oam.ctc_versions, OamConfig::default().ctc_versions);
    }

    #[test]
    fn onu_serial_uses_active_line_identity() {
        let mut config = OamConfig::default();
        config.active_serial_number = Some(*b"HWTC1234");

        assert_eq!(config.onu_serial([0; 6]), *b"HWTC1234");
    }

    #[test]
    fn onu_serial_falls_back_to_vendor_and_mac() {
        let config = OamConfig::default();

        assert_eq!(
            config.onu_serial([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
            *b"OWRT\x22\x33\x44\x55"
        );
    }

    #[test]
    fn huawei_compat_is_opt_in() {
        let config = PonConfig::parse("config oam 'line0_oam'\n\
             \toption line 'line0'\n")
        .unwrap();
        let oam = OamConfig::from_section(config.linked_section("oam", "line0").unwrap()).unwrap();
        assert!(!oam.huawei_compat);

        let config = PonConfig::parse("config oam 'line0_oam'\n\
             \toption line 'line0'\n\
             \toption huawei_compat '1'\n")
        .unwrap();
        let oam = OamConfig::from_section(config.linked_section("oam", "line0").unwrap()).unwrap();
        assert!(oam.huawei_compat);
    }

    #[test]
    fn auth_info_and_identity_block_are_parsed_as_hex() {
        let config = PonConfig::parse(
            "config oam 'line0_oam'\n\
             \toption line 'line0'\n\
             \toption auth_info '314c7e0d19c83f670037'\n\
             \toption identity_block '010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101'\n",
        )
        .unwrap();
        let oam = OamConfig::from_section(config.linked_section("oam", "line0").unwrap()).unwrap();

        assert_eq!(oam.auth_info, [0x31, 0x4c, 0x7e, 0x0d, 0x19, 0xc8, 0x3f, 0x67, 0x00, 0x37]);
        assert_eq!(oam.identity_block.unwrap(), [1; 54]);
    }
}
