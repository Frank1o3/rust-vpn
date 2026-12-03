use crate::InterfaceError;
use serde::{Deserialize, Serialize};

pub const DEFAULT_MTU: u16 = 1400;
const MIN_MTU: u16 = 576;
const LINUX_IF_NAME_MAX: usize = 15;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceMode {
    #[default]
    Tun,
    Tap,
    Both,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct TunConfig {
    pub name: Option<String>,
    pub mtu: u16,
    #[serde(default)]
    pub max_mtu: Option<u16>,
    #[serde(default)]
    pub mode: DeviceMode,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: None,
            mtu: DEFAULT_MTU,
            max_mtu: None,
            mode: DeviceMode::default(),
        }
    }
}

impl TunConfig {
    pub fn validate(&self) -> Result<(), InterfaceError> {
        if self.mtu < MIN_MTU {
            return Err(InterfaceError::InvalidMtu(self.mtu));
        }
        if self.max_mtu.is_some_and(|maximum| maximum < self.mtu) {
            return Err(InterfaceError::InvalidMtu(self.max_mtu.unwrap_or_default()));
        }
        if let Some(name) = &self.name
            && (name.is_empty() || name.len() > LINUX_IF_NAME_MAX || name.as_bytes().contains(&0))
        {
            return Err(InterfaceError::InvalidInterfaceName);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_name_and_mtu() {
        assert!(
            TunConfig {
                name: Some("".into()),
                ..TunConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            TunConfig {
                mtu: 575,
                ..TunConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            TunConfig {
                mtu: 1200,
                max_mtu: Some(1199),
                ..TunConfig::default()
            }
            .validate()
            .is_err()
        );
    }
}
