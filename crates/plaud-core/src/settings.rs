use crate::command::Command;
use crate::error::{Error, Result};

pub const SETTING_AUTO_DELETE: u16 = 4;
pub const SETTING_AUTO_SYNC: u16 = 26;
pub const SETTING_SAVE_RAW_FILE: u16 = 24;
pub const SETTING_UNSUPPORTED: u32 = 0xFFFF_FFFF;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsView {
    pub auto_sync: u32,
    pub save_raw_file: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsAction {
    ReadAutoSync,
    DisableAutoSync,
    ReadSaveRawFile,
    EnableSaveRawFile,
    DisableSaveRawFile,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsPlan {
    pub command: Command,
    pub warning: Option<&'static str>,
}

/// Vendor auto sync stays disabled. Enabling SAVE_RAW_FILE raises a warning (I1.5).
pub fn plan_settings(action: SettingsAction) -> Result<SettingsPlan> {
    match action {
        SettingsAction::ReadAutoSync => Ok(SettingsPlan {
            command: Command::SettingsRead {
                setting: SETTING_AUTO_SYNC,
            },
            warning: None,
        }),
        SettingsAction::DisableAutoSync => Ok(SettingsPlan {
            command: Command::SettingsWrite {
                setting: SETTING_AUTO_SYNC,
                value: 0,
            },
            warning: None,
        }),
        SettingsAction::ReadSaveRawFile => Ok(SettingsPlan {
            command: Command::SettingsRead {
                setting: SETTING_SAVE_RAW_FILE,
            },
            warning: None,
        }),
        SettingsAction::EnableSaveRawFile => Ok(SettingsPlan {
            command: Command::SettingsWrite {
                setting: SETTING_SAVE_RAW_FILE,
                value: 1,
            },
            warning: Some(
                "SAVE_RAW_FILE writes an uncompressed copy that wireless pull cannot fetch",
            ),
        }),
        SettingsAction::DisableSaveRawFile => Ok(SettingsPlan {
            command: Command::SettingsWrite {
                setting: SETTING_SAVE_RAW_FILE,
                value: 0,
            },
            warning: None,
        }),
    }
}

pub fn refuse_enable_auto_sync(value: u32) -> Result<()> {
    if value != 0 {
        return Err(Error::State("vendor auto sync must stay disabled"));
    }
    Ok(())
}

pub fn auto_sync_is_disabled(observed: u32) -> bool {
    observed == 0 || observed == SETTING_UNSUPPORTED
}
