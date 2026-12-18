use crate::model::VpnConfig;
use keyring::{Entry, Error};

fn entry(config: &VpnConfig) -> Result<Entry, String> {
    let account_key = format!(
        "{}|{}|{}",
        config.host, config.login_origin, config.username
    );
    Entry::new("com.medalink.weave", &account_key)
        .map_err(|_| "Cannot open Windows Credential Manager.".into())
}

pub fn save_password(config: &VpnConfig, password: &str) -> Result<(), String> {
    if config.username.is_empty() {
        return Err("Enter a username to save a password.".into());
    }
    entry(config)?
        .set_password(password)
        .map_err(|_| "Could not save the password.".into())
}

pub fn load_password(config: &VpnConfig) -> Result<Option<String>, String> {
    if config.username.is_empty() {
        return Ok(None);
    }
    match entry(config)?.get_password() {
        Ok(p) => Ok(Some(p)),
        Err(Error::NoEntry) => Ok(None),
        Err(_) => Err("Could not read Windows Credential Manager.".into()),
    }
}

pub fn delete_password(config: &VpnConfig) -> Result<(), String> {
    match entry(config)?.delete_credential() {
        Ok(()) | Err(Error::NoEntry) => Ok(()),
        Err(_) => Err("Could not clear the saved password.".into()),
    }
}

pub fn has_password(config: &VpnConfig) -> bool {
    matches!(load_password(config), Ok(Some(_)))
}

pub fn verify() -> Result<(), String> {
    let profile = VpnConfig {
        host: "check.invalid".into(),
        username: format!("verify-{}-{}", std::process::id(), crate::model::epoch()),
        ..Default::default()
    };
    if load_password(&profile)?.is_some() {
        return Err("Verification entry already exists.".into());
    }
    save_password(&profile, "synthetic vault check")?;
    let result = load_password(&profile);
    delete_password(&profile)?;
    if result?.as_deref() != Some("synthetic vault check") || load_password(&profile)?.is_some() {
        return Err("Credential round trip failed.".into());
    }
    Ok(())
}
