use serde::{Deserialize, Serialize};

use crate::android;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct App {
    pub name: String,
    pub path: String,
    /// A `data:` URL of the app's icon. Only `describe` reads it.
    pub icon: Option<String>,
}

pub fn describe(path: String) -> App {
    android::app_info(&path).unwrap_or_else(|| App {
        name: path.clone(),
        path,
        icon: None,
    })
}

/// Every installed app that may use the internet, without Vex. The name is as
/// on Windows, where only what runs can be listed.
pub fn running() -> Vec<App> {
    android::installed_apps()
}
