#[cfg(target_os = "android")]
mod android;
#[cfg_attr(target_os = "android", path = "android/apps.rs")]
mod apps;
#[cfg(windows)]
mod capture;
#[cfg(windows)]
mod clipboard;
mod commands;
#[cfg(windows)]
mod desktop;
mod error;
mod language;
// The phone does without some of these two, such as the proxy and the tests.
#[cfg_attr(target_os = "android", allow(dead_code))]
mod library;
#[cfg(windows)]
mod network;
#[cfg(windows)]
mod share;
#[cfg_attr(target_os = "android", allow(dead_code))]
mod state;
#[cfg(windows)]
mod system;
#[cfg(windows)]
mod tray;
#[cfg(windows)]
mod vpn;

use std::collections::HashMap;
use std::thread;
use std::time::Duration;

#[cfg(target_os = "android")]
pub use android::run;
#[cfg(windows)]
pub use desktop::run;

use crate::commands::Ctx;

fn update_subscriptions(ctx: &Ctx) {
    let mut tried = HashMap::new();
    // Give an automatic connection time to come up first.
    thread::sleep(Duration::from_secs(30));
    loop {
        let now = commands::now();
        for id in ctx.library.due_groups(now) {
            if tried.get(&id).is_none_or(|at| now - at >= 3600) {
                tried.insert(id, now);
                // The failure is kept on the group for the Servers screen.
                let _ = tauri::async_runtime::block_on(ctx.update_group(id));
            }
        }
        thread::sleep(Duration::from_secs(60));
    }
}
