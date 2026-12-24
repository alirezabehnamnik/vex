use tauri::image::Image;
use tauri::menu::{CheckMenuItemBuilder, Menu, MenuBuilder, MenuItemBuilder, SubmenuBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Wry};
use uuid::Uuid;
use vex_core::config::Mode;

use crate::commands::Ctx;
use crate::desktop::show_window;
use crate::language::text;
use crate::state::State;
use crate::system;

const ID: &str = "vex";
/// A longer list does not fit on a screen; the window has the rest.
const MAX_SERVERS: usize = 30;
/// The dark theme's violet, for the edge of the tile on a dark taskbar.
const EDGE: [u8; 3] = [0x9d, 0x8f, 0xff];

const CONNECTED: &[u8] = include_bytes!("../../brand/logo/tray/tray-connected-32.png");
const DISCONNECTED: &[u8] = include_bytes!("../../brand/logo/tray/tray-disconnected-32.png");

pub fn build(app: &AppHandle) -> tauri::Result<()> {
    let ctx = app.state::<Ctx>();
    TrayIconBuilder::with_id(ID)
        .menu(&menu(app, &ctx)?)
        .icon(icon(&ctx.connection.state())?)
        .tooltip(tooltip(&ctx.connection.state()))
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| clicked(app, event.id().as_ref()))
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_window(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

/// Redraws the tray. Safe from any thread, and does not wait.
pub fn refresh(app: &AppHandle) {
    let handle = app.clone();
    // A tray that cannot be redrawn keeps its last state.
    let _ = app.run_on_main_thread(move || {
        let (Some(tray), Some(ctx)) = (handle.tray_by_id(ID), handle.try_state::<Ctx>()) else {
            return;
        };
        let state = ctx.connection.state();
        if let Ok(menu) = menu(&handle, &ctx) {
            let _ = tray.set_menu(Some(menu));
        }
        if let Ok(icon) = icon(&state) {
            let _ = tray.set_icon(Some(icon));
        }
        let _ = tray.set_tooltip(Some(tooltip(&state)));
    });
}

fn tooltip(state: &State) -> String {
    text(
        "tray",
        match state {
            State::Connected { .. } if !in_effect(state) => "tooltipBypassed",
            State::Connected { .. } => "tooltipOn",
            State::Connecting { .. } => "tooltipConnecting",
            State::Blocked { .. } => "tooltipBlocked",
            State::Disconnected { .. } => "tooltipOff",
        },
    )
}

/// Whether Windows sends its traffic through Vex.
fn in_effect(state: &State) -> bool {
    match state {
        State::Connected { proxy_error, .. } => proxy_error
            .as_ref()
            .is_none_or(|e| e.code != "proxyChanged"),
        _ => false,
    }
}

/// Filled tile when connected, outline when not.
fn icon(state: &State) -> tauri::Result<Image<'static>> {
    let connected = in_effect(state);
    let image = Image::from_bytes(if connected { CONNECTED } else { DISCONNECTED })?;
    if !connected || !system::taskbar_is_dark() {
        return Ok(image);
    }
    let (width, height) = (image.width(), image.height());
    let mut pixels = image.rgba().to_vec();
    edge(&mut pixels, width as usize, height as usize);
    Ok(Image::new_owned(pixels, width, height))
}

/// Colours the outermost solid pixels, as the violet tile alone is faint on a
/// dark taskbar.
fn edge(rgba: &mut [u8], width: usize, height: usize) {
    let solid: Vec<bool> = rgba
        .as_chunks::<4>()
        .0
        .iter()
        .map(|p| p[3] >= 128)
        .collect();
    let at = |x: usize, y: usize| x < width && y < height && solid[y * width + x];
    for y in 0..height {
        for x in 0..width {
            let inside = at(x.wrapping_sub(1), y)
                && at(x + 1, y)
                && at(x, y.wrapping_sub(1))
                && at(x, y + 1);
            if at(x, y) && !inside {
                rgba[(y * width + x) * 4..][..3].copy_from_slice(&EDGE);
            }
        }
    }
}

/// `&` marks a shortcut letter in Windows menus.
fn label(name: &str) -> String {
    let short: String = name.chars().take(48).collect();
    short.replace('&', "&&")
}

fn menu(app: &AppHandle, ctx: &Ctx) -> tauri::Result<Menu<Wry>> {
    let state = ctx.connection.state();
    let current = ctx.connection.current();
    let toggle = text(
        "tray",
        match state {
            State::Connected { .. } => "disconnect",
            State::Connecting { .. } => "cancel",
            State::Blocked { .. } => "unblock",
            State::Disconnected { .. } => "connect",
        },
    );
    let data = ctx.library.view();
    let mut servers = SubmenuBuilder::new(app, text("tray", "servers"));
    for p in data.profiles.iter().take(MAX_SERVERS) {
        let item = CheckMenuItemBuilder::with_id(format!("server:{}", p.id), label(&p.name))
            .checked(current == Some(p.id))
            .build(app)?;
        servers = servers.item(&item);
    }
    let servers = servers.enabled(!data.profiles.is_empty()).build()?;
    let mut modes = SubmenuBuilder::new(app, text("tray", "mode"));
    for (id, key, mode) in [
        ("mode:proxy", "modeProxy", Mode::SystemProxy),
        ("mode:vpn", "modeVpn", Mode::WholePc),
    ] {
        let item = CheckMenuItemBuilder::with_id(id, text("tray", key))
            .checked(data.settings.mode == mode)
            .build(app)?;
        modes = modes.item(&item);
    }
    let modes = modes.build()?;
    let item = |id, label: String| MenuItemBuilder::with_id(id, label).build(app);
    MenuBuilder::new(app)
        .item(&item("open", text("tray", "open"))?)
        .separator()
        .item(&item("toggle", toggle)?)
        .item(&servers)
        .item(&modes)
        .separator()
        .item(&item("quit", text("tray", "quit"))?)
        .build()
}

fn clicked(app: &AppHandle, id: &str) {
    if id == "open" {
        return show_window(app);
    }
    let (app, id) = (app.clone(), id.to_string());
    // Not on the window's thread: connecting and disconnecting block.
    std::thread::spawn(move || {
        let ctx = app.state::<Ctx>().inner().clone();
        let server = match id.as_str() {
            "quit" => {
                ctx.connection.shutdown();
                return app.exit(0);
            }
            "mode:proxy" | "mode:vpn" => {
                let mode = if id == "mode:vpn" {
                    Mode::WholePc
                } else {
                    Mode::SystemProxy
                };
                let changed = ctx.set_mode(mode);
                // Choosing flips the check mark; put the truth back.
                refresh(&app);
                if let Err(error) = changed {
                    show_window(&app);
                    if matches!(error.code, "vpnSetup" | "vpnUpdate") {
                        ctx.ask_for_setup();
                    }
                }
                return;
            }
            "toggle" => {
                if !matches!(ctx.connection.state(), State::Disconnected { .. }) {
                    return ctx.connection.disconnect();
                }
                let first = || ctx.library.view().profiles.first().map(|p| p.id);
                ctx.library.settings().last_profile.or_else(first)
            }
            other => other
                .strip_prefix("server:")
                .and_then(|id| Uuid::parse_str(id).ok()),
        };
        // Choosing a server flips its check mark; put the truth back.
        refresh(&app);
        // The window explains a failure, or asks for the insecure yes.
        match server {
            Some(server) if ctx.connect(server).is_ok() => {}
            _ => show_window(&app),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_rim_of_a_tile_gets_the_edge() {
        let mut pixels = vec![255; 3 * 3 * 4];
        edge(&mut pixels, 3, 3);
        assert_eq!(pixels[..3], EDGE);
        assert_eq!(pixels[4 * 4..][..3], [255, 255, 255]);
    }

    #[test]
    fn the_tray_does_not_claim_a_proxy_windows_ignores() {
        let state = |code| State::Connected {
            id: Uuid::nil(),
            since: 0,
            mode: Mode::SystemProxy,
            proxy_error: Some(crate::error::AppError::new(code)),
        };
        assert!(!in_effect(&state("proxyChanged")));
        assert!(in_effect(&state("proxyBackup")));
    }

    #[test]
    fn menu_labels_keep_ampersands() {
        assert_eq!(label("A&B"), "A&&B");
    }
}
