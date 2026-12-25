//! What a phone does in its own way: updates, the latency test, and the tile.

use tauri::State as Managed;
use uuid::Uuid;
use vex_core::probe::{CONCURRENCY, latency_each};

use super::{Ctx, blocking};
use crate::android;
use crate::error::AppError;

/// Downloads the new version and opens Android's installer with it, which asks
/// the user and then ends this Vex. Returns once the installer may open.
#[tauri::command]
pub async fn install_update(ctx: Managed<'_, Ctx>) -> Result<(), AppError> {
    // Asked first: Android may end Vex when the user changes the setting.
    if !blocking(ctx.clone(), |_| Ok(android::may_install())).await? {
        return Err(AppError::new("updateNotAllowed"));
    }
    let (_, file) = ctx.download_update().await?;
    blocking(ctx, move |_| {
        android::install(&file).map_err(|error| AppError::with("updateInstall", error))
    })
    .await
}

/// Resolves when every server is tested; each result is also a `probe` event.
#[tauri::command]
pub async fn test_latency(ctx: Managed<'_, Ctx>, ids: Vec<Uuid>) -> Result<(), AppError> {
    blocking(ctx, move |ctx| {
        let profiles = ctx.library.profiles(&ids);
        let engines = ctx.engine_dir.clone();
        let results = latency_each(
            profiles.iter().map(|p| (p.clone(), ())).collect(),
            CONCURRENCY,
            move |p, (), results| android::latency(p, &engines, &|| results.is_closed()),
        );
        ctx.take_latencies(&profiles, results);
        Ok(())
    })
    .await
}

/// Asks the user to add the tile to Android's quick settings. Whether it is
/// there now; also false where Android cannot ask.
#[tauri::command]
pub async fn add_tile(ctx: Managed<'_, Ctx>) -> Result<bool, AppError> {
    blocking(ctx, |_| Ok(android::add_tile())).await
}
