//! What a phone does in its own way: the latency test, and the tile.

use tauri::State as Managed;
use uuid::Uuid;
use vex_core::probe::{CONCURRENCY, latency_each};

use super::{Ctx, blocking};
use crate::android;
use crate::error::AppError;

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
