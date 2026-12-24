use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::Value;

/// Bytes per second, up and down.
pub type Samples = Arc<Mutex<Vec<(u64, u64)>>>;

/// Reads the once-a-second byte counts from sing-box's API.
pub async fn watch_traffic(port: u16, secret: String, samples: Samples) {
    let Ok(client) = reqwest::Client::builder().no_proxy().build() else {
        return;
    };
    let url = format!("http://127.0.0.1:{port}/traffic");
    // The API may open a moment after the proxy port.
    for _ in 0..20 {
        let response = client.get(&url).bearer_auth(&secret).send().await;
        if let Ok(mut response) = response
            && response.status().is_success()
        {
            let mut buffer = Vec::new();
            while let Ok(Some(chunk)) = response.chunk().await {
                buffer.extend_from_slice(&chunk);
                let new = take_samples(&mut buffer);
                samples
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend(new);
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// The `{"up":n,"down":n}` lines that are complete, removed from `buffer`.
fn take_samples(buffer: &mut Vec<u8>) -> Vec<(u64, u64)> {
    let Some(end) = buffer.iter().rposition(|b| *b == b'\n') else {
        return Vec::new();
    };
    let lines: Vec<u8> = buffer.drain(..=end).collect();
    lines
        .split(|b| *b == b'\n')
        .filter_map(|line| {
            let value: Value = serde_json::from_slice(line).ok()?;
            Some((value["up"].as_u64()?, value["down"].as_u64()?))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_lines_are_read_once_complete() {
        let mut buffer = b"{\"up\":1,\"down\":2}\n{\"up\":3,".to_vec();
        assert_eq!(take_samples(&mut buffer), [(1, 2)]);
        buffer.extend_from_slice(b"\"down\":4}\njunk\n");
        assert_eq!(take_samples(&mut buffer), [(3, 4)]);
        assert!(buffer.is_empty());
    }
}
