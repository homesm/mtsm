//! The program's own memory use, for the health page.

use serde_json::Value as Json;
#[cfg(target_os = "linux")]
use serde_json::json;

/// Resident and virtual size in bytes, where the system tells (Linux); `null` elsewhere.
pub fn usage() -> Json {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = std::fs::read_to_string("/proc/self/statm") {
            let mut it = s.split_whitespace().filter_map(|x| x.parse::<u64>().ok());
            if let (Some(size), Some(rss)) = (it.next(), it.next()) {
                // Linux pages are 4 KiB on every target mtsm is built for.
                return json!({"rss_bytes": rss * 4096, "virtual_bytes": size * 4096});
            }
        }
    }
    Json::Null
}
