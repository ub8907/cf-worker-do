use worker::Storage;

const RELAY_STORAGE_KEY: &str = "relayIP";

pub async fn load_relay_ip_from_storage(storage: &Storage) -> Option<String> {
    storage.get::<String>(RELAY_STORAGE_KEY).await.ok().flatten()
}

pub async fn save_relay_ip_to_storage(storage: &mut Storage, next_relay_ip: &str) -> Option<String> {
    let clean = next_relay_ip.trim();
    if clean.is_empty() {
        let _ = storage.delete(RELAY_STORAGE_KEY).await;
        return None;
    }
    let clean_owned = clean.to_string();
    let _ = storage.put(RELAY_STORAGE_KEY, &clean_owned).await;
    Some(clean_owned)
}
