use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use nostr::nips::nip05::Nip05Address;
use nostr::prelude::{Event, Kind, Metadata, PublicKey};
use serde_json::{Value, json};
use tokio::{net::lookup_host, time::timeout};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

const RELAYS: [&str; 2] = ["wss://wot.nostr.net", "wss://relay.nostr.net"];
const SUBSCRIPTION_ID: &str = "enclava-profile";
const RELAY_TIMEOUT: Duration = Duration::from_millis(1_500);
const NIP05_TIMEOUT: Duration = Duration::from_millis(1_500);
const MAX_RELAY_MESSAGE_BYTES: usize = 64 * 1024;
const MAX_NIP05_BODY_BYTES: usize = 16 * 1024;
const MAX_NIP05_IDENTIFIER_BYTES: usize = 320;

pub async fn discover_verified_nip05(public_key: &[u8]) -> Option<String> {
    ensure_rustls_provider();
    let public_key = PublicKey::from_slice(public_key).ok()?;
    let (first, second) = tokio::join!(
        relay_profile_event(RELAYS[0], public_key),
        relay_profile_event(RELAYS[1], public_key),
    );
    let event = [first, second]
        .into_iter()
        .flatten()
        .reduce(canonical_profile_event)?;
    timeout(NIP05_TIMEOUT, verify_nip05(&event))
        .await
        .ok()
        .flatten()
}

pub fn ensure_rustls_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}

async fn relay_profile_event(relay: &str, public_key: PublicKey) -> Option<Event> {
    timeout(RELAY_TIMEOUT, query_relay(relay, public_key))
        .await
        .ok()
        .flatten()
}

async fn query_relay(relay: &str, public_key: PublicKey) -> Option<Event> {
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_RELAY_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_RELAY_MESSAGE_BYTES));
    let (mut socket, _) = connect_async_with_config(relay, Some(config), false)
        .await
        .ok()?;
    let request = json!([
        "REQ",
        SUBSCRIPTION_ID,
        { "kinds": [0], "authors": [public_key.to_hex()], "limit": 1 }
    ]);
    socket
        .send(Message::Text(request.to_string().into()))
        .await
        .ok()?;

    let mut selected = None;
    while let Some(message) = socket.next().await {
        let message = message.ok()?;
        let Ok(text) = message.to_text() else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(text) else {
            continue;
        };
        match relay_message_type(&value) {
            Some("EVENT") => {
                if let Some(event) = event_from_relay_message(&value, public_key) {
                    selected = Some(match selected {
                        Some(current) => canonical_profile_event(current, event),
                        None => event,
                    });
                }
            }
            Some("EOSE" | "CLOSED") => break,
            _ => {}
        }
    }
    selected
}

fn relay_message_type(value: &Value) -> Option<&str> {
    value.as_array()?.first()?.as_str()
}

fn event_from_relay_message(value: &Value, public_key: PublicKey) -> Option<Event> {
    let parts = value.as_array()?;
    if parts.len() != 3 || parts[1].as_str()? != SUBSCRIPTION_ID {
        return None;
    }
    let event = Event::from_json(serde_json::to_vec(&parts[2]).ok()?).ok()?;
    if event.kind != Kind::Metadata || event.pubkey != public_key || event.verify().is_err() {
        return None;
    }
    Some(event)
}

fn canonical_profile_event(left: Event, right: Event) -> Event {
    if right.created_at > left.created_at
        || (right.created_at == left.created_at && right.id < left.id)
    {
        right
    } else {
        left
    }
}

async fn verify_nip05(event: &Event) -> Option<String> {
    let metadata = Metadata::try_from(event).ok()?;
    let candidate = Nip05Candidate::parse(metadata.nip05.as_deref()?)?;
    let addresses = resolve_public_https(&candidate.domain).await?;
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(NIP05_TIMEOUT)
        .resolve_to_addrs(&candidate.domain, &addresses)
        .build()
        .ok()?;
    let response = client
        .get(candidate.address.url().to_string())
        .send()
        .await
        .ok()?;
    if response.status() != reqwest::StatusCode::OK {
        return None;
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.ok()?;
        if body.len().saturating_add(chunk.len()) > MAX_NIP05_BODY_BYTES {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    let document: Value = serde_json::from_slice(&body).ok()?;
    let expected_key = event.pubkey.to_hex();
    let mapped_key = document
        .get("names")?
        .get(candidate.address.name())?
        .as_str()?;
    if mapped_key != expected_key {
        return None;
    }
    Some(candidate.display_name)
}

struct Nip05Candidate {
    address: Nip05Address,
    domain: String,
    display_name: String,
}

impl Nip05Candidate {
    fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        if value.is_empty()
            || value.len() > MAX_NIP05_IDENTIFIER_BYTES
            || value.matches('@').count() != 1
        {
            return None;
        }
        let (name, domain) = value.split_once('@')?;
        if name.is_empty()
            || name.len() > 64
            || !name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_.".contains(&byte)
            })
        {
            return None;
        }
        let domain = domain.to_ascii_lowercase();
        if !is_public_dns_name(&domain) {
            return None;
        }
        let address = Nip05Address::parse(&format!("{name}@{domain}")).ok()?;
        let display_name = if name == "_" {
            domain.clone()
        } else {
            format!("{name}@{domain}")
        };
        Some(Self {
            address,
            domain,
            display_name,
        })
    }
}

fn is_public_dns_name(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || !host.contains('.')
        || host.ends_with('.')
        || host.parse::<IpAddr>().is_ok()
    {
        return false;
    }
    let reserved = [
        ".internal",
        ".local",
        ".localhost",
        ".svc",
        ".test",
        ".example",
        ".invalid",
    ];
    if host == "localhost"
        || reserved.iter().any(|suffix| host.ends_with(suffix))
        || host.contains(".svc.")
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

pub async fn resolve_public_https(host: &str) -> Option<Vec<SocketAddr>> {
    let addresses = lookup_host((host, 443))
        .await
        .ok()?
        .collect::<BTreeSet<_>>();
    if addresses.is_empty() || addresses.iter().any(|address| !is_public_ip(address.ip())) {
        return None;
    }
    Some(addresses.into_iter().collect())
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_ipv4(ip),
        IpAddr::V6(ip) => is_public_ipv6(ip),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(
        (a, b, c),
        (0, _, _)
            | (10, _, _)
            | (100, 64..=127, _)
            | (127, _, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0)
            | (192, 0, 2)
            | (192, 168, _)
            | (198, 18..=19, _)
            | (198, 51, 100)
            | (203, 0, 113)
            | (224..=255, _, _)
    )
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(ipv4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(ipv4);
    }
    let segments = ip.segments();
    (segments[0] & 0xe000) == 0x2000
        && !(ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_multicast()
            || ip.is_unique_local()
            || ip.is_unicast_link_local()
            || (segments[0] == 0x2001 && segments[1] == 0x0db8)
            || segments[0] == 0x2002)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Timestamp};

    fn metadata_event(keys: &Keys, nip05: &str, created_at: u64) -> Event {
        let metadata = Metadata::new().nip05(nip05);
        EventBuilder::new(Kind::Metadata, metadata.as_json())
            .custom_created_at(Timestamp::from_secs(created_at))
            .finalize(keys)
            .unwrap()
    }

    #[test]
    fn relay_message_requires_the_requested_key_and_valid_signature() {
        let keys = Keys::generate();
        let event = metadata_event(&keys, "alice@example.org", 10);
        let envelope = json!(["EVENT", SUBSCRIPTION_ID, event]);
        assert!(event_from_relay_message(&envelope, keys.public_key()).is_some());
        assert!(event_from_relay_message(&envelope, Keys::generate().public_key()).is_none());

        let mut tampered = envelope;
        tampered[2]["content"] = json!(r#"{"nip05":"mallory@example.org"}"#);
        assert!(event_from_relay_message(&tampered, keys.public_key()).is_none());
    }

    #[test]
    fn latest_replaceable_event_uses_lowest_id_for_timestamp_ties() {
        let keys = Keys::generate();
        let first = metadata_event(&keys, "alice@example.org", 10);
        let second = metadata_event(&keys, "alice@example.net", 10);
        let expected = std::cmp::min(first.id, second.id);
        assert_eq!(canonical_profile_event(first, second).id, expected);
    }

    #[test]
    fn nip05_candidates_are_canonical_and_safe() {
        assert_eq!(
            Nip05Candidate::parse("_@cash.app").unwrap().display_name,
            "cash.app"
        );
        assert!(Nip05Candidate::parse("alice@example.org").is_some());
        assert_eq!(
            Nip05Candidate::parse("alice@EXAMPLE.org")
                .unwrap()
                .display_name,
            "alice@example.org"
        );
        for invalid in [
            "Alice@example.org",
            "alice@localhost",
            "alice@service.svc.cluster.local",
            "alice@127.0.0.1",
            "alice@example.org@evil.test",
        ] {
            assert!(Nip05Candidate::parse(invalid).is_none(), "{invalid}");
        }
    }

    #[test]
    fn private_and_reserved_addresses_are_rejected() {
        for private in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.168.0.1",
            "198.18.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
            "fec0::1",
            "64:ff9b::a00:1",
            "2001:db8::1",
            "2002:a00:1::",
        ] {
            assert!(!is_public_ip(private.parse().unwrap()), "{private}");
        }
        assert!(is_public_ip("1.1.1.1".parse().unwrap()));
        assert!(is_public_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[tokio::test]
    #[ignore = "requires live wot.nostr.net, relay.nostr.net, DNS, and NIP-05 HTTPS"]
    async fn discovers_live_verified_nip05() {
        let public_key =
            hex::decode("c7617e84337c611c7d5f941b35b1ec51f2ae6e9f41aac9616092d510e1c295e0")
                .unwrap();
        assert_eq!(
            discover_verified_nip05(&public_key).await.as_deref(),
            Some("cash.app")
        );
    }
}
