//! Step 2 — materialize the cloud "card": list cards (→ serial) and fetch the
//! signing certificate (PEM), each as an async SCS task with a bearer token.

use crate::authenticode::pem_to_der;
use crate::client::{multipart_parts, run_task, API_BASE};
use anyhow::{bail, Context, Result};
use der::oid::{AssociatedOid, ObjectIdentifier};
use der::Decode;
use reqwest::blocking::Client;
use reqwest::header::CONTENT_TYPE;
use std::time::{SystemTime, UNIX_EPOCH};
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage};
use x509_cert::Certificate;

const OID_CODE_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3");

/// The signing card plus its certificate.
#[derive(Debug, Clone)]
pub struct Card {
    /// Card serial (`cardno`), used in the per-card URLs.
    pub serial: String,
    /// The signing certificate exactly as the endpoint returned it (PEM) — this
    /// is what the sign request expects back; the PKCS#7 decodes it to DER.
    pub certificate_pem: Vec<u8>,
}

/// Optional filter for choosing a card or certificate on accounts that hold
/// more than one.
///
/// `cert_serial` takes precedence over `card` when both are set. When only
/// `card` is set and that card holds multiple certificates (for example during
/// a renewal overlap), the most recently issued valid code-signing certificate
/// (`notBefore` latest) is chosen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selector {
    /// Certum cloud card serial (`cardno`).
    pub card: Option<String>,
    /// X.509 certificate serial number in hexadecimal (colons, spaces, `0x`
    /// prefix and leading zero bytes are tolerated).
    pub cert_serial: Option<String>,
}

impl Selector {
    /// Build a selector, treating empty or whitespace-only values as unset.
    pub fn new(card: Option<String>, cert_serial: Option<String>) -> Self {
        Self {
            card: normalize_opt(card),
            cert_serial: normalize_opt(cert_serial),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.card.is_none() && self.cert_serial.is_none()
    }

    /// Parse `cert_serial` into canonical unsigned big-endian bytes (leading
    /// `0x00` bytes stripped), if configured.
    pub fn parsed_cert_serial(&self) -> Result<Option<Vec<u8>>> {
        self.cert_serial
            .as_deref()
            .map(normalize_cert_serial)
            .transpose()
    }
}

/// Metadata for one cloud card entry returned by `POST /card/v1/cards/tasks`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CardSummary {
    serial: String,
    label: Option<String>,
}

/// Inspectable metadata for a certificate available on the Certum account.
#[derive(Debug, Clone)]
pub struct CertInfo {
    /// Cloud card serial (`cardno`).
    pub card_serial: String,
    /// Cloud card label (e.g. `"Code Signing"`), if reported by Certum.
    pub card_label: Option<String>,
    /// Canonical X.509 certificate serial number (uppercase hex).
    pub cert_serial_hex: String,
    /// Canonical X.509 certificate serial bytes (leading zeros stripped).
    pub cert_serial_bytes: Vec<u8>,
    /// RFC 4514 certificate subject DN.
    pub subject: String,
    /// RFC 4514 certificate issuer DN.
    pub issuer: String,
    /// Certificate `notBefore` as Unix seconds.
    pub not_before: u64,
    /// Certificate `notAfter` as Unix seconds.
    pub not_after: u64,
    /// Human-readable UTC `notBefore` timestamp.
    pub not_before_str: String,
    /// Human-readable UTC `notAfter` timestamp.
    pub not_after_str: String,
    /// Whether the Extended Key Usage extension includes `id-kp-codeSigning`.
    pub is_code_signing: bool,
    /// Whether Basic Constraints marks this as a CA certificate (an
    /// intermediate returned alongside the leaf), never a signing candidate.
    pub is_ca: bool,
    /// Original PEM bytes returned by Certum (sent back verbatim when signing).
    pub certificate_pem: Vec<u8>,
}

impl CertInfo {
    fn into_card(self) -> Card {
        Card {
            serial: self.card_serial,
            certificate_pem: self.certificate_pem,
        }
    }

    fn is_valid_at(&self, now: u64) -> bool {
        self.not_before <= now && now < self.not_after
    }
}

fn normalize_opt(value: Option<String>) -> Option<String> {
    value
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Strip leading zero bytes while preserving a single `0x00` for zero itself.
pub(crate) fn canonical_serial_bytes(bytes: &[u8]) -> Vec<u8> {
    let trimmed = bytes
        .iter()
        .position(|&b| b != 0)
        .map(|idx| &bytes[idx..])
        .unwrap_or(&[0]);
    trimmed.to_vec()
}

/// Parse a user-supplied hexadecimal X.509 certificate serial number into
/// canonical big-endian bytes.
pub fn normalize_cert_serial(input: &str) -> Result<Vec<u8>> {
    let stripped = input.trim();
    let stripped = stripped
        .strip_prefix("0x")
        .or_else(|| stripped.strip_prefix("0X"))
        .unwrap_or(stripped);
    let cleaned: String = stripped
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    if cleaned.is_empty() || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid certificate serial {input:?}: expected hexadecimal characters");
    }
    let even = if cleaned.len() % 2 == 1 {
        format!("0{cleaned}")
    } else {
        cleaned
    };
    let bytes = hex::decode(even).context("decoding hexadecimal certificate serial")?;
    Ok(canonical_serial_bytes(&bytes))
}

/// Format canonical X.509 serial bytes as uppercase hex.
pub(crate) fn format_serial_hex(bytes: &[u8]) -> String {
    hex::encode_upper(canonical_serial_bytes(bytes))
}

/// Fetch the (first) code-signing card and its certificate.
pub fn fetch(client: &Client, token: &str) -> Result<Card> {
    fetch_selected(client, token, &Selector::default())
}

/// Fetch the card and certificate matching `selector`.
///
/// - When `selector.cert_serial` is set, it takes precedence over `selector.card`.
/// - When only `selector.card` is set (or neither is set), if the chosen card
///   holds multiple certificates, the most recently issued (`notBefore` latest)
///   currently valid code-signing certificate is selected.
pub fn fetch_selected(client: &Client, token: &str, selector: &Selector) -> Result<Card> {
    selector.parsed_cert_serial()?;
    let cards = list_cards(client, token)?;
    let now = now_unix();
    fetch_selected_with(&cards, selector, now, |card| {
        fetch_card_certificates(client, token, card)
    })
}

fn fetch_selected_with<F>(
    cards: &[CardSummary],
    selector: &Selector,
    now: u64,
    mut fetch_certs: F,
) -> Result<Card>
where
    F: FnMut(&CardSummary) -> Result<Vec<CertInfo>>,
{
    if let Some(want_serial) = selector.parsed_cert_serial()? {
        // If `card` was also provided, probe it first so a match on that card
        // avoids fetching certificates for unrelated cards.
        let ordered = order_cards_with_hint(cards, selector.card.as_deref());
        let mut all_certs = Vec::new();
        for card in ordered {
            let certs = fetch_certs(&card)?;
            let mut matched: Vec<CertInfo> = certs
                .iter()
                .filter(|c| c.cert_serial_bytes == want_serial)
                .cloned()
                .collect();
            if matched.len() == 1 {
                return Ok(matched.remove(0).into_card());
            }
            if matched.len() > 1 {
                return Ok(select_latest_certificate(matched, now)?.into_card());
            }
            all_certs.extend(certs);
        }
        bail!(
            "no certificate matching serial {} was found; available certificates:\n{}",
            format_serial_hex(&want_serial),
            format_cert_list(&all_certs)
        );
    }

    let target = match selector.card.as_deref() {
        Some(want_card) => cards
            .iter()
            .find(|c| c.serial == want_card)
            .with_context(|| {
                format!(
                    "card {want_card} not found; available cards: {}",
                    format_card_list(cards)
                )
            })?,
        None => cards.first().context("no card returned by Certum")?,
    };

    let certs = fetch_certs(target)?;
    Ok(select_latest_certificate(certs, now)?.into_card())
}

/// Select the default signing card from an already-fetched list of certificates
/// (first card's most recently issued valid code-signing certificate).
pub(crate) fn select_default_card(certs: &[CertInfo]) -> Option<Card> {
    let first_card = certs.first()?.card_serial.as_str();
    let on_first: Vec<CertInfo> = certs
        .iter()
        .filter(|c| c.card_serial == first_card)
        .cloned()
        .collect();
    select_latest_certificate(on_first, now_unix())
        .ok()
        .map(CertInfo::into_card)
}

/// List every certificate across every cloud card on the account.
pub fn list_certificates(client: &Client, token: &str) -> Result<Vec<CertInfo>> {
    let cards = list_cards(client, token)?;
    let mut out = Vec::new();
    for card in &cards {
        out.extend(fetch_card_certificates(client, token, card)?);
    }
    Ok(out)
}

fn list_cards(client: &Client, token: &str) -> Result<Vec<CardSummary>> {
    let resp = run_task(
        client,
        token,
        client
            .post(format!("{API_BASE}/card/v1/cards/tasks"))
            .bearer_auth(token)
            .header(CONTENT_TYPE, "application/json"),
    )
    .context("listing cards")?
    .1;
    parse_card_list(&resp)
}

fn parse_card_list(resp: &[u8]) -> Result<Vec<CardSummary>> {
    let text = String::from_utf8_lossy(resp).to_string();
    let value: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("card list was not JSON: {text}"))?;
    let arr = value.as_array().with_context(|| {
        let snippet: String = text.chars().take(400).collect();
        format!("card list was not a JSON array; response was: {snippet}")
    })?;
    let mut cards = Vec::new();
    for item in arr {
        if let Some(serial) = item
            .get("cardno")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let label = item
                .get("label")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            cards.push(CardSummary {
                serial: serial.to_string(),
                label,
            });
        }
    }
    if cards.is_empty() {
        let snippet: String = text.chars().take(400).collect();
        bail!("no card / cardno in the card list; response was: {snippet}");
    }
    Ok(cards)
}

fn fetch_card_certificates(
    client: &Client,
    token: &str,
    card: &CardSummary,
) -> Result<Vec<CertInfo>> {
    let resp = run_task(
        client,
        token,
        client
            .post(format!(
                "{API_BASE}/card/v1/cards/{}/certificates/tasks",
                card.serial
            ))
            .bearer_auth(token)
            .header(CONTENT_TYPE, "application/json"),
    )
    .with_context(|| format!("fetching certificates for card {}", card.serial))?
    .1;
    let parts = multipart_parts(&resp, "certificate")
        .with_context(|| format!("extracting certificates for card {}", card.serial))?;
    let pems = extract_pem_certificates(&parts);
    if pems.is_empty() {
        bail!("card {} returned no certificates", card.serial);
    }
    pems.into_iter()
        .map(|pem| parse_cert_info(card, pem))
        .collect()
}

/// Split one or more `certificate` multipart payloads into individual PEM
/// certificates while preserving each certificate's exact PEM bytes.
fn extract_pem_certificates(parts: &[Vec<u8>]) -> Vec<Vec<u8>> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";

    let mut out = Vec::new();
    for part in parts {
        if part.is_empty() {
            continue;
        }
        let mut cursor = 0;
        let mut found_pem = false;
        while let Some(rel_start) = find_subslice(&part[cursor..], BEGIN) {
            let start = cursor + rel_start;
            let search_end = start + BEGIN.len();
            let Some(rel_end) = find_subslice(&part[search_end..], END) else {
                break;
            };
            let mut end = search_end + rel_end + END.len();
            if part.get(end..end + 2) == Some(b"\r\n") {
                end += 2;
            } else if part.get(end) == Some(&b'\n') {
                end += 1;
            }
            out.push(part[start..end].to_vec());
            cursor = end;
            found_pem = true;
        }
        if !found_pem {
            out.push(part.clone());
        }
    }
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_cert_info(card: &CardSummary, certificate_pem: Vec<u8>) -> Result<CertInfo> {
    let cert_der = pem_to_der(&certificate_pem).context("decoding certificate PEM")?;
    let cert = Certificate::from_der(&cert_der).context("parsing X.509 certificate")?;
    let tbs = cert.tbs_certificate();
    let serial_bytes = canonical_serial_bytes(tbs.serial_number().as_bytes());
    let validity = tbs.validity();
    let is_code_signing = tbs.extensions().is_some_and(|exts| {
        exts.iter().any(|ext| {
            ext.extn_id == ExtendedKeyUsage::OID
                && ExtendedKeyUsage::from_der(ext.extn_value.as_bytes())
                    .is_ok_and(|eku| eku.0.contains(&OID_CODE_SIGNING))
        })
    });
    let is_ca = tbs.extensions().is_some_and(|exts| {
        exts.iter().any(|ext| {
            ext.extn_id == BasicConstraints::OID
                && BasicConstraints::from_der(ext.extn_value.as_bytes()).is_ok_and(|bc| bc.ca)
        })
    });
    Ok(CertInfo {
        card_serial: card.serial.clone(),
        card_label: card.label.clone(),
        cert_serial_hex: format_serial_hex(&serial_bytes),
        cert_serial_bytes: serial_bytes,
        subject: tbs.subject().to_string(),
        issuer: tbs.issuer().to_string(),
        not_before: validity.not_before.to_unix_duration().as_secs(),
        not_after: validity.not_after.to_unix_duration().as_secs(),
        not_before_str: validity.not_before.to_string(),
        not_after_str: validity.not_after.to_string(),
        is_code_signing,
        is_ca,
        certificate_pem,
    })
}

fn order_cards_with_hint(cards: &[CardSummary], hint: Option<&str>) -> Vec<CardSummary> {
    let mut ordered = Vec::with_capacity(cards.len());
    if let Some(hint) = hint {
        if let Some(card) = cards.iter().find(|c| c.serial == hint) {
            ordered.push(card.clone());
        }
    }
    for card in cards {
        if ordered
            .first()
            .is_none_or(|first| first.serial != card.serial)
        {
            ordered.push(card.clone());
        }
    }
    ordered
}

/// Choose one certificate from a card: prefer end-entity certificates over CA
/// ones (Certum may return the intermediate too), then currently valid ones,
/// then code-signing EKU, then the latest issuance time (`notBefore`), breaking
/// ties by later `notAfter`.
fn select_latest_certificate(mut certs: Vec<CertInfo>, now: u64) -> Result<CertInfo> {
    if certs.is_empty() {
        bail!("no certificates available on card");
    }
    certs.sort_by(|a, b| {
        (
            !a.is_ca,
            a.is_valid_at(now),
            a.is_code_signing,
            a.not_before,
            a.not_after,
            &a.cert_serial_bytes,
        )
            .cmp(&(
                !b.is_ca,
                b.is_valid_at(now),
                b.is_code_signing,
                b.not_before,
                b.not_after,
                &b.cert_serial_bytes,
            ))
    });
    Ok(certs.pop().expect("non-empty certificate list"))
}

fn format_card_list(cards: &[CardSummary]) -> String {
    cards
        .iter()
        .map(|c| match &c.label {
            Some(label) => format!("{} ({label})", c.serial),
            None => c.serial.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_cert_list(certs: &[CertInfo]) -> String {
    if certs.is_empty() {
        return "  (none)".into();
    }
    certs
        .iter()
        .map(|c| {
            format!(
                "  card={} serial={} valid={}..{} subject={}",
                c.card_serial, c.cert_serial_hex, c.not_before_str, c.not_after_str, c.subject
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert_entry(
        card: &str,
        serial_hex: &str,
        not_before: u64,
        not_after: u64,
        is_code_signing: bool,
    ) -> CertInfo {
        let serial_bytes = normalize_cert_serial(serial_hex).unwrap();
        CertInfo {
            card_serial: card.into(),
            card_label: Some("Code Signing".into()),
            cert_serial_hex: format_serial_hex(&serial_bytes),
            cert_serial_bytes: serial_bytes,
            subject: format!("CN={card}-{serial_hex}"),
            issuer: "CN=Certum Code Signing 2021 CA".into(),
            not_before,
            not_after,
            not_before_str: format!("{not_before}"),
            not_after_str: format!("{not_after}"),
            is_code_signing,
            is_ca: false,
            certificate_pem: format!("PEM-{card}-{serial_hex}").into_bytes(),
        }
    }

    fn card_summary(serial: &str) -> CardSummary {
        CardSummary {
            serial: serial.into(),
            label: Some("Code Signing".into()),
        }
    }

    fn run_select(
        cards: &[CardSummary],
        entries: &[CertInfo],
        selector: &Selector,
        now: u64,
    ) -> Result<(Card, Vec<String>)> {
        let mut fetched = Vec::new();
        let card = fetch_selected_with(cards, selector, now, |card| {
            fetched.push(card.serial.clone());
            Ok(entries
                .iter()
                .filter(|c| c.card_serial == card.serial)
                .cloned()
                .collect())
        })?;
        Ok((card, fetched))
    }

    #[test]
    fn normalizes_hex_serial_formats() {
        assert_eq!(
            normalize_cert_serial("0x00:04:ab:CD").unwrap(),
            vec![0x04, 0xab, 0xcd]
        );
        assert_eq!(
            normalize_cert_serial("4ABCD").unwrap(),
            vec![0x04, 0xab, 0xcd]
        );
        assert_eq!(normalize_cert_serial("00:00").unwrap(), vec![0x00]);
        assert!(normalize_cert_serial("").is_err());
        assert!(normalize_cert_serial("not-hex").is_err());
    }

    #[test]
    fn parses_multiple_cards_from_json() {
        let raw = br#"[
            {"cardno":"1000000000000001","label":"Code Signing","profile":"C"},
            {"cardno":"2000000000000002","label":"Code Signing","profile":"C"}
        ]"#;
        let cards = parse_card_list(raw).unwrap();
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0].serial, "1000000000000001");
        assert_eq!(cards[1].serial, "2000000000000002");
    }

    #[test]
    fn extracts_multiple_pem_blocks_across_and_within_parts() {
        let pem_a = b"-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n";
        let pem_b = b"-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n";
        let pem_c = b"-----BEGIN CERTIFICATE-----\nCCC\n-----END CERTIFICATE-----";
        let combined = [pem_a.as_slice(), b"\n", pem_b.as_slice()].concat();
        let parts = vec![combined, pem_c.to_vec()];
        let extracted = extract_pem_certificates(&parts);
        assert_eq!(
            extracted,
            vec![pem_a.to_vec(), pem_b.to_vec(), pem_c.to_vec()]
        );
    }

    #[test]
    fn cert_serial_takes_precedence_over_card() {
        let cards = vec![card_summary("card-1"), card_summary("card-2")];
        let entries = vec![
            cert_entry("card-1", "11AA", 100, 500, true),
            cert_entry("card-2", "22BB", 200, 600, true),
        ];
        let selector = Selector::new(Some("card-1".into()), Some("22:bb".into()));
        let (chosen, fetched) = run_select(&cards, &entries, &selector, 300).unwrap();
        assert_eq!(chosen.serial, "card-2");
        assert_eq!(chosen.certificate_pem, b"PEM-card-2-22BB");
        assert_eq!(fetched, vec!["card-1", "card-2"]);
    }

    #[test]
    fn cert_serial_probes_hinted_card_first_and_stops_on_match() {
        let cards = vec![card_summary("card-1"), card_summary("card-2")];
        let entries = vec![
            cert_entry("card-1", "11AA", 100, 500, true),
            cert_entry("card-2", "22BB", 200, 600, true),
        ];
        let selector = Selector::new(Some("card-2".into()), Some("22BB".into()));
        let (chosen, fetched) = run_select(&cards, &entries, &selector, 300).unwrap();
        assert_eq!(chosen.serial, "card-2");
        assert_eq!(fetched, vec!["card-2"]);
    }

    #[test]
    fn card_selection_picks_latest_issued_valid_code_signing_cert() {
        let now = 2_000;
        let cards = vec![card_summary("card-1"), card_summary("card-2")];
        let entries = vec![
            cert_entry("card-1", "01", 1_000, 3_000, true), // older valid
            cert_entry("card-1", "02", 1_500, 4_000, true), // newer valid (expected)
            cert_entry("card-1", "03", 1_800, 5_000, false), // newer but not code signing
            cert_entry("card-1", "04", 2_500, 6_000, true), // future not yet valid
            cert_entry("card-2", "05", 1_900, 5_000, true), // different card
        ];
        let selector = Selector::new(Some("card-1".into()), None);
        let (chosen, fetched) = run_select(&cards, &entries, &selector, now).unwrap();
        assert_eq!(chosen.serial, "card-1");
        assert_eq!(chosen.certificate_pem, b"PEM-card-1-02");
        assert_eq!(fetched, vec!["card-1"]);
    }

    #[test]
    fn card_selection_never_picks_an_intermediate_ca() {
        let now = 2_000;
        let cards = vec![card_summary("card-1")];
        let mut ca = cert_entry("card-1", "CA", 100, 9_000, true);
        ca.is_ca = true;
        // The leaf has expired, the intermediate is still valid: keep the leaf.
        let entries = vec![cert_entry("card-1", "01", 100, 1_500, true), ca];
        let (chosen, _) = run_select(&cards, &entries, &Selector::default(), now).unwrap();
        assert_eq!(chosen.certificate_pem, b"PEM-card-1-01");
    }

    #[test]
    fn unknown_card_or_serial_fails_closed() {
        let cards = vec![card_summary("card-1")];
        let entries = vec![cert_entry("card-1", "11AA", 100, 500, true)];
        let bad_card = Selector::new(Some("card-999".into()), None);
        assert!(run_select(&cards, &entries, &bad_card, 200).is_err());
        let bad_serial = Selector::new(Some("card-1".into()), Some("DEAD".into()));
        assert!(run_select(&cards, &entries, &bad_serial, 200).is_err());
    }

    #[test]
    fn default_selector_keeps_first_card_and_picks_latest_issued_cert() {
        let cards = vec![card_summary("card-1"), card_summary("card-2")];
        let entries = vec![
            cert_entry("card-1", "01", 100, 500, true),
            cert_entry("card-1", "02", 200, 600, true),
            cert_entry("card-2", "03", 300, 700, true),
        ];
        let (chosen, fetched) = run_select(&cards, &entries, &Selector::default(), 250).unwrap();
        assert_eq!(chosen.serial, "card-1");
        assert_eq!(chosen.certificate_pem, b"PEM-card-1-02");
        assert_eq!(fetched, vec!["card-1"]);
    }

    #[test]
    fn parses_real_fixture_certificate_metadata() {
        let der = include_bytes!("../tests/fixtures/selftest_cert.der");
        let card = CardSummary {
            serial: "1234567890".into(),
            label: Some("Code Signing".into()),
        };
        let info = parse_cert_info(&card, der.to_vec()).unwrap();
        assert_eq!(
            info.cert_serial_hex,
            "2A0B797C52F419FF37C56C48E5B001C7FCD602DD"
        );
        assert!(info.subject.contains("ssign selftest"));
        // The fixture is a self-signed CA (Basic Constraints CA:TRUE).
        assert!(info.is_ca);
        assert!(info.not_before < info.not_after);
    }
}
