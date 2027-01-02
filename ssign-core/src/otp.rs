//! TOTP code generation for the `--otp` (seed) path.
//!
//! Certum's SimplySign uses **SHA-256** (not the SHA-1 default of most TOTP
//! libraries), 6 digits, 30 s. The input may be either a full `otpauth://` URI
//! (self-describing — the algorithm/digits/period are read from it) or a bare
//! base32 secret (Certum defaults are assumed).

use anyhow::{anyhow, bail, Context, Result};
use hmac::{digest::KeyInit, Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

/// Parsed TOTP parameters.
pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    algo: Algo,
    digits: u32,
    period: u64,
}

impl Totp {
    /// Parse an `otpauth://totp/...` URI or a bare base32 secret.
    /// Certum defaults (SHA-256 / 6 / 30) are used for anything unspecified.
    pub fn parse(input: &str) -> Result<Self> {
        let mut secret_b32 = Zeroizing::new(String::new());
        let mut algo = Algo::Sha256;
        let mut digits = 6u32;
        let mut period = 30u64;

        if input.trim_start().starts_with("otpauth://") {
            let query = input.split_once('?').map(|(_, q)| q).unwrap_or("");
            for (k, v) in query.split('&').filter_map(|kv| kv.split_once('=')) {
                let v = pct_decode(v);
                match k {
                    "secret" => secret_b32 = v,
                    "algorithm" => {
                        algo = match v.to_ascii_uppercase().as_str() {
                            "SHA1" => Algo::Sha1,
                            "SHA256" => Algo::Sha256,
                            "SHA512" => Algo::Sha512,
                            other => bail!("unsupported TOTP algorithm: {other}"),
                        }
                    }
                    "digits" => digits = v.parse().context("bad digits in otpauth URI")?,
                    "period" => period = v.parse().context("bad period in otpauth URI")?,
                    _ => {}
                }
            }
            if secret_b32.is_empty() {
                bail!("otpauth URI has no secret");
            }
        } else {
            secret_b32 = Zeroizing::new(input.trim().to_string());
        }

        // Base32 alphabets sometimes carry padding/whitespace; normalize.
        let cleaned: Zeroizing<String> = Zeroizing::new(
            secret_b32
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '=')
                .collect(),
        );
        let secret =
            decode_secret(&cleaned).ok_or_else(|| anyhow!("secret is not valid base32"))?;
        if secret.is_empty() {
            bail!("empty TOTP secret");
        }
        if !(6..=8).contains(&digits) {
            bail!("unsupported TOTP digits: {digits} (expected 6 to 8)");
        }
        if period == 0 {
            bail!("TOTP period must be greater than zero");
        }
        Ok(Totp {
            secret,
            algo,
            digits,
            period,
        })
    }

    /// The current code for `unix_time` (seconds since the epoch).
    pub fn code_at(&self, unix_time: u64) -> String {
        let counter = (unix_time / self.period).to_be_bytes();
        macro_rules! mac {
            ($h:ty) => {{
                let mut m = <Hmac<$h> as KeyInit>::new_from_slice(&self.secret)
                    .expect("HMAC accepts any key length");
                m.update(&counter);
                m.finalize().into_bytes().to_vec()
            }};
        }
        let digest: Vec<u8> = match self.algo {
            Algo::Sha1 => mac!(Sha1),
            Algo::Sha256 => mac!(Sha256),
            Algo::Sha512 => mac!(Sha512),
        };
        // RFC 4226 dynamic truncation.
        let off = (digest[digest.len() - 1] & 0x0f) as usize;
        let bin = ((u32::from(digest[off]) & 0x7f) << 24)
            | (u32::from(digest[off + 1]) << 16)
            | (u32::from(digest[off + 2]) << 8)
            | u32::from(digest[off + 3]);
        let code = bin % 10u32.pow(self.digits);
        format!("{code:0width$}", width = self.digits as usize)
    }
}

/// Minimal percent-decoding for otpauth query values (e.g. `%3D` -> `=`).
fn pct_decode(s: &str) -> Zeroizing<String> {
    let bytes = s.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    Zeroizing::new(String::from_utf8_lossy(&out).into_owned())
}

/// Decode an unpadded RFC 4648 base32 secret as leniently as base32 0.5 did, so a
/// secret that worked before keeps giving the same key: a last character that
/// carries no whole byte is dropped, and non-zero trailing bits are ignored.
fn decode_secret(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    if !s.is_ascii() {
        return None;
    }
    let s = match s.len() % 8 {
        1 | 3 | 6 => &s[..s.len() - 1],
        _ => s,
    };
    let enc = base32::RFC4648_NOPAD;
    let mut buf = Zeroizing::new(vec![0u8; enc.decoded_length(s).ok()?]);
    match enc.decode_buf(s, &mut buf) {
        Ok(_) | Err(base32::Error::Noncanonical { .. }) => Some(buf),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_decoding_stays_lenient() {
        let d = |s: &str| decode_secret(s).map(|v| v.to_vec());
        assert_eq!(d("GEZDGNBVGY3TQOJQ"), Some(b"1234567890".to_vec()));
        assert_eq!(d(""), Some(Vec::new()));
        // non-zero trailing bits ("GE" is the canonical form)
        assert_eq!(d("GF"), Some(b"1".to_vec()));
        // lengths whose last character holds no whole byte
        assert_eq!(d("GEZDGNBVGY3TQOJQA"), Some(b"1234567890".to_vec()));
        assert_eq!(d("GEZ"), Some(b"1".to_vec()));
        assert_eq!(d("GEZDGN"), Some(b"123".to_vec()));
        // still refused, as before
        assert_eq!(d("gezdgnbv"), None);
        assert_eq!(d("GEZD1NBV"), None);
        assert_eq!(d("GEZDGNB\u{e9}"), None);
    }

    // RFC 6238 test vectors (seed "12345678901234567890" = base32 GEZD...).
    const SEED_SHA1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const SEED_SHA256: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";

    #[test]
    fn rfc6238_sha1() {
        let t = Totp::parse(SEED_SHA1).unwrap();
        // RFC vectors are 8-digit; recompute with digits=8 by parsing a URI.
        let t8 = Totp {
            digits: 8,
            algo: Algo::Sha1,
            ..t
        };
        assert_eq!(t8.code_at(59), "94287082");
        assert_eq!(t8.code_at(1111111109), "07081804");
    }

    #[test]
    fn rfc6238_sha256() {
        let t = Totp::parse(SEED_SHA256).unwrap();
        let t8 = Totp { digits: 8, ..t };
        assert_eq!(t8.code_at(59), "46119246");
        assert_eq!(t8.code_at(1111111109), "68084774");
    }

    #[test]
    fn parses_otpauth_uri_algorithm() {
        // digits/period/algorithm must come from the URI, not the defaults.
        let uri = "otpauth://totp/Certum:me@example.com?secret=GEZDGNBVGY3TQOJQ&issuer=Certum&algorithm=SHA1&digits=8&period=30";
        let t = Totp::parse(uri).unwrap();
        assert!(matches!(t.algo, Algo::Sha1));
        assert_eq!(t.digits, 8);
    }

    #[test]
    fn rejects_otpauth_parameters_it_cannot_honour() {
        let base = "otpauth://totp/Certum:me@example.com?secret=GEZDGNBVGY3TQOJQ";
        for bad in [
            "algorithm=MD5",
            "digits=5",
            "digits=9",
            "digits=10",
            "digits=-1",
            "period=0",
            "period=-30",
        ] {
            assert!(Totp::parse(&format!("{base}&{bad}")).is_err(), "{bad}");
        }
        for good in ["digits=6", "digits=8", "period=60", "algorithm=sha512"] {
            assert!(Totp::parse(&format!("{base}&{good}")).is_ok(), "{good}");
        }
    }
}
