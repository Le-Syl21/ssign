//! ssign — Authenticode-sign Windows binaries with a Certum SimplySign cloud cert.
//!
//! This is the command-line front end; the signing pipeline itself lives in the
//! `ssign` library crate ([`auth`], [`card`], [`sign`], [`authenticode`], …) so
//! it can be shared with the `ssign-pkcs11` module.
//!
//! # Community & support
//!
//! Questions, bugs, beta testing — join the Discord: <https://discord.gg/T37DYHmt2j>

use ssign_core::{authenticode, card, otp, session::CloudSession, timestamp};

use anyhow::{bail, Context, Result};
use clap::Parser;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

/// Authenticode-sign Windows PE binaries (exe/dll/sys) with a Certum SimplySign
/// cloud certificate — cross-platform, no GUI, no vendor stack.
#[derive(Parser, Debug)]
#[command(name = "ssign", version, about, long_about = None)]
#[command(after_long_help = USAGE_NOTES)]
#[command(after_help = "Community & support: https://discord.gg/T37DYHmt2j")]
struct Cli {
    /// PE files to sign (Authenticode: exe/dll/sys). Signed in place unless -o.
    #[arg(value_name = "FILES", required_unless_present = "list_certs")]
    files: Vec<PathBuf>,

    /// Certum account e-mail.
    #[arg(
        short = 'e',
        long,
        env = "CERTUM_EMAIL",
        hide_env_values = true,
        value_name = "EMAIL"
    )]
    email: String,

    /// TOTP **seed** (base32). ssign derives the 6-digit code itself — use this
    /// for CI / full automation. Mutually exclusive with --token.
    #[arg(
        short = 'O',
        long,
        env = "CERTUM_OTP",
        hide_env_values = true,
        value_name = "SEED"
    )]
    otp: Option<String>,

    /// A **current** 6-digit code from your authenticator app — use this for a
    /// one-off manual signing on your own machine. Mutually exclusive with --otp.
    #[arg(
        short = 'T',
        long,
        env = "CERTUM_TOKEN",
        hide_env_values = true,
        value_name = "CODE"
    )]
    token: Option<String>,

    /// Cloud card serial (`cardno`) to sign with when an account holds multiple
    /// cards. If the card has multiple certificates, the most recently issued
    /// valid code-signing certificate is selected.
    #[arg(
        long,
        env = "CERTUM_CARD",
        hide_env_values = true,
        value_name = "CARDNO"
    )]
    card: Option<String>,

    /// X.509 certificate serial number (hex) to sign with. Takes precedence over
    /// `--card` / `CERTUM_CARD` when both are set.
    #[arg(
        long,
        env = "CERTUM_CERT_SERIAL",
        hide_env_values = true,
        value_name = "HEX"
    )]
    cert_serial: Option<String>,

    /// List the cloud cards and certificates available on the account, then exit.
    #[arg(long, conflicts_with = "files")]
    list_certs: bool,

    /// Write signed files here instead of overwriting them in place.
    #[arg(short = 'o', long, value_name = "DIR")]
    output_dir: Option<PathBuf>,

    /// RFC3161 timestamp authority.
    #[arg(long, value_name = "URL", default_value = "http://time.certum.pl/")]
    timestamp_url: String,

    /// Signature description embedded in the file.
    #[arg(short = 'n', long, value_name = "TEXT")]
    name: Option<String>,

    /// Signature info URL embedded in the file.
    #[arg(short = 'u', long, value_name = "URL")]
    url: Option<String>,

    /// When signing in place, keep the original next to it as `<file>.orig`.
    #[arg(long)]
    backup: bool,

    #[arg(short, long)]
    verbose: bool,
}

/// The one-time-code source, wiped from memory when it goes out of scope.
///
/// `Zeroizing` narrows the window during which the seed sits in the process
/// image (a core dump, a swapped-out page). It cannot undo the exposure that
/// happens before `main` runs: a value passed as `--otp` is visible in
/// `/proc/<pid>/cmdline`, and one passed through `CERTUM_OTP` in
/// `/proc/<pid>/environ`. Prefer the environment variable, and prefer a
/// short-lived `--token` over the seed when signing by hand.
enum Otp {
    /// A base32 TOTP seed; the 6-digit code is derived at run time.
    Seed(Zeroizing<String>),
    /// A literal 6-digit code, valid only for its ~30 s window.
    Code(Zeroizing<String>),
}

const USAGE_NOTES: &str = "\
AUTHENTICATION (exactly one of --otp / --token):
  --otp   <SEED>   your TOTP seed; ssign computes the 6-digit code. Best for CI:
                   set it once as the CERTUM_OTP secret and every run is hands-off.
  --token <CODE>   a code you read from your authenticator right now. Best for a
                   manual, local sign when you'd rather not store the seed.

Every flag also reads an environment variable (CERTUM_EMAIL / CERTUM_OTP /
CERTUM_TOKEN / CERTUM_CARD / CERTUM_CERT_SERIAL). Prefer the env vars for
secrets — a value passed on the command line is visible in your shell history
and in the process list.

MULTIPLE CERTIFICATES:
  --list-certs         list every cloud card and certificate on the account.
  --card <CARDNO>      pick a cloud card (env: CERTUM_CARD). If it holds
                       multiple certs, the latest valid code-signing cert wins.
  --cert-serial <HEX>  pick a cert by X.509 serial in hex
                       (env: CERTUM_CERT_SERIAL). Overrides --card.

EXAMPLES
  # manual, on your own machine (paste the current code):
  ssign -e you@example.com -T 123456 app.exe

  # inspect available cards and certificates, then sign with a specific card:
  ssign -e you@example.com -T 123456 --list-certs
  ssign -e you@example.com -T 123456 --card 1000000000000001 app.exe

  # CI / automation (seed once, then unattended):
  export CERTUM_EMAIL=you@example.com CERTUM_OTP=BASE32SEED
  ssign app.exe helper.dll driver.sys

Community & support: https://discord.gg/T37DYHmt2j
";

fn main() -> Result<()> {
    let mut cli = Cli::parse();

    let otp = match (&cli.otp, &cli.token) {
        (Some(_), Some(_)) => bail!("pass only one of --otp (seed) or --token (code)"),
        (None, None) => bail!("authentication required: pass --otp <seed> or --token <code> (or set CERTUM_OTP / CERTUM_TOKEN)"),
        (Some(seed), None) => Otp::Seed(Zeroizing::new(seed.clone())),
        (None, Some(code)) => Otp::Code(Zeroizing::new(code.clone())),
    };
    // The secret now lives only inside `otp`; wipe the copies clap parsed.
    cli.otp.zeroize();
    cli.token.zeroize();

    let context = if cli.list_certs {
        "listing certificates failed"
    } else {
        "signing failed"
    };
    run(&cli, otp).context(context)
}

/// Resolve the current 6-digit code from either the seed or a literal token.
fn resolve_code(otp: &Otp) -> Result<Zeroizing<String>> {
    match otp {
        Otp::Code(code) => Ok(code.clone()),
        Otp::Seed(seed) => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .context("system clock before 1970")?
                .as_secs();
            Ok(Zeroizing::new(
                otp::Totp::parse(seed.as_str())
                    .context("invalid TOTP seed / otpauth URI in --otp / CERTUM_OTP")?
                    .code_at(now),
            ))
        }
    }
}

fn print_certificates(certs: &[card::CertInfo]) {
    if certs.is_empty() {
        println!("no certificates found");
        return;
    }
    for (idx, cert) in certs.iter().enumerate() {
        if idx > 0 {
            println!();
        }
        match &cert.card_label {
            Some(label) => println!("card: {} ({label})", cert.card_serial),
            None => println!("card: {}", cert.card_serial),
        }
        println!("  serial:    {}", cert.cert_serial_hex);
        println!("  subject:   {}", cert.subject);
        println!("  issuer:    {}", cert.issuer);
        println!(
            "  valid:     {} .. {}",
            cert.not_before_str, cert.not_after_str
        );
        println!(
            "  code-sign: {}",
            if cert.is_code_signing { "yes" } else { "no" }
        );
    }
}

fn run(cli: &Cli, otp: Otp) -> Result<()> {
    if cli.list_certs {
        let certs = CloudSession::list_certificates(&cli.email, || {
            if cli.verbose {
                eprintln!("· logging in as {}…", cli.email);
            }
            resolve_code(&otp).map_err(|e| format!("{e:#}"))
        })
        .context("listing certificates")?;
        print_certificates(&certs);
        return Ok(());
    }

    let selector = card::Selector::new(cli.card.clone(), cli.cert_serial.clone());

    // 1. authenticate (once for the whole batch), through the shared session
    //    cache. Going through `CloudSession` rather than calling `auth::login`
    //    directly is what lets `ssign-pkcs11` pick this token up: a Certum code
    //    is single-use, so a run that signs a PE here and then hands a script to
    //    osslsigncode would otherwise log in twice and replay the same code.
    let (session, reused) = CloudSession::load_or_open(&cli.email, &selector, || {
        if cli.verbose {
            eprintln!("· logging in as {}…", cli.email);
        }
        resolve_code(&otp).map_err(|e| format!("{e:#}"))
    })
    .context("login / certificate selection")?;
    if cli.verbose {
        if reused {
            eprintln!("· reusing the cached session for {}", cli.email);
        }
        eprintln!(
            "· card {} ready, certificate {} fetched",
            session.card_serial(),
            session.cert_serial_hex()
        );
    }
    let cert_der = session.certificate_der().to_vec();

    // 3. sign each file, reusing the same session.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock before 1970")?
        .as_secs();
    let signing_time = authenticode::utc_time(now);

    for file in &cli.files {
        if cli.verbose {
            eprintln!("· signing {}…", file.display());
        }
        let pe = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
        let prep =
            authenticode::prepare(&pe, cli.name.as_deref(), cli.url.as_deref(), &signing_time)
                .with_context(|| format!("preparing {}", file.display()))?;
        let signature = session
            .sign_sha256(&prep.to_be_signed)
            .with_context(|| format!("remote signing {}", file.display()))?;
        let ts = if cli.timestamp_url.is_empty() {
            None
        } else {
            Some(
                timestamp::fetch(&cli.timestamp_url, &signature)
                    .with_context(|| format!("timestamping {}", file.display()))?,
            )
        };
        let signed = authenticode::finalize(prep, &signature, &cert_der, ts.as_deref())
            .with_context(|| format!("assembling signature for {}", file.display()))?;

        let out = output_path(file, cli.output_dir.as_deref())?;
        write_signed_file(file, &out, &pe, &signed, cli.backup)
            .with_context(|| format!("writing {}", out.display()))?;
        println!("signed {}", out.display());
    }
    Ok(())
}

fn write_signed_file(
    input: &Path,
    out: &Path,
    original: &[u8],
    signed: &[u8],
    backup: bool,
) -> Result<()> {
    let signed_temp = write_synced_temp(out, "signed", signed)?;
    let mut keep_temp = false;
    let result = (|| -> Result<()> {
        match fs::metadata(out) {
            Ok(metadata) => fs::set_permissions(&signed_temp, metadata.permissions())
                .with_context(|| format!("preserving permissions for {}", out.display()))?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| format!("reading metadata for {}", out.display()))
            }
        }

        if backup && input == out {
            publish_backup(input, out, original)?;
        }

        match atomic_replace(&signed_temp, out) {
            // Windows refuses to replace a file another process holds open. Tauri's bundler keeps the
            // exe open while it runs the sign command, but lets others write to it.
            Err(err) if cfg!(windows) && err.kind() == io::ErrorKind::PermissionDenied => {
                // The in-place write is not atomic: if it fails midway the file is left truncated,
                // so the signed copy is the only complete result. Keep it and say where it is.
                if let Err(err) = overwrite_in_place(out, signed) {
                    keep_temp = true;
                    return Err(err.context(format!(
                        "the complete signed file was kept at {}",
                        signed_temp.display()
                    )));
                }
                let _ = fs::remove_file(&signed_temp);
            }
            replaced => {
                replaced.with_context(|| format!("atomically replacing {}", out.display()))?
            }
        }
        Ok(())
    })();

    if result.is_err() && !keep_temp {
        let _ = fs::remove_file(&signed_temp);
    }
    result
}

fn overwrite_in_place(out: &Path, contents: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(out)
        .with_context(|| format!("opening {} to overwrite it", out.display()))?;
    file.write_all(contents)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("overwriting {}", out.display()))
}

fn publish_backup(input: &Path, out: &Path, original: &[u8]) -> Result<()> {
    let backup_path = backup_path(input)?;
    let backup_temp = write_synced_temp(out, "backup", original)?;
    let result = fs::hard_link(&backup_temp, &backup_path)
        .with_context(|| format!("creating backup {}", backup_path.display()));
    let _ = fs::remove_file(&backup_temp);
    result
}

fn backup_path(input: &Path) -> Result<PathBuf> {
    let mut backup_name = input
        .file_name()
        .context("input has no file name")?
        .to_os_string();
    backup_name.push(".orig");
    Ok(input.with_file_name(backup_name))
}

fn write_synced_temp(out: &Path, purpose: &str, contents: &[u8]) -> Result<PathBuf> {
    let (mut temp, temp_path) = create_temp_file(out, purpose)?;
    let write_result = (|| -> io::Result<()> {
        temp.write_all(contents)?;
        temp.sync_all()
    })();
    drop(temp);

    if let Err(err) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(err).with_context(|| format!("writing temporary file {}", temp_path.display()));
    }

    Ok(temp_path)
}

fn create_temp_file(out: &Path, purpose: &str) -> Result<(File, PathBuf)> {
    const MAX_ATTEMPTS: u32 = 32;

    let directory = out
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = out.file_name().context("output has no file name")?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock before 1970")?
        .as_nanos();

    for attempt in 0..MAX_ATTEMPTS {
        let mut temp_name = file_name.to_os_string();
        temp_name.push(format!(
            ".{purpose}.{}.{}.{}.tmp",
            std::process::id(),
            nonce,
            attempt
        ));
        let temp_path = directory.join(temp_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)
        {
            Ok(file) => return Ok((file, temp_path)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("creating temporary file {}", temp_path.display()))
            }
        }
    }

    bail!(
        "could not create a unique temporary file for {}",
        out.display()
    )
}

#[cfg(windows)]
fn atomic_replace(temp: &Path, out: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

    unsafe extern "system" {
        fn MoveFileExW(
            existing_file_name: *const u16,
            new_file_name: *const u16,
            flags: u32,
        ) -> i32;
    }

    let temp_wide: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
    let out_wide: Vec<u16> = out.as_os_str().encode_wide().chain(Some(0)).collect();
    if unsafe {
        MoveFileExW(
            temp_wide.as_ptr(),
            out_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn atomic_replace(temp: &Path, out: &Path) -> io::Result<()> {
    fs::rename(temp, out)
}

/// Where a signed file is written: into `output_dir` (same file name) if given,
/// otherwise in place.
fn output_path(file: &Path, output_dir: Option<&Path>) -> Result<PathBuf> {
    match output_dir {
        None => Ok(file.to_path_buf()),
        Some(dir) => {
            std::fs::create_dir_all(dir).context("creating output dir")?;
            let name = file.file_name().context("input has no file name")?;
            Ok(dir.join(name))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overwrite_in_place_writes_through_a_handle_someone_else_holds() {
        let dir = unique_test_dir("overwrite-held");
        let out = dir.join("app.exe");
        fs::write(&out, b"unsigned and longer").unwrap();
        let held = File::open(&out).unwrap();

        overwrite_in_place(&out, b"signed").unwrap();

        drop(held);
        assert_eq!(fs::read(&out).unwrap(), b"signed");
        let _ = fs::remove_dir_all(dir);
    }

    fn unique_test_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("ssign-{label}-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn help_names_the_secret_env_vars_but_never_their_values() {
        use clap::CommandFactory;
        let vars = [
            ("CERTUM_EMAIL", "leak-email@example.invalid"),
            ("CERTUM_OTP", "LEAKSEEDJBSWY3DPEHPK3PXP"),
            ("CERTUM_TOKEN", "987654"),
            ("CERTUM_CARD", "9999888877776666"),
            ("CERTUM_CERT_SERIAL", "DEADBEEF12345678"),
        ];
        for (name, value) in vars {
            std::env::set_var(name, value);
        }
        let help = Cli::command().render_long_help().to_string();
        let short = Cli::command().render_help().to_string();
        for (name, _) in vars {
            std::env::remove_var(name);
        }
        for (name, value) in vars {
            assert!(help.contains(name), "{name} missing from --help");
            assert!(!help.contains(value), "--help printed {name}");
            assert!(!short.contains(value), "-h printed {name}");
        }
    }

    #[test]
    fn in_place_backup_is_preserved_and_never_overwritten() {
        let dir = unique_test_dir("backup");
        let input = dir.join("app.exe");
        std::fs::write(&input, b"original").unwrap();
        write_signed_file(&input, &input, b"original", b"signed", true).unwrap();
        assert_eq!(std::fs::read(&input).unwrap(), b"signed");
        assert_eq!(
            std::fs::read(dir.join("app.exe.orig")).unwrap(),
            b"original"
        );
        assert!(write_signed_file(&input, &input, b"signed", b"new", true).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn list_certs_does_not_require_files_and_conflicts_with_files() {
        let parsed = Cli::try_parse_from([
            "ssign",
            "-e",
            "user@example.com",
            "-T",
            "123456",
            "--list-certs",
        ])
        .unwrap();
        assert!(parsed.list_certs);
        assert!(parsed.files.is_empty());

        assert!(Cli::try_parse_from([
            "ssign",
            "-e",
            "user@example.com",
            "-T",
            "123456",
            "--list-certs",
            "app.exe",
        ])
        .is_err());
    }

    #[test]
    fn empty_card_and_cert_serial_flags_are_treated_as_unset() {
        let parsed = Cli::try_parse_from([
            "ssign",
            "-e",
            "user@example.com",
            "-T",
            "123456",
            "--card",
            "",
            "--cert-serial",
            "   ",
            "app.exe",
        ])
        .unwrap();
        let selector = card::Selector::new(parsed.card, parsed.cert_serial);
        assert_eq!(selector, card::Selector::default());
    }
}
