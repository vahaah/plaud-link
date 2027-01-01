use anyhow::{anyhow, Result};
use clap::{CommandFactory, Parser, Subcommand};
use plaud_cli::ble::BtleTransport;
use plaud_cli::tui::{self, DEFAULT_OUT_DIR};
use plaud_cli::{
    bootstrap_keys, delete_with_protocol, depair, list_with_protocol, normalize_user_token,
    pair_with_protocol, parse_protocol_override, probe_note, provision, pull_with_protocol,
    resolve_api_base, scan_all_lines, scan_lines, status_with_protocol, OsKeychain, UreqClient,
};
use plaud_core::credentials::SecretBytes;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "plaud-cli",
    about = "Independent Plaud recorder interoperability CLI"
)]
struct Cli {
    /// Trace BLE packet headers on stderr. Prints at most two write bytes and four notify bytes.
    #[arg(long, global = true)]
    debug: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    Scan {
        /// Print a redacted diagnostic line for every discovered peripheral.
        #[arg(long)]
        all: bool,
    },
    Probe,
    Pair {
        #[arg(long)]
        device: String,
        /// Override advertisement protocol selection: v10 or v20.
        #[arg(long)]
        protocol: Option<String>,
    },
    Provision {
        #[arg(long)]
        device: String,
        /// Path to sn-sign bytes or hex. Use `-` for stdin. Never pass the secret itself.
        #[arg(long)]
        sn_sign_file: PathBuf,
        /// Path to a PKCS#1 or PKCS#8 RSA private key PEM. Use `-` for stdin.
        #[arg(long)]
        private_key_file: PathBuf,
    },
    /// Fetch ProtocolV20 keys from the owner's account and store them in the OS keychain.
    BootstrapKeys {
        #[arg(long)]
        device: String,
        /// Path to the `pld_ut` user token. Use `-` or omit to read stdin. Never pass the token itself.
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Account API origin. Must be `https://*.plaud.ai`.
        /// When omitted, the JWT `region` claim selects the regional host.
        #[arg(long)]
        api_base: Option<String>,
    },
    Status {
        #[arg(long)]
        device: String,
        #[arg(long)]
        protocol: Option<String>,
    },
    List {
        #[arg(long)]
        device: String,
        #[arg(long)]
        protocol: Option<String>,
    },
    Pull {
        #[arg(long)]
        device: String,
        #[arg(long)]
        session: u32,
        /// Listed recording size. When omitted, `pull` reads it from the device list.
        #[arg(long)]
        size: Option<u32>,
        /// Output Ogg path. Defaults to `./<session>.ogg`.
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        protocol: Option<String>,
    },
    Delete {
        #[arg(long)]
        device: String,
        #[arg(long)]
        session: u32,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        ogg: Option<PathBuf>,
        #[arg(long)]
        protocol: Option<String>,
    },
    Depair {
        #[arg(long)]
        device: String,
        #[arg(long)]
        yes: bool,
    },
    /// Interactive terminal UI. Keeps one BLE session open while active.
    Tui {
        /// Connect directly to this device id from `scan`. Omit to pick from a scan.
        #[arg(long)]
        device: Option<String>,
        /// Directory for pulled `<session>.ogg` files. Created on demand when pulling.
        #[arg(long, default_value = DEFAULT_OUT_DIR)]
        out: PathBuf,
    },
}

fn read_secret_file(path: &Path) -> Result<Vec<u8>> {
    if path.as_os_str() == "-" {
        let mut buf = Vec::new();
        std::io::stdin().read_to_end(&mut buf)?;
        Ok(buf)
    } else {
        Ok(std::fs::read(path)?)
    }
}

fn read_user_token(path: Option<&Path>) -> Result<SecretBytes> {
    let bytes = match path {
        None => {
            let mut buf = Vec::new();
            std::io::stdin().read_to_end(&mut buf)?;
            buf
        }
        Some(p) => read_secret_file(p)?,
    };
    let text = String::from_utf8(bytes).map_err(|_| anyhow!("missing user token"))?;
    normalize_user_token(&text)
}

fn interactive_tty() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        None => {
            if interactive_tty() {
                tui::run(None, PathBuf::from(DEFAULT_OUT_DIR), cli.debug)
            } else {
                let mut cmd = Cli::command();
                cmd.print_help()?;
                println!();
                std::process::exit(2);
            }
        }
        Some(Commands::Tui { device, out }) => tui::run(device, out, cli.debug),
        Some(command) => run_script_command(cli.debug, command),
    }
}

fn run_script_command(debug: bool, command: Commands) -> Result<()> {
    let mut transport = BtleTransport::with_debug(debug)?;
    let mut store = OsKeychain;
    match command {
        Commands::Scan { all } => {
            let lines = if all {
                scan_all_lines(&mut transport)?
            } else {
                scan_lines(&mut transport)?
            };
            for line in lines {
                println!("{line}");
            }
        }
        Commands::Probe => println!("{}", probe_note(&mut transport)?),
        Commands::Pair { device, protocol } => {
            let token = SecretBytes::new(uuid::Uuid::new_v4().simple().to_string().into_bytes());
            let kind = parse_protocol_override(protocol.as_deref())?;
            println!(
                "{}",
                pair_with_protocol(&mut transport, &mut store, &device, token, kind)?
            );
        }
        Commands::Provision {
            device,
            sn_sign_file,
            private_key_file,
        } => {
            let sn = read_secret_file(&sn_sign_file)?;
            let pem = read_secret_file(&private_key_file)?;
            println!("{}", provision(&mut store, &device, &sn, &pem)?);
        }
        Commands::BootstrapKeys {
            device,
            token_file,
            api_base,
        } => {
            let token = read_user_token(token_file.as_deref())?;
            let api_base = resolve_api_base(&token, api_base.as_deref())?;
            let mut http = UreqClient::new()?;
            println!(
                "{}",
                bootstrap_keys(
                    &mut transport,
                    &mut store,
                    &mut http,
                    &device,
                    &token,
                    &api_base
                )?
            );
        }
        Commands::Status { device, protocol } => {
            let kind = parse_protocol_override(protocol.as_deref())?;
            println!(
                "{}",
                status_with_protocol(&mut transport, &store, &device, kind)?
            );
        }
        Commands::List { device, protocol } => {
            let kind = parse_protocol_override(protocol.as_deref())?;
            print!(
                "{}",
                list_with_protocol(&mut transport, &store, &device, kind)?
            );
        }
        Commands::Pull {
            device,
            session,
            size,
            out,
            protocol,
        } => {
            let kind = parse_protocol_override(protocol.as_deref())?;
            let out = out.unwrap_or_else(|| PathBuf::from(format!("./{session}.ogg")));
            println!(
                "{}",
                pull_with_protocol(&mut transport, &store, &device, session, size, &out, kind)?
            );
        }
        Commands::Delete {
            device,
            session,
            yes,
            ogg,
            protocol,
        } => {
            let bytes = match ogg.as_ref() {
                Some(p) => Some(std::fs::read(p)?),
                None => None,
            };
            let receipt = ogg.as_ref().map(|p| {
                let mut r = p.as_os_str().to_os_string();
                r.push(".receipt");
                PathBuf::from(r)
            });
            let kind = parse_protocol_override(protocol.as_deref())?;
            println!(
                "{}",
                delete_with_protocol(
                    &mut transport,
                    &store,
                    &device,
                    session,
                    yes,
                    bytes.as_deref(),
                    receipt.as_deref(),
                    kind
                )?
            );
        }
        Commands::Depair { device, yes } => {
            println!("{}", depair(&mut transport, &store, &device, yes)?);
        }
        Commands::Tui { .. } => unreachable!("tui is handled before the BLE script path"),
    }
    Ok(())
}
