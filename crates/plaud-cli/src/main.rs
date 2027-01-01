use anyhow::Result;
use clap::{Parser, Subcommand};
use plaud_cli::ble::BtleTransport;
use plaud_cli::{
    delete_with_protocol, depair, list_with_protocol, pair_with_protocol, parse_protocol_override,
    probe_note, provision, pull_with_protocol, scan_all_lines, scan_lines, status_with_protocol,
    OsKeychain,
};
use plaud_core::credentials::SecretBytes;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "plaud-cli",
    about = "Independent Plaud recorder interoperability CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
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
        #[arg(long)]
        size: u32,
        #[arg(long)]
        out: PathBuf,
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

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut transport = BtleTransport::new()?;
    let mut store = OsKeychain;
    match cli.command {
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
    }
    Ok(())
}
