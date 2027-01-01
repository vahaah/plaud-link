use anyhow::Result;
use clap::{Parser, Subcommand};
use plaud_cli::ble::BtleTransport;
use plaud_cli::{
    delete, depair, list, pair, probe_note, pull, scan_all_lines, scan_lines, status, OsKeychain,
};
use plaud_core::credentials::SecretBytes;
use std::path::PathBuf;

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
    },
    Status {
        #[arg(long)]
        device: String,
    },
    List {
        #[arg(long)]
        device: String,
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
    },
    Depair {
        #[arg(long)]
        device: String,
        #[arg(long)]
        yes: bool,
    },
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
        Commands::Pair { device } => {
            let token = SecretBytes::new(uuid::Uuid::new_v4().simple().to_string().into_bytes());
            println!("{}", pair(&mut transport, &mut store, &device, token)?);
        }
        Commands::Status { device } => println!("{}", status(&mut transport, &store, &device)?),
        Commands::List { device } => print!("{}", list(&mut transport, &store, &device)?),
        Commands::Pull {
            device,
            session,
            size,
            out,
        } => println!(
            "{}",
            pull(&mut transport, &store, &device, session, size, &out)?
        ),
        Commands::Delete {
            device,
            session,
            yes,
            ogg,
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
            println!(
                "{}",
                delete(
                    &mut transport,
                    &store,
                    &device,
                    session,
                    yes,
                    bytes.as_deref(),
                    receipt.as_deref()
                )?
            );
        }
        Commands::Depair { device, yes } => {
            println!("{}", depair(&mut transport, &store, &device, yes)?);
        }
    }
    Ok(())
}
