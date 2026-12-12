use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "quantaguard")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a directory for classical crypto usage
    Scan {
        /// Target directory to scan
        path: PathBuf,
        /// Write findings JSON to this path instead of stdout
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan { path, out } => {
            let report = scanner_core::scan_dir(&path)?;
            let json = report.to_json_pretty()?;
            match out {
                Some(out_path) => std::fs::write(&out_path, json)?,
                None => println!("{json}"),
            }
            eprintln!("Found {} finding(s)", report.findings.len());
        }
    }

    Ok(())
}
