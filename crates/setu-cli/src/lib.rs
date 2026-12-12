//! Setu cli crate: argument parsing and dispatch.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "setu", version, about = "Setu command line")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Domain pack tools.
    Pack {
        #[command(subcommand)]
        action: PackAction,
    },
}

#[derive(Subcommand)]
enum PackAction {
    /// Load a pack directory and check ids, references, templates and hashes.
    Validate { dir: PathBuf },
    /// Append new ids to ids.lock and rewrite pack.lock.
    Lock { dir: PathBuf },
}

/// Parse `args` and run. Returns the process exit code.
pub fn run<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(u8::from(e.use_stderr()) * 2);
        }
    };
    match cli.command {
        None => {
            println!(
                "setu {}: no command given; try --help",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        Some(Command::Pack {
            action: PackAction::Validate { dir },
        }) => match setu_ontology::Pack::load(&dir) {
            Ok(p) => {
                println!(
                    "ok {} {} pack_hash={} classes={} predicates={} sources={}",
                    p.manifest.name,
                    p.manifest.version,
                    p.pack_hash,
                    p.ontology.classes.len(),
                    p.ontology.predicates.len(),
                    p.sources.len()
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        Some(Command::Pack {
            action: PackAction::Lock { dir },
        }) => {
            let r = setu_ontology::assign_ids(&dir).and_then(|()| setu_ontology::write_lock(&dir));
            match r {
                Ok(h) => {
                    println!("locked pack_hash={h}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
