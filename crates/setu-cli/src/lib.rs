//! Setu cli crate: argument parsing and dispatch.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use setu_ontology::Pack;

mod cmd;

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
    /// Generate a dev Ed25519 key (secret to FILE, public to FILE.pub).
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Ingest inputs through a pack and write a signed segment.
    Compile {
        #[arg(long)]
        pack: PathBuf,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Secret key file from `keygen`.
        #[arg(long)]
        key: PathBuf,
        /// Raw store directory (default: OUT/raw).
        #[arg(long)]
        raw: Option<PathBuf>,
        /// Import time recorded in raw-store sidecars only (default: now).
        #[arg(long)]
        import_time: Option<String>,
        /// Publication day for the document table, YYYY-MM-DD.
        #[arg(long, default_value = "1970-01-01")]
        pub_day: String,
        /// Replace a non-empty output directory (atomically).
        #[arg(long)]
        force: bool,
    },
    /// Validate a segment and print its summary.
    Inspect {
        segment: PathBuf,
        /// Trusted public key file (required; never read from the segment's
        /// directory).
        #[arg(long)]
        trusted: PathBuf,
        /// Pack directory: if given, fail unless it is the pack the segment
        /// was built from.
        #[arg(long)]
        pack: Option<PathBuf>,
    },
    /// Point-in-time transitive query from one entity.
    Query {
        #[arg(long)]
        segment: PathBuf,
        #[arg(long)]
        pack: PathBuf,
        /// Entity key (32 hex digits), IRI, or exact name.
        #[arg(long)]
        from: String,
        /// Predicate name from the pack ontology.
        #[arg(long)]
        pred: String,
        /// Valid-time date, YYYY-MM-DD.
        #[arg(long)]
        at: String,
        #[arg(long, default_value_t = 10)]
        depth: u32,
        /// Trusted public key file (required).
        #[arg(long)]
        trusted: PathBuf,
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
    let result = match cli.command {
        Some(Command::Keygen { out }) => cmd::keygen(&out),
        Some(Command::Compile {
            pack,
            input,
            out,
            key,
            raw,
            import_time,
            pub_day,
            force,
        }) => cmd::compile(&pack, &input, &out, &key, raw, import_time, &pub_day, force),
        Some(Command::Inspect {
            segment,
            trusted,
            pack,
        }) => cmd::inspect(&segment, &trusted, pack),
        Some(Command::Query {
            segment,
            pack,
            from,
            pred,
            at,
            depth,
            trusted,
        }) => cmd::query(&segment, &pack, &from, &pred, &at, depth, &trusted),
        other => return run_pack(other),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_pack(command: Option<Command>) -> ExitCode {
    match command {
        None => {
            println!(
                "setu {}: no command given; try --help",
                env!("CARGO_PKG_VERSION")
            );
            ExitCode::SUCCESS
        }
        Some(Command::Pack {
            action: PackAction::Validate { dir },
        }) => match Pack::load(&dir) {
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
        Some(_) => unreachable!("handled in run"),
    }
}
