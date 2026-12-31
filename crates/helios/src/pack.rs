//! `helios pack`: checking a pack's mappings against its samples.

use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use helios_map::Pack;

#[derive(Args)]
pub struct PackArgs {
    #[command(subcommand)]
    command: PackCommand,
}

#[derive(Subcommand)]
enum PackCommand {
    /// Compile each pack's mappings and run them over its sample records.
    Test(Test),
    /// Time each mapping on one core, over its own samples.
    Measure(Measure),
}

#[derive(Args)]
struct Measure {
    /// Pack directories, each holding a pack.toml.
    #[arg(required = true)]
    packs: Vec<PathBuf>,
    /// How many records to map.
    #[arg(long, default_value_t = 500_000)]
    records: usize,
}

#[derive(Args)]
struct Test {
    /// Pack directories, each holding a pack.toml.
    #[arg(required = true)]
    packs: Vec<PathBuf>,
    /// Rewrite each sample's event as what the mapping now makes of it. Read
    /// the difference before committing it: that is the review.
    #[arg(long)]
    bless: bool,
    /// Print each sample's event as it came out.
    #[arg(long)]
    show: bool,
}

pub fn run(args: PackArgs) -> Result<()> {
    match args.command {
        PackCommand::Test(args) => test(args),
        PackCommand::Measure(args) => measure(args),
    }
}

fn measure(args: Measure) -> Result<()> {
    for dir in &args.packs {
        let pack = Pack::load(dir)?;
        for dataset in &pack.datasets {
            let m = dataset.measure(args.records)?;
            let mb = m.bytes as f64 / 1e6;
            println!(
                "{}/{}: {:.0} records/s, {:.0} MB/s on one core ({} bytes a record); parsing alone {:.0} records/s",
                pack.name,
                dataset.name,
                m.records as f64 / m.seconds,
                mb / m.seconds,
                m.bytes / m.records.max(1),
                m.records as f64 / m.parse_seconds,
            );
        }
    }
    Ok(())
}

fn test(args: Test) -> Result<()> {
    let mut failed = 0;
    let mut samples = 0;
    for dir in &args.packs {
        let pack = Pack::load(dir)?;
        println!("{} {} (OCSF {})", pack.name, pack.version, pack.ocsf);
        if args.bless {
            pack.bless()?;
        }
        // Read again, so that what is reported is what is now on disk.
        let pack = if args.bless { Pack::load(dir)? } else { pack };
        for dataset in &pack.datasets {
            let columns = dataset.mapping.columns().paths();
            println!(
                "  {}: {} columns, {} samples",
                dataset.name,
                columns.len(),
                dataset.samples.len()
            );
            for warning in dataset.mapping.warnings() {
                println!("    warning: {warning}");
            }
            if dataset.samples.is_empty() {
                println!("    warning: no samples, so nothing here tests the mapping");
            }
            for result in dataset.test()? {
                samples += 1;
                let verdict = if result.passed() { "ok" } else { "FAILED" };
                println!("    {verdict}  {}", result.name);
                for difference in &result.differences {
                    println!("        {difference}");
                }
                if args.show {
                    let event = serde_json::to_string_pretty(&result.event)?;
                    for line in event.lines() {
                        println!("        {line}");
                    }
                    if let Some(error) = &result.error {
                        println!("        error: {error}");
                    }
                }
                if !result.passed() {
                    failed += 1;
                }
            }
        }
    }
    if failed > 0 {
        bail!("{failed} of {samples} samples failed");
    }
    println!("{samples} samples passed");
    Ok(())
}
