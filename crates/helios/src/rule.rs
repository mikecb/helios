//! `helios rule`: reading Sigma rules against the packs that would run them.

use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use helios_detect::{Matcher, Place, pack};
use helios_map::Pack;

#[derive(Args)]
pub struct RuleArgs {
    #[command(subcommand)]
    command: RuleCommand,
}

#[derive(Subcommand)]
enum RuleCommand {
    /// Read Sigma rules and say, for each, which datasets it would run on
    /// and where it would read each of its fields, or why it cannot be run.
    /// Nothing is changed and no running Helios is asked.
    Check(Check),
}

#[derive(Args)]
struct Check {
    /// Sigma rule files.
    #[arg(required = true)]
    rules: Vec<PathBuf>,
    /// Pack directories, each holding a pack.toml: the datasets to read the
    /// rules against.
    #[arg(long = "pack", required = true)]
    packs: Vec<PathBuf>,
}

pub fn run(args: RuleArgs) -> Result<()> {
    match args.command {
        RuleCommand::Check(args) => check(args),
    }
}

fn check(args: Check) -> Result<()> {
    let packs = args
        .packs
        .iter()
        .map(|dir| Pack::load(dir))
        .collect::<Result<Vec<_>>>()?;
    let (mut runs, mut nowhere, mut unusable) = (0, 0, 0);
    for path in &args.rules {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let rules = match helios_detect::parse(&text) {
            Ok(rules) => rules,
            Err(why) => {
                println!("{}\n  cannot be read: {why}", path.display());
                unusable += 1;
                continue;
            }
        };
        for rule in rules {
            println!("{}", path.display());
            let techniques = rule.techniques();
            println!(
                "  {} ({}{}{})",
                rule.title,
                rule.level.as_str(),
                if techniques.is_empty() { "" } else { ", " },
                techniques.join(" ")
            );
            let (mut ran, mut failed) = (false, false);
            for mapped in packs.iter().flat_map(|pack| &pack.datasets) {
                let mut matcher = Matcher::new(pack::dataset(mapped));
                if !matcher.is_for(&rule) {
                    continue;
                }
                match matcher.add(&rule) {
                    Ok(at) => {
                        ran = true;
                        println!("  runs on {}", mapped.name);
                        for (field, place) in matcher.reads(at) {
                            match place {
                                Place::Column(column) if column.join(".") == *field => {}
                                Place::Raw(_) => println!("    {field}: read from the record"),
                                place => println!("    {field}: {place}"),
                            }
                        }
                    }
                    Err(why) => {
                        failed = true;
                        println!("  cannot run on {}: {why}", mapped.name);
                    }
                }
            }
            match (ran, failed) {
                (_, true) => unusable += 1,
                (true, false) => runs += 1,
                (false, false) => {
                    nowhere += 1;
                    let source = &rule.logsource;
                    let named: Vec<String> = [
                        ("category", &source.category),
                        ("product", &source.product),
                        ("service", &source.service),
                    ]
                    .iter()
                    .filter_map(|(what, value)| Some(format!("{what}: {}", value.as_ref()?)))
                    .collect();
                    println!(
                        "  no dataset of these packs says it is this kind of log ({})",
                        named.join(", ")
                    );
                }
            }
        }
    }
    println!(
        "{runs} would run, {nowhere} are for logs these packs do not have, {unusable} cannot be used"
    );
    if unusable > 0 {
        bail!("{unusable} rules cannot be used");
    }
    Ok(())
}
