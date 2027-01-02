//! `helios pack`: checking a pack's mappings against its samples, and its
//! rules against their cases.

use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand};
use helios_map::Pack;
use helios_server::proposals::{TrialOutcome, read_records};

#[derive(Args)]
pub struct PackArgs {
    #[command(subcommand)]
    command: PackCommand,
}

#[derive(Subcommand)]
enum PackCommand {
    /// Compile each pack's mappings and run them over its sample records,
    /// and run each of its rules over the rule's own cases.
    Test(Test),
    /// Time each mapping on one core, over its own samples.
    Measure(Measure),
    /// Try a pack nobody has read yet, and print what it would do as JSON.
    /// This is what Helios runs, as a process of its own with limits on its
    /// memory and time, when an agent proposes a mapping.
    Try(Try),
}

#[derive(Args)]
struct Try {
    /// The pack directory, holding a pack.toml.
    pack: PathBuf,
    /// The pack there is for the same dataset, to say what would change.
    #[arg(long)]
    against: Option<PathBuf>,
    /// Records lately received, as JSON Lines, to try the mapping on.
    #[arg(long)]
    records: Option<PathBuf>,
    /// The most memory this process may address, in megabytes.
    #[arg(long, default_value_t = 2048)]
    memory_mb: u64,
    /// The most processor time it may take, in seconds.
    #[arg(long, default_value_t = 30)]
    cpu_seconds: u64,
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
        PackCommand::Try(args) => try_out(args),
    }
}

/// Holds this process to so much memory and processor time. What runs past
/// either is stopped by the kernel, whatever it is doing.
#[cfg(unix)]
fn limit(memory_mb: u64, cpu_seconds: u64) -> Result<()> {
    for (which, limit) in [
        (libc::RLIMIT_AS, memory_mb << 20),
        (libc::RLIMIT_CPU, cpu_seconds),
    ] {
        let limit = libc::rlimit {
            rlim_cur: limit as libc::rlim_t,
            rlim_max: limit as libc::rlim_t,
        };
        // SAFETY: setrlimit reads the struct it is given and keeps nothing.
        if unsafe { libc::setrlimit(which, &limit) } != 0 {
            bail!(
                "could not limit this process: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn limit(_memory_mb: u64, _cpu_seconds: u64) -> Result<()> {
    bail!("trying a pack out needs limits this system does not have")
}

fn try_out(args: Try) -> Result<()> {
    limit(args.memory_mb, args.cpu_seconds)?;
    // VRL's compiler recurses with the program's nesting.
    let outcome = std::thread::Builder::new()
        .stack_size(helios_map::STACK_BYTES)
        .spawn(move || tried(&args))?
        .join()
        .map_err(|_| anyhow!("trying the pack panicked"))?;
    // A pack that cannot be used is an answer, not a failure of this
    // command: why is what the agent that wrote it needs to read.
    let outcome = match outcome {
        Ok(trial) => TrialOutcome::Trial(Box::new(trial)),
        Err(e) => TrialOutcome::Refused(format!("{e:#}")),
    };
    println!("{}", serde_json::to_string(&outcome)?);
    Ok(())
}

fn tried(args: &Try) -> Result<helios_map::Trial> {
    let pack = Pack::load(&args.pack)?;
    let against = match &args.against {
        Some(dir) => Some(Pack::load(dir).context("the pack there is")?),
        None => None,
    };
    let recent = match &args.records {
        Some(path) => read_records(path)?,
        None => Vec::new(),
    };
    let mut trial = helios_map::try_pack(&pack, against.as_ref(), &recent)?;
    // The pack's rules, each over its own cases as these mappings make
    // them: a mapping that moves a field a rule reads shows here.
    let kept = helios_detect::pack::load(&pack).map_err(|why| anyhow!(why))?;
    // What its derivations make is there for its rules to be for, and for
    // its attacks to be caught in.
    let derived = helios_derive::pack::load(&pack).map_err(|why| anyhow!(why))?;
    let made = helios_derive::rules::Derived::of(&pack, &derived);
    // And its planted attacks: which of them its rules still catch.
    let planted = made.attacks(&pack).map_err(|why| anyhow!(why))?;
    trial.attacks = helios_detect::attack::test(&kept, &planted)
        .into_iter()
        .map(|result| helios_map::TriedAttack {
            name: result.name,
            caught_by: result.caught_by.into_iter().map(|(rule, _)| rule).collect(),
            failures: result.failures,
        })
        .collect();
    // And its derivations, each over its own cases likewise.
    trial.derivations = helios_derive::pack::test(&pack, &derived)
        .into_iter()
        .map(|result| helios_map::TriedDerivation {
            name: std::path::Path::new(&result.file)
                .file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
                .unwrap_or_else(|| result.file.clone()),
            title: result.title,
            cases: result.cases,
            failures: result.failures,
        })
        .collect();
    trial.rules = made
        .test(&pack, &kept)
        .into_iter()
        .map(|result| helios_map::TriedRule {
            name: std::path::Path::new(&result.file)
                .file_stem()
                .map(|stem| stem.to_string_lossy().into_owned())
                .unwrap_or_else(|| result.file.clone()),
            title: result.title,
            runs_on: result.runs_on.into_iter().map(|(name, _)| name).collect(),
            cases: result.cases,
            failures: result.failures,
        })
        .collect();
    Ok(trial)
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
    let (mut rules, mut rules_failed) = (0, 0);
    let (mut attacks, mut attacks_failed) = (0, 0);
    let (mut derivations, mut derivations_failed) = (0, 0);
    let (mut patterns, mut patterns_failed) = (0, 0);
    let (mut models, mut models_failed) = (0, 0);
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
                }
                if !result.passed() {
                    failed += 1;
                }
            }
        }
        let kept = helios_detect::pack::load(&pack).map_err(|why| anyhow!(why))?;
        if !kept.is_empty() {
            println!("  rules: {}", kept.len());
        }
        let derived = helios_derive::pack::load(&pack).map_err(|why| anyhow!(why))?;
        let made = helios_derive::rules::Derived::of(&pack, &derived);
        for result in made.test(&pack, &kept) {
            rules += 1;
            let verdict = if result.passed() { "ok" } else { "FAILED" };
            let on: Vec<&str> = result.runs_on.iter().map(|(name, _)| &name[..]).collect();
            println!(
                "    {verdict}  {}: {} ({}, {} cases)",
                result.file,
                result.title,
                if on.is_empty() {
                    "no dataset".to_string()
                } else {
                    on.join(" ")
                },
                result.cases
            );
            for failure in &result.failures {
                println!("        {failure}");
            }
            if !result.passed() {
                rules_failed += 1;
            }
        }
        // A correlation among the rules is a derivation too, and is tried
        // by its rule's cases above.
        let written = derived.iter().filter(|one| one.of_rule.is_none()).count();
        if written > 0 {
            println!("  derivations: {written}");
        }
        for result in helios_derive::pack::test(&pack, &derived) {
            derivations += 1;
            let verdict = if result.passed() { "ok" } else { "FAILED" };
            println!(
                "    {verdict}  {}: {} ({} cases)",
                result.file, result.title, result.cases
            );
            for warning in &result.warnings {
                println!("        warning: {warning}");
            }
            if result.cases == 0 && result.passed() {
                println!("        warning: no cases, so nothing here tests it");
            }
            for failure in &result.failures {
                println!("        {failure}");
            }
            if !result.passed() {
                derivations_failed += 1;
            }
        }
        let graph_patterns =
            helios_graph::pattern::load(&pack.name, &pack.dir).map_err(|why| anyhow!(why))?;
        if !graph_patterns.is_empty() {
            println!("  patterns: {}", graph_patterns.len());
        }
        for one in &graph_patterns {
            patterns += 1;
            let failures = one.test();
            let verdict = if failures.is_empty() { "ok" } else { "FAILED" };
            println!(
                "    {verdict}  {}.rego: {} ({} cases)",
                one.pattern.name,
                one.pattern.title,
                one.cases.len()
            );
            for failure in &failures {
                println!("        {failure}");
            }
            if !failures.is_empty() {
                patterns_failed += 1;
            }
        }
        let kept_models = helios_model::pack::load(&pack).map_err(|why| anyhow!(why))?;
        if !kept_models.is_empty() {
            println!("  models: {}", kept_models.len());
        }
        for result in helios_model::pack::test(&pack, &kept_models) {
            models += 1;
            let verdict = if result.passed() { "ok" } else { "FAILED" };
            println!(
                "    {verdict}  {}: {} ({} cases)",
                result.file, result.title, result.cases
            );
            for failure in &result.failures {
                println!("        {failure}");
            }
            if !result.passed() {
                models_failed += 1;
            }
        }
        let planted = made.attacks(&pack).map_err(|why| anyhow!(why))?;
        if !planted.is_empty() {
            println!("  planted attacks: {}", planted.len());
        }
        for result in helios_detect::attack::test(&kept, &planted) {
            attacks += 1;
            // An attack nothing catches is a gap written down, and not a
            // failure: only a rule that was to catch it and does not is.
            let verdict = match (&result.out_of_reach, result.caught_by.is_empty()) {
                _ if !result.passed() => "FAILED",
                (_, false) => "caught",
                (Some(_), true) => "beyond",
                (None, true) => "MISSED",
            };
            let by: Vec<String> = result
                .caught_by
                .iter()
                .map(|(rule, fired)| format!("{rule} on {fired}"))
                .collect();
            println!(
                "    {verdict:<6}  {}: {} ({} records{}{})",
                result.name,
                result.title,
                result.records,
                if by.is_empty() { "" } else { "; " },
                by.join(", ")
            );
            match (&result.out_of_reach, result.caught_by.is_empty()) {
                (Some(why), true) => println!("        out of reach: {why}"),
                (None, true) => println!("        no rule of this pack fires on any of it"),
                _ => {}
            }
            for failure in &result.failures {
                println!("        {failure}");
            }
            if !result.passed() {
                attacks_failed += 1;
            }
        }
    }
    if patterns_failed > 0 {
        println!("{patterns_failed} of {patterns} patterns failed");
    } else if patterns > 0 {
        println!("{patterns} patterns passed");
    }
    if models_failed > 0 {
        println!("{models_failed} of {models} models failed");
    } else if models > 0 {
        println!("{models} models passed");
    }
    if failed > 0
        || rules_failed > 0
        || attacks_failed > 0
        || derivations_failed > 0
        || patterns_failed > 0
        || models_failed > 0
    {
        bail!(
            "{failed} of {samples} samples, {rules_failed} of {rules} rules, \
             {derivations_failed} of {derivations} derivations and \
             {attacks_failed} of {attacks} planted attacks failed"
        );
    }
    println!(
        "{samples} samples, {rules} rules, {derivations} derivations and {attacks} planted \
         attacks passed"
    );
    Ok(())
}
