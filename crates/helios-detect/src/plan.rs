//! All the tests of a dataset's rules, arranged to be made together.
//!
//! A test asked of each value on its own costs in proportion to the number
//! of rules. Here the tests of one place are sorted by kind, and each kind
//! is answered for all of them at once: whole values by looking the value
//! up, parts of values by one automaton that finds every needle in one pass
//! over the value, patterns by a set of expressions run together. What is
//! left, a comparison or a network, is asked one at a time.
//!
//! So a value costs about the same to test whether ten rules or ten
//! thousand want to know about it (DESIGN 9.1).

use std::collections::HashMap;

use aho_corasick::{AhoCorasick, MatchKind};
use regex::{Regex, RegexSet, RegexSetBuilder};

use crate::compile::{Atom, Cmp, Test};
use crate::eval::{Hits, Leaf, Values, lowered, passes};
use crate::pattern::Shape;

/// How many expressions are run as one set. A set is one machine for all of
/// its expressions, and grows with what they can match between them.
const SET_SIZE: usize = 256;
/// The most one set's machine may take.
const SET_BYTES: usize = 64 << 20;

#[derive(Debug, Clone, Copy)]
enum Part {
    Starts,
    Ends,
    Contains,
}

/// The strings looked for in the values of one place, each with the tests
/// it answers.
type Needles = HashMap<String, Vec<(usize, Part)>>;

/// Needles looked for in a value, all in one pass over it.
#[derive(Debug)]
struct Parts {
    automaton: AhoCorasick,
    /// For each needle, the tests it answers.
    wanted: Vec<Vec<(usize, Part)>>,
}

impl Parts {
    fn build(needles: Needles) -> Result<Option<Parts>, Vec<usize>> {
        if needles.is_empty() {
            return Ok(None);
        }
        let (texts, wanted): (Vec<String>, Vec<Vec<(usize, Part)>>) = needles.into_iter().unzip();
        // Every occurrence of every needle is wanted, also one inside
        // another: `standard` is the kind that reports them all.
        match AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .build(&texts)
        {
            Ok(automaton) => Ok(Some(Parts { automaton, wanted })),
            Err(_) => Err(wanted.into_iter().flatten().map(|(at, _)| at).collect()),
        }
    }

    fn find(&self, value: &str, row: u32, hits: &mut Hits) {
        for found in self.automaton.find_overlapping_iter(value) {
            for &(at, part) in &self.wanted[found.pattern().as_usize()] {
                let fits = match part {
                    Part::Contains => true,
                    Part::Starts => found.start() == 0,
                    Part::Ends => found.end() == value.len(),
                };
                if fits {
                    hits.set(at, row);
                }
            }
        }
    }
}

/// The tests of one place.
#[derive(Debug, Default)]
struct Here {
    /// Whether any test here reads the value as text, and in lower case.
    text: bool,
    lower: bool,
    whole: HashMap<String, Vec<usize>>,
    whole_lower: HashMap<String, Vec<usize>>,
    parts: Option<Parts>,
    parts_lower: Option<Parts>,
    /// Equal to a number, by the number's bits.
    numbers: HashMap<u64, Vec<usize>>,
    sets: Vec<(RegexSet, Vec<usize>)>,
    /// Asked one at a time.
    rest: Vec<usize>,
}

/// Every test, by place.
#[derive(Debug)]
pub(crate) struct Plan {
    places: Vec<Here>,
}

fn bits(number: f64) -> u64 {
    // Zero is zero whatever its sign.
    if number == 0.0 {
        0f64.to_bits()
    } else {
        number.to_bits()
    }
}

impl Plan {
    pub(crate) fn build(places: usize, atoms: &[Atom]) -> Plan {
        let mut all: Vec<Here> = (0..places).map(|_| Here::default()).collect();
        // Those to be found as written, and those in lower case.
        let mut needles: Vec<[Needles; 2]> = (0..places).map(|_| Default::default()).collect();
        let mut patterns: Vec<Vec<(usize, &Regex)>> = vec![Vec::new(); places];

        for (at, atom) in atoms.iter().enumerate() {
            let here = &mut all[atom.place];
            match &atom.test {
                Test::Str(test) => {
                    here.text = true;
                    let lower = !test.cased;
                    let part = match &test.shape {
                        Shape::Equals(needle) => {
                            here.lower |= lower;
                            let whole = if lower {
                                &mut here.whole_lower
                            } else {
                                &mut here.whole
                            };
                            whole.entry(needle.clone()).or_default().push(at);
                            continue;
                        }
                        Shape::Wild(regex) => {
                            patterns[atom.place].push((at, regex));
                            continue;
                        }
                        // Any value at all, which needs no looking for.
                        Shape::Any => {
                            here.rest.push(at);
                            continue;
                        }
                        Shape::Starts(needle) => (needle, Part::Starts),
                        Shape::Ends(needle) => (needle, Part::Ends),
                        Shape::Contains(needle) => (needle, Part::Contains),
                    };
                    // An automaton has no use for the empty needle.
                    if part.0.is_empty() {
                        here.rest.push(at);
                        continue;
                    }
                    here.lower |= lower;
                    needles[atom.place][lower as usize]
                        .entry(part.0.clone())
                        .or_default()
                        .push((at, part.1));
                }
                Test::Re(regex) => {
                    here.text = true;
                    patterns[atom.place].push((at, regex));
                }
                Test::Num(Cmp::Eq, number) => {
                    here.numbers.entry(bits(*number)).or_default().push(at);
                }
                Test::Cidr(_) => {
                    here.text = true;
                    here.rest.push(at);
                }
                Test::Num(..) | Test::Bool(_) | Test::Present => here.rest.push(at),
                // Made apart, since it needs another place.
                Test::Ref { .. } => {}
            }
        }

        for (place, here) in all.iter_mut().enumerate() {
            let [cased, lower] = std::mem::take(&mut needles[place]);
            // What cannot be built together is asked one at a time.
            match Parts::build(cased) {
                Ok(parts) => here.parts = parts,
                Err(alone) => here.rest.extend(alone),
            }
            match Parts::build(lower) {
                Ok(parts) => here.parts_lower = parts,
                Err(alone) => here.rest.extend(alone),
            }
            for chunk in patterns[place].chunks(SET_SIZE) {
                let set = RegexSetBuilder::new(chunk.iter().map(|(_, regex)| regex.as_str()))
                    .size_limit(SET_BYTES)
                    .build();
                match set {
                    Ok(set) => here
                        .sets
                        .push((set, chunk.iter().map(|(at, _)| *at).collect())),
                    Err(_) => here.rest.extend(chunk.iter().map(|(at, _)| *at)),
                }
            }
            here.rest.sort_unstable();
        }
        Plan { places: all }
    }

    /// Makes every test but those between two places.
    pub(crate) fn run(&self, atoms: &[Atom], values: &[Values<'_>], hits: &mut Hits) {
        for (here, values) in self.places.iter().zip(values) {
            for (row, leaf) in values {
                let row = *row;
                // What is not a value is there, and that is all the tests
                // that are asked one at a time can find of it.
                if matches!(leaf, Leaf::Other) {
                    for &at in &here.rest {
                        if passes(&atoms[at].test, leaf, "", "") {
                            hits.set(at, row);
                        }
                    }
                    continue;
                }
                let text = if here.text { leaf.text() } else { "".into() };
                let lower = if here.lower {
                    lowered(&text)
                } else {
                    "".into()
                };

                if let Some(tests) = here.whole.get(text.as_ref()) {
                    tests.iter().for_each(|at| hits.set(*at, row));
                }
                if let Some(tests) = here.whole_lower.get(lower.as_ref()) {
                    tests.iter().for_each(|at| hits.set(*at, row));
                }
                if let Some(parts) = &here.parts {
                    parts.find(&text, row, hits);
                }
                if let Some(parts) = &here.parts_lower {
                    parts.find(&lower, row, hits);
                }
                if !here.numbers.is_empty()
                    && let Some(number) = leaf.number()
                    && let Some(tests) = here.numbers.get(&bits(number))
                {
                    tests.iter().for_each(|at| hits.set(*at, row));
                }
                for (set, tests) in &here.sets {
                    for found in set.matches(&text) {
                        hits.set(tests[found], row);
                    }
                }
                for &at in &here.rest {
                    if !hits.has(at, row) && passes(&atoms[at].test, leaf, &text, &lower) {
                        hits.set(at, row);
                    }
                }
            }
        }
    }
}
