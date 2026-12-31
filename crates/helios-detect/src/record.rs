//! Reading what rules ask of a record that is JSON.
//!
//! A rule in its log's own names reads fields from the record by path. The
//! record is read once, front to back, and only the values at the paths
//! some rule asks for are taken out; the rest is passed over without being
//! built into anything. What a path means:
//!
//! - each name in it is a key, and a key may itself hold dots, so that
//!   `a.b` is both the key `a.b` and the key `b` under the key `a`;
//! - a list on the way is each of its elements, or the one a number picks;
//! - a key written twice is read both times. Whoever writes a record
//!   cannot hide a value from a rule behind a second copy of its key.
//!
//! A part of a record that no rule reads is passed over whatever it holds,
//! however deeply nested. A part that is read may be nested 128 deep; past
//! that the record is taken to be no JSON at all.
//!
//! The same is done a second way, by building the whole record first and
//! walking it. That way is slow and plain, and is kept as what the first
//! must agree with, on records it can build.

use std::borrow::Cow;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use crate::eval::{Leaf, Values};

/// What is wanted of a record: the paths, each with the place its values go,
/// and the place every value goes, if rules look anywhere in the record.
pub(crate) struct Wanted<'p> {
    pub paths: Vec<(&'p str, usize)>,
    pub all: Option<usize>,
}

/// Reads one record into the places that want it. A record that is not a
/// JSON object gives nothing.
pub(crate) fn read<'a>(text: &'a str, row: u32, wanted: &Wanted<'_>, out: &mut [Values<'a>]) {
    // Only an object is a record with fields.
    if !text.trim_start().starts_with('{') {
        return;
    }
    let before: Vec<usize> = out.iter().map(Vec::len).collect();
    let mut reader = serde_json::Deserializer::from_str(text);
    let seed = At {
        paths: &wanted.paths,
        all: wanted.all,
        row,
        out,
    };
    let read = seed.deserialize(&mut reader).and_then(|()| reader.end());
    if read.is_err() {
        // What was taken from a record that turned out not to be JSON.
        for (values, before) in out.iter_mut().zip(before) {
            values.truncate(before);
        }
    }
}

/// The paths that go on under a key, each with what is left of it.
fn under<'p>(paths: &[(&'p str, usize)], key: &str) -> Vec<(&'p str, usize)> {
    let mut next = Vec::new();
    for (path, place) in paths {
        if let Some(rest) = path.strip_prefix(key) {
            if rest.is_empty() {
                next.push(("", *place));
            } else if let Some(rest) = rest.strip_prefix('.') {
                next.push((rest, *place));
            }
        }
    }
    next
}

/// The paths that go on at an element of a list.
fn at_element<'p>(paths: &[(&'p str, usize)], index: usize) -> Vec<(&'p str, usize)> {
    paths
        .iter()
        .filter_map(|(path, place)| {
            if path.is_empty() {
                return Some(("", *place));
            }
            let (head, tail) = path.split_once('.').unwrap_or((path, ""));
            match head.parse::<usize>() {
                Ok(picked) => (picked == index).then_some((tail, *place)),
                Err(_) => Some((*path, *place)),
            }
        })
        .collect()
}

/// A value being read, and the paths that have led to it. A path with
/// nothing left ends here.
struct At<'s, 'p, 'o, 'a> {
    paths: &'s [(&'p str, usize)],
    all: Option<usize>,
    row: u32,
    out: &'o mut [Values<'a>],
}

impl<'a> At<'_, '_, '_, 'a> {
    fn value(self, leaf: Leaf<'a>) {
        for (path, place) in self.paths {
            if path.is_empty() {
                self.out[*place].push((self.row, leaf.clone()));
            }
        }
        if let Some(all) = self.all {
            self.out[all].push((self.row, leaf));
        }
    }
}

impl<'de: 'a, 'a> DeserializeSeed<'de> for At<'_, '_, '_, 'a> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de: 'a, 'a> Visitor<'de> for At<'_, '_, '_, 'a> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_bool<E>(self, value: bool) -> Result<(), E> {
        self.value(Leaf::Bool(value));
        Ok(())
    }

    fn visit_i64<E>(self, value: i64) -> Result<(), E> {
        self.value(Leaf::Int(value));
        Ok(())
    }

    fn visit_u64<E>(self, value: u64) -> Result<(), E> {
        self.value(match i64::try_from(value) {
            Ok(value) => Leaf::Int(value),
            Err(_) => Leaf::Str(Cow::Owned(value.to_string())),
        });
        Ok(())
    }

    fn visit_f64<E>(self, value: f64) -> Result<(), E> {
        self.value(Leaf::Float(value));
        Ok(())
    }

    fn visit_borrowed_str<E>(self, value: &'de str) -> Result<(), E> {
        self.value(Leaf::Str(Cow::Borrowed(value)));
        Ok(())
    }

    fn visit_str<E>(self, value: &str) -> Result<(), E> {
        self.value(Leaf::Str(Cow::Owned(value.to_string())));
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<(), A::Error> {
        // Unless a path picks an element by number, each element is
        // reached by the paths the list was.
        let picks = self.paths.iter().any(|(path, _)| {
            let head = path.split_once('.').map_or(*path, |(head, _)| head);
            !path.is_empty() && head.parse::<usize>().is_ok()
        });
        let mut index = 0;
        loop {
            let picked;
            let paths = if picks {
                picked = at_element(self.paths, index);
                &picked[..]
            } else {
                self.paths
            };
            let more = if paths.is_empty() && self.all.is_none() {
                list.next_element::<IgnoredAny>()?.is_some()
            } else {
                let seed = At {
                    paths,
                    all: self.all,
                    row: self.row,
                    out: &mut *self.out,
                };
                list.next_element_seed(seed)?.is_some()
            };
            if !more {
                return Ok(());
            }
            index += 1;
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<(), A::Error> {
        // A path that ends at an object finds that it is there, and no value.
        for (path, place) in self.paths {
            if path.is_empty() {
                self.out[*place].push((self.row, Leaf::Other));
            }
        }
        while let Some(next) = object.next_key_seed(Key(self.paths))? {
            if next.is_empty() && self.all.is_none() {
                object.next_value::<IgnoredAny>()?;
            } else {
                object.next_value_seed(At {
                    paths: &next,
                    all: self.all,
                    row: self.row,
                    out: &mut *self.out,
                })?;
            }
        }
        Ok(())
    }
}

/// A key being read: which paths go on under it.
struct Key<'s, 'p>(&'s [(&'p str, usize)]);

impl<'de, 'p> DeserializeSeed<'de> for Key<'_, 'p> {
    type Value = Vec<(&'p str, usize)>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de, 'p> Visitor<'de> for Key<'_, 'p> {
    type Value = Vec<(&'p str, usize)>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a key")
    }

    fn visit_str<E>(self, key: &str) -> Result<Self::Value, E> {
        Ok(under(self.0, key))
    }
}

/// A record built whole, with a key written twice kept twice.
#[derive(Debug)]
pub(crate) enum Tree {
    Nothing,
    Leaf(Leaf<'static>),
    List(Vec<Tree>),
    Object(Vec<(String, Tree)>),
}

impl<'de> serde::Deserialize<'de> for Tree {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Tree, D::Error> {
        struct Build;
        impl<'de> Visitor<'de> for Build {
            type Value = Tree;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Tree, E> {
                Ok(Tree::Leaf(Leaf::Bool(value)))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Tree, E> {
                Ok(Tree::Leaf(Leaf::Int(value)))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Tree, E> {
                Ok(Tree::Leaf(match i64::try_from(value) {
                    Ok(value) => Leaf::Int(value),
                    Err(_) => Leaf::Str(Cow::Owned(value.to_string())),
                }))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Tree, E> {
                Ok(Tree::Leaf(Leaf::Float(value)))
            }

            fn visit_str<E>(self, value: &str) -> Result<Tree, E> {
                Ok(Tree::Leaf(Leaf::Str(Cow::Owned(value.to_string()))))
            }

            fn visit_unit<E>(self) -> Result<Tree, E> {
                Ok(Tree::Nothing)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Tree, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = list.next_element()? {
                    items.push(item);
                }
                Ok(Tree::List(items))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut object: A) -> Result<Tree, A::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = object.next_entry()? {
                    entries.push(entry);
                }
                Ok(Tree::Object(entries))
            }
        }
        deserializer.deserialize_any(Build)
    }
}

impl Tree {
    /// A record as a tree, if it is a JSON object.
    pub(crate) fn of(text: &str) -> Option<Tree> {
        text.trim_start()
            .starts_with('{')
            .then(|| serde_json::from_str(text).ok())
            .flatten()
    }

    /// The values a path ends at.
    pub(crate) fn at(&self, path: &str, row: u32, out: &mut Values<'_>) {
        if path.is_empty() {
            return self.ends(row, out);
        }
        match self {
            Tree::Object(entries) => {
                for (key, value) in entries {
                    if let Some(rest) = path.strip_prefix(key.as_str()) {
                        if rest.is_empty() {
                            value.at("", row, out);
                        } else if let Some(rest) = rest.strip_prefix('.') {
                            value.at(rest, row, out);
                        }
                    }
                }
            }
            Tree::List(items) => {
                let (head, tail) = path.split_once('.').unwrap_or((path, ""));
                match head.parse::<usize>() {
                    Ok(picked) => {
                        if let Some(item) = items.get(picked) {
                            item.at(tail, row, out);
                        }
                    }
                    Err(_) => items.iter().for_each(|item| item.at(path, row, out)),
                }
            }
            Tree::Leaf(_) | Tree::Nothing => {}
        }
    }

    /// What a path that ends here finds.
    fn ends(&self, row: u32, out: &mut Values<'_>) {
        match self {
            Tree::Nothing => {}
            Tree::Leaf(leaf) => out.push((row, leaf.clone())),
            Tree::List(items) => items.iter().for_each(|item| item.ends(row, out)),
            Tree::Object(_) => out.push((row, Leaf::Other)),
        }
    }

    /// Every value anywhere in it.
    pub(crate) fn all(&self, row: u32, out: &mut Values<'_>) {
        match self {
            Tree::Nothing => {}
            Tree::Leaf(leaf) => out.push((row, leaf.clone())),
            Tree::List(items) => items.iter().for_each(|item| item.all(row, out)),
            Tree::Object(entries) => entries.iter().for_each(|(_, value)| value.all(row, out)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = r#"{"a":{"b":"x","n":3,"list":[{"k":"v"},{"k":"w"},2,[5,{"k":"deep"}]]},
        "a.b":"dotted","t":true,"z":null,"o":{"p":1},"big":18446744073709551615,
        "esc":"C:\\Tools","twice":1,"twice":{"in":2}}"#;

    fn texts(values: &Values<'_>) -> Vec<String> {
        let mut all: Vec<String> = values
            .iter()
            .map(|(_, leaf)| match leaf {
                Leaf::Other => "{}".to_string(),
                leaf => leaf.text().into_owned(),
            })
            .collect();
        all.sort();
        all
    }

    /// What a path finds, both ways, which must agree.
    fn at(doc: &str, path: &str) -> Vec<String> {
        let mut out = vec![Values::new()];
        let wanted = Wanted {
            paths: vec![(path, 0)],
            all: None,
        };
        read(doc, 7, &wanted, &mut out);
        assert!(out[0].iter().all(|(row, _)| *row == 7));
        let mut walked = Values::new();
        if let Some(tree) = Tree::of(doc) {
            tree.at(path, 7, &mut walked);
        }
        assert_eq!(texts(&out[0]), texts(&walked), "{path}");
        texts(&out[0])
    }

    #[test]
    fn a_path_finds_every_value_it_could_mean() {
        assert_eq!(at(DOC, "a.n"), ["3"]);
        // A key that holds a dot, and the keys the dot divides.
        assert_eq!(at(DOC, "a.b"), ["dotted", "x"]);
        // A list on the way is each of its elements; a number picks one.
        assert_eq!(at(DOC, "a.list.k"), ["deep", "v", "w"]);
        assert_eq!(at(DOC, "a.list.1.k"), ["w"]);
        assert_eq!(at(DOC, "a.list.2"), ["2"]);
        assert_eq!(at(DOC, "a.list.3.0"), ["5"]);
        assert_eq!(at(DOC, "a.list.9"), [] as [&str; 0]);
        // A path that ends at a list is each value in it.
        assert_eq!(at(DOC, "a.list"), ["2", "5", "{}", "{}", "{}"]);
        assert_eq!(at(DOC, "t"), ["true"]);
        assert_eq!(at(DOC, "z"), [] as [&str; 0]);
        assert_eq!(at(DOC, "missing.x"), [] as [&str; 0]);
        assert_eq!(at(DOC, "t.x"), [] as [&str; 0]);
        // An object is there, and is no value.
        assert_eq!(at(DOC, "o"), ["{}"]);
        assert_eq!(at(DOC, "big"), ["18446744073709551615"]);
        assert_eq!(at(DOC, "esc"), ["C:\\Tools"]);
        // A key written twice is read both times.
        assert_eq!(at(DOC, "twice"), ["1", "{}"]);
        assert_eq!(at(DOC, "twice.in"), ["2"]);
    }

    #[test]
    fn several_paths_and_every_value_are_read_in_one_pass() {
        let wanted = Wanted {
            paths: vec![("a.n", 0), ("a.list.k", 1), ("a", 2), ("a.n", 2)],
            all: Some(3),
        };
        let mut out = vec![Values::new(); 4];
        read(DOC, 0, &wanted, &mut out);
        assert_eq!(texts(&out[0]), ["3"]);
        assert_eq!(texts(&out[1]), ["deep", "v", "w"]);
        assert_eq!(texts(&out[2]), ["3", "{}"]);
        let mut walked = Values::new();
        Tree::of(DOC).unwrap().all(0, &mut walked);
        assert_eq!(texts(&out[3]), texts(&walked));
        assert_eq!(out[3].len(), 14);
    }

    #[test]
    fn what_is_not_a_record_gives_nothing() {
        for doc in [
            "",
            "not json",
            "[1,2]",
            "\"a\"",
            r#"{"a":1"#,
            r#"{"a":1} trailing"#,
            r#"{"a":1,"b":}"#,
        ] {
            let wanted = Wanted {
                paths: vec![("a", 0)],
                all: Some(1),
            };
            let mut out = vec![vec![(9, Leaf::Int(0))], Values::new()];
            read(doc, 0, &wanted, &mut out);
            // What other records put there is left.
            assert_eq!(out[0].len(), 1, "{doc}");
            assert!(out[1].is_empty(), "{doc}");
            assert!(Tree::of(doc).is_none(), "{doc}");
        }
    }

    #[test]
    fn a_part_nobody_reads_may_be_nested_to_any_depth() {
        let deep = format!("{{\"a\":1,\"b\":{}1{}}}", "[".repeat(500), "]".repeat(500));
        let read_for = |paths: Vec<(&str, usize)>, all: Option<usize>| {
            let mut out = vec![Values::new(); 2];
            read(&deep, 0, &Wanted { paths, all }, &mut out);
            (texts(&out[0]), texts(&out[1]))
        };
        // It is passed over, and the rest of the record is read: a record
        // cannot be hidden from a rule by something deep put beside what
        // the rule reads.
        assert_eq!(read_for(vec![("a", 0)], None).0, ["1"]);
        // A part that is read is read 128 deep and no deeper, and then
        // nothing of the record is taken, not a part of it.
        assert_eq!(read_for(vec![("a", 0), ("b", 1)], None), (vec![], vec![]));
        assert_eq!(read_for(vec![("a", 0)], Some(1)), (vec![], vec![]));
        // Built whole, the record cannot be read at all, which is why the
        // two ways are compared only on records of ordinary depth.
        assert!(Tree::of(&deep).is_none());
    }
}
