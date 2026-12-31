//! Sigma's strings: wildcards, escapes, and the tests they become.

use regex::{Regex, RegexBuilder};

/// The most a compiled pattern may take. A rule is written by someone else.
pub(crate) const REGEX_BYTES: usize = 1 << 20;

/// A piece of a Sigma string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Lit(String),
    /// `*`: any run of characters, or none.
    Star,
    /// `?`: any one character.
    Question,
}

/// Reads a Sigma string. A backslash before `*`, `?` or another backslash
/// makes that character plain; anywhere else it is a backslash, so that
/// `C:\Windows` needs nothing doubled.
pub fn parts(text: &str) -> Vec<Part> {
    let mut out: Vec<Part> = Vec::new();
    let mut lit = String::new();
    let mut escaped = false;
    for c in text.chars() {
        if escaped {
            if !matches!(c, '*' | '?' | '\\') {
                lit.push('\\');
            }
            lit.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '*' | '?' => {
                if !lit.is_empty() {
                    out.push(Part::Lit(std::mem::take(&mut lit)));
                }
                // Two stars together are one.
                if c == '?' {
                    out.push(Part::Question);
                } else if out.last() != Some(&Part::Star) {
                    out.push(Part::Star);
                }
            }
            c => lit.push(c),
        }
    }
    if escaped {
        lit.push('\\');
    }
    if !lit.is_empty() {
        out.push(Part::Lit(lit));
    }
    out
}

/// A plain string as parts: nothing in it is a wildcard.
pub fn plain(text: &str) -> Vec<Part> {
    if text.is_empty() {
        Vec::new()
    } else {
        vec![Part::Lit(text.to_string())]
    }
}

/// How a string is compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
}

/// Puts the wildcards a mode implies around a string.
pub fn with_mode(mut parts: Vec<Part>, mode: Mode) -> Vec<Part> {
    if matches!(mode, Mode::Contains | Mode::EndsWith) && parts.first() != Some(&Part::Star) {
        parts.insert(0, Part::Star);
    }
    if matches!(mode, Mode::Contains | Mode::StartsWith) && parts.last() != Some(&Part::Star) {
        parts.push(Part::Star);
    }
    parts
}

#[derive(Debug, Clone)]
pub enum Shape {
    /// Any value at all.
    Any,
    Equals(String),
    Starts(String),
    Ends(String),
    Contains(String),
    /// Wildcards inside the string.
    Wild(Regex),
}

/// A test of one string. Unless `cased`, the needle is held in lower case
/// and is compared with the value in lower case.
#[derive(Debug, Clone)]
pub struct StrTest {
    pub shape: Shape,
    pub cased: bool,
}

impl StrTest {
    pub fn new(parts: &[Part], cased: bool) -> Result<StrTest, String> {
        let fold = |s: &str| {
            if cased {
                s.to_string()
            } else {
                s.to_lowercase()
            }
        };
        let shape = match parts {
            [] => Shape::Equals(String::new()),
            [Part::Star] => Shape::Any,
            [Part::Lit(s)] => Shape::Equals(fold(s)),
            [Part::Lit(s), Part::Star] => Shape::Starts(fold(s)),
            [Part::Star, Part::Lit(s)] => Shape::Ends(fold(s)),
            [Part::Star, Part::Lit(s), Part::Star] => Shape::Contains(fold(s)),
            _ => {
                // The flags are written into the pattern, so that the
                // pattern alone says what it matches.
                let mut pattern = String::from(if cased { "(?s)^" } else { "(?si)^" });
                for part in parts {
                    match part {
                        Part::Lit(s) => pattern.push_str(&regex::escape(s)),
                        Part::Star => pattern.push_str(".*"),
                        Part::Question => pattern.push('.'),
                    }
                }
                pattern.push('$');
                let regex = RegexBuilder::new(&pattern)
                    .size_limit(REGEX_BYTES)
                    .build()
                    .map_err(|e| format!("the pattern is too large or malformed: {e}"))?;
                Shape::Wild(regex)
            }
        };
        Ok(StrTest { shape, cased })
    }

    /// Whether this needs the value in lower case.
    pub fn folds(&self) -> bool {
        !self.cased && !matches!(self.shape, Shape::Any | Shape::Wild(_))
    }

    /// Tests a value. `lower` is the value in lower case, which is read only
    /// if [`folds`](Self::folds).
    pub fn matches(&self, value: &str, lower: &str) -> bool {
        let hay = if self.cased { value } else { lower };
        match &self.shape {
            Shape::Any => true,
            Shape::Equals(s) => hay == s,
            Shape::Starts(s) => hay.starts_with(s.as_str()),
            Shape::Ends(s) => hay.ends_with(s.as_str()),
            Shape::Contains(s) => hay.contains(s.as_str()),
            Shape::Wild(regex) => regex.is_match(value),
        }
    }

    /// What tells this test from another, for keeping one of each.
    pub fn key(&self) -> String {
        let (kind, text) = match &self.shape {
            Shape::Any => ("any", ""),
            Shape::Equals(s) => ("eq", s.as_str()),
            Shape::Starts(s) => ("starts", s.as_str()),
            Shape::Ends(s) => ("ends", s.as_str()),
            Shape::Contains(s) => ("contains", s.as_str()),
            Shape::Wild(regex) => ("wild", regex.as_str()),
        };
        format!("{kind}:{}:{text}", self.cased as u8)
    }
}

/// A regular expression of a rule's own (`|re`), found anywhere in a value.
/// Its flags are written into it, so that two tests with one expression and
/// different flags are two tests.
pub fn regex(pattern: &str, flags: &[char]) -> Result<Regex, String> {
    let mut letters: Vec<char> = flags
        .iter()
        .copied()
        .filter(|flag| matches!(flag, 'i' | 'm' | 's'))
        .collect();
    letters.sort_unstable();
    letters.dedup();
    let letters: String = letters.into_iter().collect();
    let whole = match letters.is_empty() {
        true => pattern.to_string(),
        false => format!("(?{letters}){pattern}"),
    };
    RegexBuilder::new(&whole)
        .size_limit(REGEX_BYTES)
        .build()
        .map_err(|e| format!("the regular expression {pattern:?} cannot be used: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lit(s: &str) -> Part {
        Part::Lit(s.to_string())
    }

    #[test]
    fn a_backslash_is_plain_except_before_a_wildcard_or_another() {
        assert_eq!(parts(r"C:\Windows\cmd.exe"), [lit(r"C:\Windows\cmd.exe")]);
        assert_eq!(parts(r"a\*b"), [lit("a*b")]);
        assert_eq!(parts(r"a\?"), [lit("a?")]);
        // A backslash, then a wildcard.
        assert_eq!(parts(r"a\\*"), [lit(r"a\"), Part::Star]);
        // A backslash, then a plain star.
        assert_eq!(parts(r"a\\\*"), [lit(r"a\*")]);
        assert_eq!(parts(r"\\server\share"), [lit(r"\server\share")]);
        assert_eq!(parts("a\\"), [lit("a\\")]);
        assert_eq!(
            parts("a**b?"),
            [lit("a"), Part::Star, lit("b"), Part::Question]
        );
        assert_eq!(parts(""), []);
    }

    fn test(pattern: &str, mode: Mode, cased: bool) -> StrTest {
        StrTest::new(&with_mode(parts(pattern), mode), cased).unwrap()
    }

    fn hit(t: &StrTest, value: &str) -> bool {
        t.matches(value, &value.to_lowercase())
    }

    #[test]
    fn strings_are_compared_without_case_unless_asked() {
        let t = test("Admin", Mode::Equals, false);
        assert!(hit(&t, "ADMIN") && hit(&t, "admin") && !hit(&t, "administrator"));
        let t = test("Admin", Mode::Equals, true);
        assert!(hit(&t, "Admin") && !hit(&t, "admin"));
        let t = test("PowerShell", Mode::Contains, false);
        assert!(hit(&t, r"C:\WINDOWS\powershell.exe -enc") && !hit(&t, "pwsh"));
        let t = test(".EXE", Mode::EndsWith, false);
        assert!(hit(&t, "a.exe") && !hit(&t, "a.exe "));
        let t = test("cmd", Mode::StartsWith, false);
        assert!(hit(&t, "CMD /c") && !hit(&t, "a cmd"));
        let t = test("ÉCOLE", Mode::Equals, false);
        assert!(hit(&t, "école"));
    }

    #[test]
    fn wildcards_inside_a_string_span_what_they_say() {
        let t = test("a*b?c", Mode::Equals, false);
        assert!(hit(&t, "aXXbYc") && hit(&t, "ABzC") && !hit(&t, "abc") && !hit(&t, "aXbYcZ"));
        // A star spans lines, as a value may hold them.
        assert!(hit(&t, "a\nb\nc"));
        let t = test("*", Mode::Equals, false);
        assert!(hit(&t, "") && hit(&t, "anything"));
        let t = test("", Mode::Equals, false);
        assert!(hit(&t, "") && !hit(&t, "x"));
        // What a regular expression would read as its own is plain here.
        let t = test("a.b*(c)", Mode::Equals, false);
        assert!(hit(&t, "a.bZZ(c)") && !hit(&t, "aXb(c)"));
        let t = test("a*b", Mode::Contains, true);
        assert!(hit(&t, "xxaYYbxx") && !hit(&t, "xxAYYBxx"));
    }

    #[test]
    fn a_rule_s_own_expression_is_found_anywhere() {
        let r = regex("^fail(ed)? pass", &['i']).unwrap();
        assert!(r.is_match("Failed password") && !r.is_match("a failed password"));
        // The flags are part of what the expression is.
        assert_ne!(r.as_str(), regex("^fail(ed)? pass", &[]).unwrap().as_str());
        assert_eq!(
            regex("a", &['s', 'i', 'i']).unwrap().as_str(),
            regex("a", &['i', 's']).unwrap().as_str()
        );
        let r = regex("^b.c$", &['m', 's']).unwrap();
        assert!(r.is_match("a\nb\nc\nd") && !regex("^b.c$", &['m']).unwrap().is_match("a\nb\nc"));
        assert!(regex("(", &[]).is_err());
        // One that would be enormous is refused, not built.
        assert!(regex("(a{1000}){1000}{1000}", &[]).is_err());
    }
}
