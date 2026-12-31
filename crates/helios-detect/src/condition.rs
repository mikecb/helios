//! A rule's condition: how its selections combine.

/// A condition, over selections by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    And(Vec<Condition>),
    Or(Vec<Condition>),
    Not(Box<Condition>),
    /// One selection.
    Selection(String),
    /// `1 of pattern`: any selection whose name the pattern fits.
    OneOf(String),
    /// `all of pattern`.
    AllOf(String),
}

/// How deep brackets and `not` may go. A rule is written by someone else.
const MOST_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Open,
    Close,
    Word(String),
}

fn tokens(text: &str) -> Result<Vec<Token>, String> {
    let mut out = Vec::new();
    let mut word = String::new();
    for c in text.chars() {
        match c {
            '(' | ')' => {
                if !word.is_empty() {
                    out.push(Token::Word(std::mem::take(&mut word)));
                }
                out.push(if c == '(' { Token::Open } else { Token::Close });
            }
            '|' => {
                return Err(
                    "a condition with `|` counts over events; that is a correlation, which \
                     Helios does not run yet"
                        .to_string(),
                );
            }
            c if c.is_whitespace() => {
                if !word.is_empty() {
                    out.push(Token::Word(std::mem::take(&mut word)));
                }
            }
            c => word.push(c),
        }
    }
    if !word.is_empty() {
        out.push(Token::Word(word));
    }
    Ok(out)
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }

    fn word(&self, word: &str) -> bool {
        matches!(self.peek(), Some(Token::Word(w)) if w.eq_ignore_ascii_case(word))
    }

    fn or(&mut self, depth: usize) -> Result<Condition, String> {
        let mut all = vec![self.and(depth)?];
        while self.word("or") {
            self.at += 1;
            all.push(self.and(depth)?);
        }
        Ok(if all.len() == 1 {
            all.remove(0)
        } else {
            Condition::Or(all)
        })
    }

    fn and(&mut self, depth: usize) -> Result<Condition, String> {
        let mut all = vec![self.not(depth)?];
        while self.word("and") {
            self.at += 1;
            all.push(self.not(depth)?);
        }
        Ok(if all.len() == 1 {
            all.remove(0)
        } else {
            Condition::And(all)
        })
    }

    fn not(&mut self, depth: usize) -> Result<Condition, String> {
        if depth > MOST_DEPTH {
            return Err("the condition is nested too deeply".to_string());
        }
        if self.word("not") {
            self.at += 1;
            return Ok(Condition::Not(Box::new(self.not(depth + 1)?)));
        }
        match self.peek().cloned() {
            Some(Token::Open) => {
                self.at += 1;
                let inner = self.or(depth + 1)?;
                if self.peek() != Some(&Token::Close) {
                    return Err("a bracket in the condition is not closed".to_string());
                }
                self.at += 1;
                Ok(inner)
            }
            Some(Token::Word(word)) => {
                self.at += 1;
                let quantified = word == "1" || word.eq_ignore_ascii_case("all");
                if quantified && self.word("of") {
                    self.at += 1;
                    let Some(Token::Word(pattern)) = self.peek().cloned() else {
                        return Err(format!("`{word} of` is not followed by a name"));
                    };
                    self.at += 1;
                    return Ok(if word == "1" {
                        Condition::OneOf(pattern)
                    } else {
                        Condition::AllOf(pattern)
                    });
                }
                if ["and", "or", "of"]
                    .iter()
                    .any(|k| word.eq_ignore_ascii_case(k))
                {
                    return Err(format!("`{word}` is where a selection's name should be"));
                }
                Ok(Condition::Selection(word))
            }
            Some(Token::Close) => Err("a bracket in the condition closes nothing".to_string()),
            None => Err("the condition ends where a selection's name should be".to_string()),
        }
    }
}

/// Reads a condition such as `selection and not 1 of filter_*`.
pub fn parse(text: &str) -> Result<Condition, String> {
    let mut parser = Parser {
        tokens: tokens(text)?,
        at: 0,
    };
    if parser.tokens.is_empty() {
        return Err("the condition is empty".to_string());
    }
    let condition = parser.or(0)?;
    match parser.peek() {
        None => Ok(condition),
        Some(Token::Close) => Err("a bracket in the condition closes nothing".to_string()),
        Some(Token::Open) => Err("a bracket in the condition follows a name".to_string()),
        Some(Token::Word(word)) => Err(format!(
            "`{word}` follows a selection with no `and` or `or` between"
        )),
    }
}

/// Whether a selection's name fits a pattern of `1 of` or `all of`: `them`
/// is every selection, and `*` stands for any run of characters.
pub fn fits(pattern: &str, name: &str) -> bool {
    if pattern.eq_ignore_ascii_case("them") {
        // A name that begins with an underscore is kept out of `them`.
        return !name.starts_with('_');
    }
    let mut pieces = pattern.split('*');
    let first = pieces.next().unwrap_or("");
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let pieces: Vec<&str> = pieces.collect();
    let Some((last, middle)) = pieces.split_last() else {
        return rest.is_empty();
    };
    for piece in middle {
        match rest.find(piece) {
            Some(at) => rest = &rest[at + piece.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Condition::*;

    fn sel(name: &str) -> Condition {
        Selection(name.to_string())
    }

    #[test]
    fn and_binds_tighter_than_or_and_not_tighter_than_both() {
        assert_eq!(parse("selection").unwrap(), sel("selection"));
        assert_eq!(
            parse("a or b and not c").unwrap(),
            Or(vec![sel("a"), And(vec![sel("b"), Not(Box::new(sel("c")))])])
        );
        assert_eq!(
            parse("(a or b) and c").unwrap(),
            And(vec![Or(vec![sel("a"), sel("b")]), sel("c")])
        );
        assert_eq!(
            parse("selection AND NOT 1 of filter_*").unwrap(),
            And(vec![
                sel("selection"),
                Not(Box::new(OneOf("filter_*".into())))
            ])
        );
        assert_eq!(parse("all of them").unwrap(), AllOf("them".into()));
        assert_eq!(
            parse("not not a").unwrap(),
            Not(Box::new(Not(Box::new(sel("a")))))
        );
        // A selection may be named as a quantifier is, where nothing follows.
        assert_eq!(parse("all and 1").unwrap(), And(vec![sel("all"), sel("1")]));
    }

    #[test]
    fn what_is_not_a_condition_is_refused_with_the_reason() {
        for (text, says) in [
            ("", "empty"),
            ("a and", "ends where"),
            ("a b", "follows a selection"),
            ("(a", "not closed"),
            ("a)", "closes nothing"),
            ("and a", "should be"),
            ("1 of", "not followed"),
            ("selection | count() > 5", "correlation"),
            ("a (b)", "follows a name"),
        ] {
            let why = parse(text).unwrap_err();
            assert!(why.contains(says), "{text:?}: {why}");
        }
        let deep = format!("{}a{}", "(".repeat(100), ")".repeat(100));
        assert!(parse(&deep).unwrap_err().contains("too deeply"));
        assert!(parse(&"not ".repeat(100_000)).is_err());
    }

    #[test]
    fn a_pattern_names_selections_by_their_names() {
        assert!(fits("them", "selection") && !fits("them", "_hidden"));
        assert!(fits("filter_*", "filter_admin") && fits("filter_*", "filter_"));
        assert!(!fits("filter_*", "selection") && !fits("filter", "filter_x"));
        assert!(fits("*_main_*", "sel_main_1") && !fits("*_main_*", "sel_main"));
        assert!(fits("a*b*c", "aXbXc") && !fits("a*b*c", "aXcXb"));
        assert!(fits("selection", "selection"));
    }
}
