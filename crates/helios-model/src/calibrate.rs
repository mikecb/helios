//! Where the line is: a model's scores mean nothing alone, so each is set
//! against the scores the same model gave to what was usual.

/// The scores that what was usual got.
#[derive(Debug, Clone, Default)]
pub struct Usual {
    sorted: Vec<f64>,
}

impl Usual {
    pub fn of(mut scores: Vec<f64>) -> Usual {
        scores.retain(|score| score.is_finite());
        scores.sort_by(f64::total_cmp);
        Usual { sorted: scores }
    }

    pub fn len(&self) -> usize {
        self.sorted.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sorted.is_empty()
    }

    /// The score that `beyond` of them are at or under: with 0.99, the
    /// one that ninety-nine in a hundred did not pass. With 1, the highest
    /// there was. `None` where there are fewer than `least`: too few to
    /// say what is usual, and a line drawn through them would be chance.
    pub fn line(&self, beyond: f64, least: usize) -> Option<f64> {
        if self.sorted.is_empty() || self.sorted.len() < least {
            return None;
        }
        let at = (beyond.clamp(0.0, 1.0) * self.sorted.len() as f64).ceil() as usize;
        Some(self.sorted[at.clamp(1, self.sorted.len()) - 1])
    }

    /// How many of them were under a score, of them all: 0.98 is a score
    /// higher than ninety-eight in a hundred.
    pub fn under(&self, score: f64) -> f64 {
        if self.sorted.is_empty() {
            return 0.0;
        }
        self.sorted.partition_point(|usual| *usual < score) as f64 / self.sorted.len() as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_line_is_the_score_that_so_many_did_not_pass() {
        let usual = Usual::of((1..=100).map(f64::from).collect());
        assert_eq!(usual.line(0.99, 10), Some(99.0));
        assert_eq!(usual.line(0.5, 10), Some(50.0));
        assert_eq!(usual.line(1.0, 10), Some(100.0));
        assert_eq!(usual.line(0.0, 10), Some(1.0));
        // Too few to draw one through.
        assert_eq!(usual.line(0.99, 101), None);
        assert_eq!(Usual::default().line(0.99, 0), None);
        assert_eq!(usual.under(99.5), 0.99);
        assert_eq!(usual.under(1.0), 0.0);
        assert_eq!(usual.under(1_000.0), 1.0);
        // What is not a number is not a score.
        assert_eq!(Usual::of(vec![f64::NAN, 2.0, f64::INFINITY]).len(), 1);
    }
}
