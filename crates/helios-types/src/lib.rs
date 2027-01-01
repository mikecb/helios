//! The types every other crate shares.

use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;

/// How the bytes of a record are to be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// One JSON value.
    Json,
    /// One syslog message, RFC 5424 or RFC 3164.
    Syslog,
    /// Free text with no structure known.
    Text,
    /// Not a record anybody sent: a note Helios writes in its own log of
    /// events another node committed, for it to take (DESIGN 15). No
    /// receiver makes one, and none has a name to be asked for by.
    Follow,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Json => "json",
            Format::Syslog => "syslog",
            Format::Text => "text",
            Format::Follow => "follow",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "json" => Some(Format::Json),
            "syslog" => Some(Format::Syslog),
            "text" => Some(Format::Text),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Format::Json => 1,
            Format::Syslog => 2,
            Format::Text => 3,
            Format::Follow => 4,
        }
    }

    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Format::Json),
            2 => Some(Format::Syslog),
            3 => Some(Format::Text),
            4 => Some(Format::Follow),
            _ => None,
        }
    }
}

/// One thing as received. Never changed after this point (DESIGN 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub dataset: String,
    /// Who sent it: a name the sender gave, or its address.
    pub source: String,
    /// Microseconds since the Unix epoch, UTC, by Helios's clock.
    pub received_at: i64,
    pub format: Format,
    pub body: Bytes,
}

impl Record {
    /// Bytes this record costs to hold, for batching and backpressure.
    pub fn size(&self) -> usize {
        self.body.len() + self.dataset.len() + self.source.len() + 16
    }
}

pub fn now_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

/// A dataset name is 1 to 64 of `a-z 0-9 _ . -`, starting with a letter or digit.
/// It appears in paths and in SQL, so nothing else is let through.
pub fn valid_dataset(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes[0].is_ascii_alphanumeric()
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dataset_names() {
        for ok in ["okta", "cloudtrail", "a", "dns.query", "vpc-flow_2", "0day"] {
            assert!(valid_dataset(ok), "{ok}");
        }
        for bad in [
            "",
            "Okta",
            "a b",
            "../x",
            "a/b",
            ".hidden",
            "-x",
            &"a".repeat(65),
        ] {
            assert!(!valid_dataset(bad), "{bad}");
        }
    }

    #[test]
    fn format_round_trip() {
        for f in [Format::Json, Format::Syslog, Format::Text] {
            assert_eq!(Format::from_u8(f.as_u8()), Some(f));
        }
        assert_eq!(Format::from_u8(0), None);
    }
}

/// How far a record's own time may be from the time it was received and still
/// be used. Outside that, the time received is used and the reason recorded.
///
/// Tables are partitioned by the hour of event time, so without a bound one
/// sender could create a partition, and a file, for every hour it cared to name.
#[derive(Debug, Clone, Copy)]
pub struct TimeBounds {
    pub max_age_micros: i64,
    pub max_ahead_micros: i64,
}

/// What is recorded beside an event whose own time was not believed.
pub const TIME_OUT_OF_RANGE: &str = "event time out of range; time received used";

impl Default for TimeBounds {
    fn default() -> Self {
        const DAY: i64 = 86_400_000_000;
        Self {
            max_age_micros: 400 * DAY,
            max_ahead_micros: DAY,
        }
    }
}

impl TimeBounds {
    /// The time to file an event under: the time it claims, if it claims one
    /// within the bounds, and otherwise the time it was received. The second
    /// value says whether a claimed time was set aside.
    pub fn event_time(&self, claimed: Option<i64>, received_at: i64) -> (i64, bool) {
        match claimed {
            Some(t)
                if t >= received_at.saturating_sub(self.max_age_micros)
                    && t <= received_at.saturating_add(self.max_ahead_micros) =>
            {
                (t, false)
            }
            Some(_) => (received_at, true),
            None => (received_at, false),
        }
    }
}

/// One node's part of the deciding, where several nodes share it (DESIGN
/// 15): the `index`th of `of` equal parts, counted from nothing.
///
/// What is shared is named by a hash: a derivation's group by its key, a
/// file of events by its name. A node holds what its part of the hashes
/// names, so every group and every file is one node's and no two nodes'.
/// Written as people count, `2/3` being the second of three.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share {
    index: u32,
    of: u32,
}

/// Where an event as mapped says which nodes want it: the object and the
/// attribute (see [`Share::mark`]).
pub const WANTED_BY: (&str, &str) = ("helios", "wanted_by");

impl Share {
    /// All of it: the share of a node that shares with nobody.
    pub const WHOLE: Share = Share { index: 0, of: 1 };

    /// The most parts deciding is split into.
    pub const MOST: u32 = 32;

    /// What is written on an event by the node that took it, where the
    /// deciding is shared: which parts have a group the event belongs to,
    /// a bit each; above them in how many parts that is; and above that
    /// what says which derivations it was worked out for (`digest`, of
    /// which 25 bits are kept). So an event marked for another number of
    /// parts, or by a node that runs other derivations, says so itself.
    pub fn mark(parts: u32, digest: u64, wanted: u64) -> i64 {
        debug_assert!((2..=Share::MOST).contains(&parts));
        let digest = digest & Share::DIGEST;
        ((digest << 38) | ((parts as u64) << Share::MOST) | (wanted & Share::every())) as i64
    }

    const DIGEST: u64 = (1 << 25) - 1;

    /// Every part there could be.
    pub const fn every() -> u64 {
        (1 << Share::MOST) - 1
    }

    /// The bit of the part a hash falls in, of so many.
    pub fn bit(parts: u32, hash: u64) -> u64 {
        1 << (hash % parts as u64)
    }

    /// Whether this node, running the derivations `digest` is of, is to
    /// read an event so marked. One with no mark, or marked for another
    /// number of parts or for other derivations, may be anybody's, and is
    /// read.
    pub fn wants(&self, mark: Option<i64>, digest: u64) -> bool {
        let Some(mark) = mark else {
            return true;
        };
        let mark = mark as u64;
        mark >> 38 != digest & Share::DIGEST
            || (mark >> Share::MOST) & 0x3f != self.of as u64
            || mark & (1 << self.index) != 0
    }

    pub fn is_whole(&self) -> bool {
        self.of == 1
    }

    /// How many parts there are.
    pub fn of(&self) -> u32 {
        self.of
    }

    /// Which of them this is, the first being 1.
    pub fn which(&self) -> u32 {
        self.index + 1
    }

    /// The bit of this part, among those that want an event.
    pub fn its_bit(&self) -> u64 {
        1 << self.index
    }

    /// Whether what a hash names is this node's.
    pub fn holds(&self, hash: u64) -> bool {
        hash % self.of as u64 == self.index as u64
    }

    /// The hash of what some parts name, the same on every node and in
    /// every version: the parts in order, each ended, so that `ab` and `c`
    /// are not `a` and `bc`.
    pub fn hash<'a>(parts: impl IntoIterator<Item = &'a str>) -> u64 {
        // FNV-1a, then mixed, so that its low bits are as good as its high.
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        let mut take = |byte: u8| {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        };
        for part in parts {
            part.bytes().for_each(&mut take);
            take(0x1f);
        }
        hash ^= hash >> 33;
        hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
        hash ^= hash >> 33;
        hash = hash.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        hash ^ (hash >> 33)
    }
}

impl Default for Share {
    fn default() -> Self {
        Share::WHOLE
    }
}

impl std::fmt::Display for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.index + 1, self.of)
    }
}

impl std::str::FromStr for Share {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let wrong = || {
            format!(
                "{text:?} is not a share: it is written 2/3, the second of three, and there \
                 are at most {} of them",
                Share::MOST
            )
        };
        let (which, of) = text.trim().split_once('/').ok_or_else(wrong)?;
        let which: u32 = which.trim().parse().map_err(|_| wrong())?;
        let of: u32 = of.trim().parse().map_err(|_| wrong())?;
        if which == 0 || which > of || of > Share::MOST {
            return Err(wrong());
        }
        Ok(Share {
            index: which - 1,
            of,
        })
    }
}

#[cfg(test)]
mod share_tests {
    #[test]
    fn an_event_says_which_parts_want_it_and_of_how_many() {
        use super::Share;
        let share = |text: &str| text.parse::<Share>().unwrap();
        let (first, third) = (share("1/3"), share("3/3"));
        let ours = 0xfeed_f00d_dead_beef;
        // A hash falls in one part, and that part's bit is the one set.
        for hash in [0u64, 1, 2, 3, 1_000_003, u64::MAX] {
            let mark = Share::mark(3, ours, Share::bit(3, hash));
            assert!(mark >= 0);
            for which in ["1/3", "2/3", "3/3"] {
                let one = share(which);
                assert_eq!(
                    one.wants(Some(mark), ours),
                    one.holds(hash),
                    "{which} {hash}"
                );
            }
        }
        // Wanted by nobody, and by all.
        assert!(!first.wants(Some(Share::mark(3, ours, 0)), ours));
        assert!(third.wants(Some(Share::mark(3, ours, Share::every())), ours));
        // No mark, one made for another number of parts, and one made by
        // a node that runs other derivations: all are read.
        assert!(first.wants(None, ours));
        assert!(first.wants(Some(Share::mark(4, ours, 0)), ours));
        assert!(first.wants(Some(Share::mark(3, ours ^ 1, 0)), ours));
        // The most parts there can be still fit, with their number.
        let last = share("32/32");
        assert!(last.wants(Some(Share::mark(32, ours, 1 << 31)), ours));
        assert!(!last.wants(Some(Share::mark(32, ours, 1 << 30)), ours));
        assert!(Share::mark(32, u64::MAX, u64::MAX) >= 0);
        assert!("33/33".parse::<Share>().is_err());
    }

    use super::Share;

    #[test]
    fn a_share_is_written_as_people_count_and_every_hash_is_one_nodes() {
        let shares: Vec<Share> = ["1/3", "2/3", " 3 / 3 "]
            .iter()
            .map(|text| text.parse().unwrap())
            .collect();
        assert_eq!(shares[1].to_string(), "2/3");
        assert!(!shares[0].is_whole() && Share::WHOLE.is_whole());
        for wrong in ["", "3", "0/3", "4/3", "a/b", "1/33", "-1/2"] {
            assert!(wrong.parse::<Share>().is_err(), "{wrong}");
        }
        let mut held = [0usize; 3];
        for n in 0..3000 {
            let name = format!("user{n}");
            let hash = Share::hash([name.as_str(), "10.0.0.1"]);
            let holders: Vec<usize> = (0..3).filter(|at| shares[*at].holds(hash)).collect();
            assert_eq!(holders.len(), 1);
            held[holders[0]] += 1;
            assert!(Share::WHOLE.holds(hash));
        }
        // Near enough to thirds that no node is left with nothing to do.
        assert!(held.iter().all(|n| (800..1200).contains(n)), "{held:?}");
    }

    #[test]
    fn a_hash_is_of_the_parts_and_where_they_end_and_never_changes() {
        assert_ne!(Share::hash(["ab", "c"]), Share::hash(["a", "bc"]));
        assert_ne!(Share::hash(["a"]), Share::hash(["a", ""]));
        // Written down: a node that hashed otherwise would take what is
        // another's and leave what is its own.
        assert_eq!(Share::hash(["root", "10.0.0.1"]), 0xaaf1_077f_dee7_533a);
        assert_eq!(Share::hash([]), 0xefd0_1f60_ba99_2926);
    }
}
