//! Generated text for the `inputRandom*` commands.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use crate::parser::RandomInput;

pub(crate) const FIRST_NAMES: &[&str] = &[
    "Alex", "Amara", "Ben", "Chloe", "Daniel", "Elena", "Felix", "Grace", "Hana", "Ivan", "Jonas",
    "Kira", "Leo", "Maya", "Nora", "Omar", "Priya", "Quinn", "Rosa", "Sam", "Tara", "Victor",
    "Wendy", "Yusuf", "Zoe",
];

pub(crate) const LAST_NAMES: &[&str] = &[
    "Adams", "Baker", "Carter", "Diaz", "Evans", "Fischer", "Garcia", "Hughes", "Ito", "Jensen",
    "Khan", "Lopez", "Meyer", "Nguyen", "Olsen", "Patel", "Reed", "Silva", "Turner", "Usman",
    "Vargas", "Walker", "Young", "Zimmer",
];

pub(crate) const CITIES: &[&str] = &[
    "Accra",
    "Amsterdam",
    "Auckland",
    "Berlin",
    "Bogota",
    "Boston",
    "Cairo",
    "Chicago",
    "Dublin",
    "Hanoi",
    "Helsinki",
    "Istanbul",
    "Jakarta",
    "Lagos",
    "Lima",
    "Lisbon",
    "Madrid",
    "Melbourne",
    "Montreal",
    "Mumbai",
    "Nairobi",
    "Osaka",
    "Oslo",
    "Prague",
    "Seattle",
    "Seoul",
    "Toronto",
    "Vienna",
    "Warsaw",
];

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const LETTERS_AND_DIGITS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// The SplitMix64 generator. Good for test data, not for secrets.
#[derive(Debug, Clone)]
pub(crate) struct Random(u64);

impl Random {
    /// The same `seed` always gives the same values. Without one they differ on every run.
    pub fn new(seed: Option<u64>) -> Self {
        // The standard library seeds the hashers of its maps with random keys.
        Self(seed.unwrap_or_else(|| RandomState::new().build_hasher().finish()))
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// At least 0 and less than 1.
    pub fn fraction(&mut self) -> f64 {
        const STEPS: u64 = 1 << f64::MANTISSA_DIGITS;
        (self.next() % STEPS) as f64 / STEPS as f64
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[(self.next() % items.len() as u64) as usize]
    }

    fn text(&mut self, alphabet: &[u8], length: u32) -> String {
        (0..length)
            .map(|_| char::from(*self.pick(alphabet)))
            .collect()
    }

    pub fn generate(&mut self, input: RandomInput) -> String {
        match input {
            RandomInput::Text { length } => self.text(LETTERS_AND_DIGITS, length),
            RandomInput::Number { length } => {
                // No leading zero, which number fields drop.
                let first = self.text(b"123456789", length.min(1));
                first + &self.text(b"0123456789", length.saturating_sub(1))
            }
            RandomInput::Email => format!("{}@example.com", self.text(LOWERCASE, 12)),
            RandomInput::PersonName => {
                format!("{} {}", self.pick(FIRST_NAMES), self.pick(LAST_NAMES))
            }
            RandomInput::CityName => (*self.pick(CITIES)).to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_have_the_requested_shape() {
        let mut random = Random::new(Some(7));
        for length in [1, 8, 100] {
            let text = random.generate(RandomInput::Text { length });
            assert_eq!(text.len(), length as usize);
            assert!(text.bytes().all(|b| b.is_ascii_alphanumeric()));
            let number = random.generate(RandomInput::Number { length });
            assert_eq!(number.len(), length as usize);
            assert!(number.bytes().all(|b| b.is_ascii_digit()) && !number.starts_with('0'));
        }
        assert!(
            random
                .generate(RandomInput::Email)
                .ends_with("@example.com")
        );
        assert_eq!(
            random.generate(RandomInput::PersonName).split(' ').count(),
            2
        );
        assert!(CITIES.contains(&random.generate(RandomInput::CityName).as_str()));
    }

    #[test]
    fn a_seed_makes_values_repeatable() {
        let value = |seed| Random::new(seed).generate(RandomInput::Text { length: 20 });
        assert_eq!(value(Some(1)), value(Some(1)));
        assert_ne!(value(Some(1)), value(Some(2)));
        assert_ne!(value(None), value(None));
    }
}
