//! Check structure before Karet builds its JSON tree. Object keys count as nodes.
use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use std::{collections::HashSet, fmt};

pub const NODES: usize = 1024;
pub const LEVELS: usize = 12;
pub const TEXT: usize = 16 * 1024;
pub const ITEMS: usize = 128;

struct Walk<'a> {
    left: &'a mut usize,
    levels: usize,
}
impl Walk<'_> {
    fn count_node<E: Error>(&mut self) -> Result<(), E> {
        if self.levels == 0 || *self.left == 0 {
            return Err(E::custom("test tree budget"));
        }
        *self.left -= 1;
        Ok(())
    }

    fn child(&mut self) -> Walk<'_> {
        Walk {
            left: self.left,
            levels: self.levels - 1,
        }
    }
}
impl<'de> DeserializeSeed<'de> for Walk<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(mut self, d: D) -> Result<(), D::Error> {
        self.count_node()?;
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Walk<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON within the sample profile")
    }
    fn visit_unit<E: Error>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E: Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E: Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: Error>(self, s: &str) -> Result<(), E> {
        if s.len() > TEXT {
            return Err(E::custom("test text budget"));
        }
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        let mut count = 0;
        while seq.next_element_seed(self.child())?.is_some() {
            count += 1;
            if count > ITEMS {
                return Err(A::Error::custom("test list budget"));
            }
        }
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        // Compare decoded names before Value can collapse duplicate fields.
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            self.child().count_node()?;
            if key.len() > TEXT || keys.len() == ITEMS {
                return Err(A::Error::custom("test object budget"));
            }
            if !keys.insert(key) {
                return Err(A::Error::custom("duplicate object key"));
            }
            map.next_value_seed(self.child())?;
        }
        Ok(())
    }
}

pub fn check(bytes: &[u8]) -> serde_json::Result<()> {
    let mut d = serde_json::Deserializer::from_slice(bytes);
    let mut left = NODES;
    Walk {
        left: &mut left,
        levels: LEVELS,
    }
    .deserialize(&mut d)?;
    d.end()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    #[test]
    fn check_the_inclusive_structure_limits() {
        let accepted = |v: Value| check(&serde_json::to_vec(&v).unwrap()).is_ok();
        for extra in [0, 1] {
            assert_eq!(accepted(json!("x".repeat(TEXT + extra))), extra == 0);
            assert_eq!(accepted(json!(vec![true; ITEMS + extra])), extra == 0);
            let fields = (0..ITEMS + extra)
                .map(|i| (i.to_string(), Value::Null))
                .collect();
            assert_eq!(accepted(Value::Object(fields)), extra == 0);
            let mut tree = Value::Null;
            for _ in 1..LEVELS + extra {
                tree = Value::Array(vec![tree]);
            }
            assert_eq!(accepted(tree), extra == 0);
            // One root + eight groups + their scalar leaves.
            let mut groups = vec![vec![1; 127]; 8];
            groups[0].truncate(NODES + extra - 1 - 8 - 7 * 127);
            assert_eq!(accepted(json!(groups)), extra == 0);
        }
    }
}
