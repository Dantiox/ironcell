// SPDX-License-Identifier: AGPL-3.0-only
//! Empty schema-10 fence only. No runtime can create or populate a ledger.
use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EmptyNumericLedger {}

pub(super) fn present<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<EmptyNumericLedger>, D::Error> {
    // Explicit null, an array or a populated object are not absence.
    // serde struct deserialization can accept a positional sequence, so
    // require the representation to be exactly an empty JSON object.
    struct Empty;
    impl<'de> Visitor<'de> for Empty {
        type Value = Option<EmptyNumericLedger>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an empty numeric remap ledger object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            if map.next_key::<serde::de::IgnoredAny>()?.is_some() {
                return Err(A::Error::custom("numeric remap ledger must be empty"));
            }
            Ok(Some(EmptyNumericLedger {}))
        }
    }
    deserializer.deserialize_map(Empty)
}

// Validate the original byte stream against a single canonical semantic tree
// produced from the typed state. Consuming each map key exactly once rejects
// duplicate keys, unknown fields and ignored nested metadata; consuming each
// sequence element rejects extra/missing elements (including set duplicates).
// No additional raw Value tree is materialized; serde_json retains its normal
// recursion bound, and read_state already enforces the 64MiB file bound.
struct Expected(Value);

impl<'de> DeserializeSeed<'de> for Expected {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}
impl Expected {
    fn equal<E: Error>(self, observed: Value) -> Result<(), E> {
        if self.0 == observed {
            Ok(())
        } else {
            Err(E::custom("noncanonical schema-10 state"))
        }
    }
}
impl<'de> Visitor<'de> for Expected {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the canonical typed schema-10 state")
    }
    fn visit_bool<E: Error>(self, v: bool) -> Result<(), E> {
        self.equal(Value::Bool(v))
    }
    fn visit_i64<E: Error>(self, v: i64) -> Result<(), E> {
        self.equal(Value::from(v))
    }
    fn visit_u64<E: Error>(self, v: u64) -> Result<(), E> {
        self.equal(Value::from(v))
    }
    fn visit_f64<E: Error>(self, v: f64) -> Result<(), E> {
        let number = serde_json::Number::from_f64(v).ok_or_else(|| E::custom("invalid number"))?;
        self.equal(Value::Number(number))
    }
    fn visit_str<E: Error>(self, v: &str) -> Result<(), E> {
        if self.0.as_str() == Some(v) {
            Ok(())
        } else {
            Err(E::custom("noncanonical schema-10 string"))
        }
    }
    fn visit_unit<E: Error>(self) -> Result<(), E> {
        self.equal(Value::Null)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let Value::Object(mut expected) = self.0 else {
            return Err(A::Error::custom("unexpected state object"));
        };
        while let Some(key) = map.next_key::<String>()? {
            let value = expected
                .remove(&key)
                .ok_or_else(|| A::Error::custom("duplicate or unknown state field"))?;
            map.next_value_seed(Expected(value))?;
        }
        if !expected.is_empty() {
            return Err(A::Error::custom("missing canonical state field"));
        }
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let Value::Array(expected) = self.0 else {
            return Err(A::Error::custom("unexpected state array"));
        };
        for value in expected {
            if seq.next_element_seed(Expected(value))?.is_none() {
                return Err(A::Error::custom("missing state element"));
            }
        }
        if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
            return Err(A::Error::custom("extra state element"));
        }
        Ok(())
    }
}
pub(super) fn check_canonical(bytes: &[u8], state: &super::PersistedState) -> anyhow::Result<()> {
    let canonical = serde_json::to_value(state)
        .map_err(|_| anyhow::anyhow!("could not project canonical schema-10 state"))?;
    let mut de = serde_json::Deserializer::from_slice(bytes);
    Expected(canonical)
        .deserialize(&mut de)
        .and_then(|_| de.end())
        .map_err(|_| {
            anyhow::anyhow!(
                "schema-10 state is not canonical or contains duplicate or unknown metadata"
            )
        })
}
