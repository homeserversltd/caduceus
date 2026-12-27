//! Keep credential redaction aware of the original JSON carrier bytes.
use serde_json::Value;

// keyman::REDACTED is private to its module; this is the gate's marker.
pub(crate) const ADMINISTRATIVE_PIN_REDACTED: &str = "[REDACTED]";

pub(crate) fn strip_administrative_flags(body: &mut Value) -> bool {
    let Some(object) = body.as_object_mut() else {
        return false;
    };
    let removed_pin = {
        let Some(flags) = object.get_mut("flags").and_then(Value::as_object_mut) else {
            return false;
        };
        let Some(exousia) = flags.get_mut("exousia").and_then(Value::as_object_mut) else {
            return false;
        };
        exousia.remove("pin").is_some()
    };
    if !removed_pin {
        return false;
    }

    if object
        .get("flags")
        .and_then(Value::as_object)
        .and_then(|flags| flags.get("exousia"))
        .and_then(Value::as_object)
        .is_some_and(|container| container.is_empty())
    {
        if let Some(flags) = object.get_mut("flags").and_then(Value::as_object_mut) {
            flags.remove("exousia");
        }
    }
    if object
        .get("flags")
        .and_then(Value::as_object)
        .is_some_and(|container| container.is_empty())
    {
        object.remove("flags");
    }
    true
}

pub(super) fn redact_administrative_pin(body: &mut Value) -> bool {
    let Some(pin) = body
        .pointer_mut("/flags/exousia/pin")
    else {
        return false;
    };
    *pin = Value::String(ADMINISTRATIVE_PIN_REDACTED.to_owned());
    true
}

/// What one pass over a body's raw bytes sees that its parsed value hides:
/// a PIN carrier, flags.exousia.pin, in any member, including a member the
/// parsed value drops because a later member reuses its key.
#[derive(Default)]
pub(super) struct RawCarrierScan {
    pub(super) pin_carried: bool,
}

#[derive(Clone, Copy)]
enum CarrierDepth {
    Root,
    Flags,
    Exousia,
    Elsewhere,
}

struct CarrierSeed<'a> {
    scan: &'a mut RawCarrierScan,
    depth: CarrierDepth,
}

impl<'de> serde::de::DeserializeSeed<'de> for CarrierSeed<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for CarrierSeed<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq
            .next_element_seed(CarrierSeed {
                scan: &mut *self.scan,
                depth: CarrierDepth::Elsewhere,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            let depth = match (self.depth, key.as_str()) {
                (CarrierDepth::Root, "flags") => CarrierDepth::Flags,
                (CarrierDepth::Flags, "exousia") => CarrierDepth::Exousia,
                (CarrierDepth::Exousia, "pin") => {
                    self.scan.pin_carried = true;
                    CarrierDepth::Elsewhere
                }
                _ => CarrierDepth::Elsewhere,
            };
            map.next_value_seed(CarrierSeed {
                scan: &mut *self.scan,
                depth,
            })?;
        }
        Ok(())
    }
}

/// Scans the raw request body once; None when the bytes are not one JSON value.
pub(super) fn scan_raw_carrier(bytes: &[u8]) -> Option<RawCarrierScan> {
    let mut scan = RawCarrierScan::default();
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    serde::de::DeserializeSeed::deserialize(
        CarrierSeed {
            scan: &mut scan,
            depth: CarrierDepth::Root,
        },
        &mut deserializer,
    )
    .ok()?;
    deserializer.end().ok()?;
    Some(scan)
}

/// Lays the redaction literal in the PIN carrier of the parsed body, building
/// flags and exousia when the kept member lacks them; false when a step of the
/// carrier path is not an object.
pub(super) fn lay_redaction_literal(body: &mut Value) -> bool {
    let Some(object) = body.as_object_mut() else {
        return false;
    };
    let flags = object
        .entry("flags")
        .or_insert_with(|| Value::Object(Default::default()));
    let Some(flags) = flags.as_object_mut() else {
        return false;
    };
    let exousia = flags
        .entry("exousia")
        .or_insert_with(|| Value::Object(Default::default()));
    let Some(exousia) = exousia.as_object_mut() else {
        return false;
    };
    exousia.insert(
        "pin".to_owned(),
        Value::String(ADMINISTRATIVE_PIN_REDACTED.to_owned()),
    );
    true
}
