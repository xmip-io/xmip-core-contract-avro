//! Avro binary encoding, read by schema without keeping what is read.
//!
//! The decoder walks one datum and says whether the bytes are what the
//! schema says they are: every varint terminates, every length fits, every
//! string is UTF-8, every enum index and union branch is in range, every
//! block-encoded array and map ends with its zero count. Nothing is built,
//! which is what lets a Receive Location hold a megabyte container to its
//! schema without allocating one.
//!
//! The cursor, the base-128 varint and the zig-zag over it are codec's, the
//! estate's one of each; what is Avro's is the walk by schema, added to the
//! cursor as [`Datum`]. The encoders
//! below are the other half, small enough to keep with the decoder they
//! mirror: a test writes with them and a probe does too.

use codec::cursor::Cursor;
use codec::{depth, varint};
use contract::ContractError;

use crate::schema::{Parsed, Schema};
use contract::place::Place;

/// What reading an Avro datum adds to the byte cursor.
pub trait Datum<'a> {
    /// One zig-zag varint, at most ten bytes.
    ///
    /// # Errors
    /// A varint that does not terminate within ten bytes, or the end.
    fn long(&mut self) -> Result<i64, ContractError>;

    /// Length-prefixed bytes.
    ///
    /// # Errors
    /// A negative length, or one past the end.
    fn bytes(&mut self) -> Result<&'a [u8], ContractError>;

    /// A length-prefixed UTF-8 string.
    ///
    /// # Errors
    /// As [`Datum::bytes`], or bytes that are not UTF-8.
    fn string(&mut self) -> Result<&'a str, ContractError>;

    /// Walk one datum of `schema` at `place`, saying where it stopped being
    /// one. The place is spelled only then.
    ///
    /// # Errors
    /// The first departure, with the path to it.
    fn walk(
        &mut self,
        schema: &Schema,
        parsed: &Parsed,
        place: &Place<'_>,
    ) -> Result<(), ContractError>;
}

impl<'a> Datum<'a> for Cursor<'a> {
    fn long(&mut self) -> Result<i64, ContractError> {
        self.varint()
            .map(varint::unzigzag)
            .map_err(|error| ContractError::new(error.message))
    }

    fn bytes(&mut self) -> Result<&'a [u8], ContractError> {
        let length = length(self, "bytes")?;
        taken(self, length, "bytes")
    }

    #[expect(
        clippy::map_err_ignore,
        reason = "the walk places the refusal at its field; where inside the string the bytes \
                  went wrong is left out"
    )]
    fn string(&mut self) -> Result<&'a str, ContractError> {
        str::from_utf8(self.bytes()?).map_err(|_| ContractError::new("a string that is not UTF-8"))
    }

    fn walk(
        &mut self,
        schema: &Schema,
        parsed: &Parsed,
        place: &Place<'_>,
    ) -> Result<(), ContractError> {
        walk_at(self, schema, parsed, place, 0)
    }
}

/// `error` said where it was met: ` at order.lines[2]` after its message.
fn placed(mut error: ContractError, place: &Place<'_>) -> ContractError {
    error.message.push_str(" at ");
    error.message.push_str(&place.dotted());
    error
}

/// [`Datum::walk`] at `depth` levels down: a record's field, a union's
/// branch and an array's or map's item each go one deeper, and past
/// [`codec::depth::MAX_DEPTH`] the datum is refused, so a recursive schema
/// cannot be walked down the stack by the bytes.
fn walk_at(
    reader: &mut Cursor<'_>,
    schema: &Schema,
    parsed: &Parsed,
    place: &Place<'_>,
    depth: usize,
) -> Result<(), ContractError> {
    let at = |error: ContractError| placed(error, place);
    let said = |message: String| placed(ContractError::new(message), place);
    depth::within(depth, "an Avro datum").map_err(|deep| said(deep.message))?;
    // At most one past the cap `within` has just held `depth` to.
    let deeper = depth.saturating_add(1);
    match parsed.resolve(schema).map_err(at)? {
        Schema::Null => Ok(()),
        Schema::Boolean => match byte(reader, "a boolean").map_err(at)? {
            0 | 1 => Ok(()),
            other => Err(said(format!("a boolean that is {other}"))),
        },
        Schema::Int => {
            let value = reader.long().map_err(at)?;
            i32::try_from(value)
                .is_ok()
                .ok_or_else(|| said(format!("an int that is {value}")))
        }
        Schema::Long => reader.long().map(|_| ()).map_err(at),
        Schema::Float => taken(reader, 4, "a float").map(|_| ()).map_err(at),
        Schema::Double => taken(reader, 8, "a double").map(|_| ()).map_err(at),
        Schema::Bytes => reader.bytes().map(|_| ()).map_err(at),
        Schema::String => reader.string().map(|_| ()).map_err(at),
        Schema::Fixed { size, .. } => taken(reader, *size, "a fixed").map(|_| ()).map_err(at),
        Schema::Enum { symbols, .. } => {
            let index = reader.long().map_err(at)?;
            usize::try_from(index)
                .is_ok_and(|index| index < *symbols)
                .ok_or_else(|| said(format!("an enum index {index} of {symbols} symbols")))
        }
        Schema::Record { fields, .. } => {
            for (name, field) in fields {
                walk_at(reader, field, parsed, &place.field(name), deeper)?;
            }
            Ok(())
        }
        Schema::Union(branches) => {
            let index = reader.long().map_err(at)?;
            let (chosen, branch) = usize::try_from(index)
                .ok()
                .and_then(|i| Some((i, branches.get(i)?)))
                .ok_or_else(|| said(format!("a union branch {index} of {}", branches.len())))?;
            walk_at(reader, branch, parsed, &place.index(chosen), deeper)
        }
        Schema::Array(items) => {
            let empty = zero_width(items, parsed, deeper);
            blocks(reader, place, empty, |reader, ordinal| {
                walk_at(reader, items, parsed, &place.index(ordinal), deeper)
            })
        }
        Schema::Map(values) => blocks(reader, place, false, |reader, ordinal| {
            let key = reader.string().map_err(|error| {
                ContractError::new(format!("{error} at {} key {ordinal}", place.dotted()))
            })?;
            walk_at(reader, values, parsed, &place.entry(key), deeper)
        }),
        Schema::Reference(_) => Err(said("a reference to a reference".to_string())),
    }
}

/// Whether every datum of `schema` takes no bytes at all: `null`, a
/// `fixed` of size 0, and a record of nothing else. A schema takes no
/// bytes always or at least one always, since every other type writes a
/// byte; a reference that nests past the depth cap is said not to, and
/// the walk refuses it there.
fn zero_width(schema: &Schema, parsed: &Parsed, depth: usize) -> bool {
    if depth::within(depth, "an Avro schema").is_err() {
        return false;
    }
    match parsed.resolve(schema) {
        Ok(Schema::Null) => true,
        Ok(Schema::Fixed { size, .. }) => *size == 0,
        Ok(Schema::Record { fields, .. }) => fields
            .iter()
            .all(|(_, field)| zero_width(field, parsed, depth.saturating_add(1))),
        _ => false,
    }
}

/// The next `count` bytes, `what` naming them when they are not there.
#[expect(
    clippy::map_err_ignore,
    reason = "codec's refusal counts the bytes; the Party is told which Avro value ran out"
)]
fn taken<'a>(reader: &mut Cursor<'a>, count: usize, what: &str) -> Result<&'a [u8], ContractError> {
    reader
        .take(count)
        .map_err(|_| ContractError::new(format!("{what} runs past the end")))
}

/// The next byte, `what` naming it when it is not there.
fn byte(reader: &mut Cursor<'_>, what: &str) -> Result<u8, ContractError> {
    match *taken(reader, 1, what)? {
        [byte] => Ok(byte),
        _ => Err(ContractError::new(format!("{what} runs past the end"))),
    }
}

/// A length, non-negative.
#[expect(
    clippy::map_err_ignore,
    reason = "a TryFromIntError says only that the long did not fit, which the refusal says"
)]
fn length(reader: &mut Cursor<'_>, what: &str) -> Result<usize, ContractError> {
    let value = reader.long()?;
    usize::try_from(value).map_err(|_| ContractError::new(format!("{what} with a negative length")))
}

/// Block-encoded items: a count, optionally negative with a byte size after
/// it, the items, until a zero count.
///
/// Items that take a byte each end the loop with the bytes. Items that take
/// none (`empty`) are not walked, since there is nothing to walk; their
/// count is refused where it is above the bytes that remain, so a count of
/// `i64::MAX` is one refusal and never a loop.
fn blocks<'a>(
    reader: &mut Cursor<'a>,
    place: &Place<'_>,
    empty: bool,
    mut item: impl FnMut(&mut Cursor<'a>, usize) -> Result<(), ContractError>,
) -> Result<(), ContractError> {
    let at = |error: ContractError| placed(error, place);
    let mut ordinal = 0usize;
    loop {
        let count = reader.long().map_err(at)?;
        if count == 0 {
            return Ok(());
        }
        if count < 0 {
            length(reader, "a block").map_err(at)?;
        }
        let count = count.unsigned_abs();
        if empty {
            let remaining = reader.remaining().len();
            if u64::try_from(remaining).is_ok_and(|remaining| count > remaining) {
                return Err(at(ContractError::new(format!(
                    "a block of {count} items that take no bytes, where {remaining} bytes remain"
                ))));
            }
            ordinal = ordinal.saturating_add(usize::try_from(count).unwrap_or(usize::MAX));
            continue;
        }
        for _ in 0..count {
            item(reader, ordinal)?;
            ordinal = ordinal.saturating_add(1);
        }
    }
}

/// `value` as a zig-zag varint.
#[must_use]
pub fn encode_long(value: i64) -> Vec<u8> {
    varint::encode(varint::zigzag(value))
}

/// `bytes` with their length before them.
#[must_use]
pub fn encode_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().saturating_add(varint::MAX_LENGTH));
    bytes_into(&mut out, bytes);
    out
}

/// `text` as an Avro string.
#[must_use]
pub fn encode_string(text: &str) -> Vec<u8> {
    encode_bytes(text.as_bytes())
}

/// `value` as a zig-zag varint, after what `out` holds.
pub(crate) fn long_into(out: &mut Vec<u8>, value: i64) {
    varint::encode_into(out, varint::zigzag(value));
}

/// `bytes` with their length before them, after what `out` holds.
pub(crate) fn bytes_into(out: &mut Vec<u8>, bytes: &[u8]) {
    long_into(out, counted(bytes.len()));
    out.extend_from_slice(bytes);
}

/// A count of bytes or items as the long Avro writes it before them: what
/// memory holds is at most `isize::MAX`, which a long holds, so this never
/// saturates a count it could not write.
///
/// # Panics
/// Never on a target Xmip builds for: a `usize` there is at most 64 bits.
#[expect(
    clippy::expect_used,
    reason = "a count in memory is at most isize::MAX, which an i64 holds on every target"
)]
pub(crate) fn counted(count: usize) -> i64 {
    i64::try_from(count).expect("a count in memory should fit an Avro long")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_zigzag_both_ways() {
        for value in [0, -1, 1, -2, 2, 63, -64, 64, 300, i64::MAX, i64::MIN] {
            let bytes = encode_long(value);
            let mut reader = Cursor::new(&bytes);
            assert_eq!(
                reader.long().expect("an encoded long should read back"),
                value,
                "{value}"
            );
            assert!(reader.is_empty());
        }
        assert_eq!(encode_long(-1), [1]);
        assert_eq!(encode_long(1), [2]);
        assert_eq!(encode_long(64), [0x80, 0x01]);
        assert!(Cursor::new(&[0x80; 11]).long().is_err(), "eleven bytes");
        assert!(Cursor::new(&[0x80]).long().is_err(), "cut off");
    }

    #[test]
    fn a_datum_is_walked_by_its_schema_and_departures_are_placed() {
        let parsed =
            Parsed::parse(crate::schema::tests::ORDER).expect("the order schema should parse");
        let root = Place::Root;
        let order = root.field("order");
        let mut datum = encode_long(4711);
        datum.extend(encode_string("party-x"));
        datum.extend(encode_long(1)); // PAID
        datum.extend(encode_long(2)); // two lines
        for (sku, qty) in [("X001", 2), ("X002", 1)] {
            datum.extend(encode_string(sku));
            datum.extend(encode_long(qty));
            datum.extend(encode_bytes(&[0x03, 0xe8]));
        }
        datum.extend(encode_long(0)); // end of lines
        datum.extend(encode_long(1)); // note: string
        datum.extend(encode_string("rush"));
        datum.extend(encode_long(-1)); // one tag, sized block
        datum.extend(encode_long(5));
        datum.extend(encode_string("vip"));
        datum.push(1);
        datum.extend(encode_long(0));
        datum.extend([0u8; 16]); // hash
        datum.extend(encode_long(0)); // parent: null
        let mut reader = Cursor::new(&datum);
        reader
            .walk(&parsed.root, &parsed, &order)
            .expect("the order should be sound");
        assert!(reader.is_empty());
        assert_eq!(reader.position(), datum.len());

        let mut bad_enum = datum.clone();
        bad_enum[encode_long(4711).len() + encode_string("party-x").len()] = encode_long(2)[0];
        let error = Cursor::new(&bad_enum)
            .walk(&parsed.root, &parsed, &order)
            .expect_err("an enum index past its symbols should be refused");
        assert_eq!(
            error.message,
            "an enum index 2 of 2 symbols at order.status"
        );

        let short = &datum[..datum.len() - 1];
        let error = Cursor::new(short)
            .walk(&parsed.root, &parsed, &order)
            .expect_err("a datum cut short should be refused");
        assert!(error.message.ends_with("at order.parent"), "{error}");

        let mut bad_string = datum.clone();
        bad_string[encode_long(4711).len() + 1] = 0xff;
        let error = Cursor::new(&bad_string)
            .walk(&parsed.root, &parsed, &order)
            .expect_err("a string that is not UTF-8 should be refused");
        assert_eq!(
            error.message,
            "a string that is not UTF-8 at order.customer"
        );
    }

    #[test]
    fn a_datum_nested_past_the_cap_is_refused_before_the_stack_is() {
        let list = r#"{"type":"record","name":"Node","fields":
            [{"name":"next","type":["null","Node"]}]}"#;
        let parsed = Parsed::parse(list).expect("the list schema should parse");
        let mut hostile = vec![2u8; 100_000];
        hostile.push(0);
        let error = Cursor::new(&hostile)
            .walk(&parsed.root, &parsed, &Place::Root)
            .expect_err("a datum past the depth cap should be refused");
        assert!(
            error
                .message
                .contains("an Avro datum nests past the 64 levels"),
            "{error}"
        );
        let mut honest = vec![2u8; 10];
        honest.push(0);
        let mut reader = Cursor::new(&honest);
        reader
            .walk(&parsed.root, &parsed, &Place::Root)
            .expect("a datum ten deep should be walked");
        assert!(reader.is_empty());
    }

    #[test]
    fn a_count_of_items_that_take_no_bytes_is_held_to_the_bytes_left() {
        for items in [r#""null""#, r#"{"type":"record","name":"E","fields":[]}"#] {
            let schema = format!(r#"{{"type":"array","items":{items}}}"#);
            let parsed = Parsed::parse(&schema).expect("the array schema should parse");
            for count in [i64::MAX, -i64::MAX, 1 << 40] {
                let mut hostile = encode_long(count);
                if count < 0 {
                    hostile.extend(encode_long(0));
                }
                hostile.extend(encode_long(0));
                let error = Cursor::new(&hostile)
                    .walk(&parsed.root, &parsed, &Place::Root)
                    .expect_err("a count past the bytes left should be refused");
                assert!(error.message.contains("take no bytes"), "{error}");
            }
            let mut fits = encode_long(2);
            fits.extend([0, 0]);
            let mut reader = Cursor::new(&fits);
            reader
                .walk(&parsed.root, &parsed, &Place::Root)
                .expect("two items that take no bytes should be walked");
            assert_eq!(reader.remaining(), [0], "the end count is read once");
        }
    }

    #[test]
    fn primitives_are_held_to_their_widths() {
        let parsed = Parsed::parse(r#""int""#).expect("int should parse");
        let too_wide = encode_long(i64::from(i32::MAX) + 1);
        let mut reader = Cursor::new(&too_wide);
        assert!(reader.walk(&parsed.root, &parsed, &Place::Root).is_err());
        let parsed = Parsed::parse(r#""boolean""#).expect("boolean should parse");
        assert!(
            Cursor::new(&[2])
                .walk(&parsed.root, &parsed, &Place::Root)
                .is_err()
        );
        assert!(
            Cursor::new(&[1])
                .walk(&parsed.root, &parsed, &Place::Root)
                .is_ok()
        );
        let parsed = Parsed::parse(r#""double""#).expect("double should parse");
        assert!(
            Cursor::new(&[0; 7])
                .walk(&parsed.root, &parsed, &Place::Root)
                .is_err()
        );
        let parsed = Parsed::parse(r#"["null","int"]"#).expect("a union should parse");
        assert!(
            Cursor::new(&encode_long(2))
                .walk(&parsed.root, &parsed, &Place::Root)
                .is_err()
        );
        assert!(
            Cursor::new(&[0])
                .walk(&parsed.root, &parsed, &Place::Root)
                .is_ok()
        );
        let parsed = Parsed::parse(r#""bytes""#).expect("bytes should parse");
        assert!(
            Cursor::new(&encode_long(-3))
                .walk(&parsed.root, &parsed, &Place::Root)
                .is_err()
        );
    }
}
