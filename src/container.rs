//! The Avro object container file: magic, a metadata map carrying the
//! schema and the codec, a sync marker, then blocks of datums each closed
//! by that marker.
//!
//! This is the shape an Avro Stream has when it travels on its own — a file
//! is self-describing, so a Location needs no schema registry to hold it to
//! its schema. Only the `null` codec is decoded here; a deflated or snappy
//! block is reported as one, not guessed at.

use std::borrow::Cow;
use std::fmt::NumBuffer;

use contract::{ContractError, ValidationIssue};

use codec::cursor::Cursor;
use contract::place::Place;

use crate::binary::{Datum, bytes_into, counted, long_into};
use crate::schema::Parsed;

/// `Obj` and the version byte.
pub const MAGIC: [u8; 4] = *b"Obj\x01";

/// What the header said: its schema and codec borrowed from the bytes
/// where they are UTF-8, as they nearly always are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header<'a> {
    pub schema_json: Cow<'a, str>,
    pub codec: Cow<'a, str>,
    pub sync: [u8; 16],
    /// Where the first block begins.
    pub body_at: usize,
}

/// Read the header.
///
/// # Errors
/// No magic, a metadata map that does not read, or no schema in it.
pub fn read_header(bytes: &[u8]) -> Result<Header<'_>, ContractError> {
    let Some(metadata) = bytes.strip_prefix(&MAGIC) else {
        return Err(ContractError::new(
            "the bytes do not open with the Avro magic",
        ));
    };
    let in_metadata = |mut error: ContractError| {
        error.message.push_str(" in the metadata");
        error
    };
    let mut reader = Cursor::new(metadata);
    let mut schema_json = None;
    let mut codec = Cow::Borrowed("null");
    loop {
        let count = reader.long().map_err(in_metadata)?;
        if count == 0 {
            break;
        }
        if count < 0 {
            reader.long().map_err(in_metadata)?;
        }
        for _ in 0..count.unsigned_abs() {
            let key = reader.string().map_err(|mut error| {
                error.message.push_str(" in a metadata key");
                error
            })?;
            let value = reader
                .bytes()
                .map_err(|error| ContractError::new(format!("{error} in metadata {key:?}")))?;
            match key {
                "avro.schema" => schema_json = Some(String::from_utf8_lossy(value)),
                "avro.codec" => codec = String::from_utf8_lossy(value),
                _ => {}
            }
        }
    }
    let schema_json =
        schema_json.ok_or_else(|| ContractError::new("no avro.schema in the metadata"))?;
    let (sync, body) = reader
        .remaining()
        .split_first_chunk::<16>()
        .ok_or_else(|| ContractError::new("the sync marker runs past the end"))?;
    Ok(Header {
        schema_json,
        codec,
        sync: *sync,
        // The body is what `bytes` ends with, so its length places it.
        body_at: bytes.len().saturating_sub(body.len()),
    })
}

/// Every departure of `bytes` from a sound container: the header, the
/// schema, every block's count and size, every datum in it, every sync.
/// Returns the parsed schema beside the issues so a caller can hold the
/// container to a bound name.
#[must_use]
pub fn validate(bytes: &[u8]) -> (Option<Parsed>, Vec<ValidationIssue>) {
    let header = match read_header(bytes) {
        Ok(header) => header,
        Err(error) => return (None, vec![malformed(error, "header")]),
    };
    let parsed = match Parsed::parse(&header.schema_json) {
        Ok(parsed) => parsed,
        Err(error) => return (None, vec![malformed(error, "avro.schema")]),
    };
    if header.codec != "null" {
        let error = ContractError::new(format!("codec {:?} is not decoded here", header.codec));
        return (Some(parsed), vec![malformed(error, "avro.codec")]);
    }
    let mut rest = bytes.get(header.body_at..).unwrap_or_default();
    // One label for every block, `block 7 datum`, rewritten in place: the
    // issue's path is the label without its last word.
    let mut label = String::new();
    let mut block = 0usize;
    while !rest.is_empty() {
        block = block.saturating_add(1);
        label.clear();
        label.push_str("block ");
        label.push_str(block.format_into(&mut NumBuffer::new()));
        let path = label.len();
        label.push_str(" datum");
        match one_block(rest, &header.sync, &parsed, &label) {
            Ok(after) => rest = after,
            Err(error) => return (Some(parsed), vec![malformed(error, &label[..path])]),
        }
    }
    (Some(parsed), Vec::new())
}

/// One block: its count, its size, its datums walked exactly, its sync.
/// Answers the bytes after it.
#[expect(
    clippy::map_err_ignore,
    reason = "a TryFromIntError says only that the long did not fit, which the refusal says"
)]
fn one_block<'a>(
    bytes: &'a [u8],
    sync: &[u8; 16],
    parsed: &Parsed,
    label: &str,
) -> Result<&'a [u8], ContractError> {
    let mut reader = Cursor::new(bytes);
    let count = reader.long()?;
    let count =
        usize::try_from(count).map_err(|_| ContractError::new(format!("a count of {count}")))?;
    let size = reader.long()?;
    let size =
        usize::try_from(size).map_err(|_| ContractError::new(format!("a size of {size}")))?;
    let (data, after) = reader
        .remaining()
        .split_at_checked(size)
        .ok_or_else(|| ContractError::new("a size that runs past the end"))?;
    let mut datums = Cursor::new(data);
    let root = Place::Root;
    let datum = root.field(label);
    for ordinal in 1..=count {
        let before = datums.remaining().len();
        datums.walk(&parsed.root, parsed, &datum.index(ordinal))?;
        // A successful datum consuming no bytes has a fixed, empty
        // representation. Repeating it cannot inspect any further data.
        if datums.remaining().len() == before {
            break;
        }
    }
    if !datums.is_empty() {
        return Err(ContractError::new(format!(
            "{} bytes after the last datum",
            datums.remaining().len()
        )));
    }
    let (marker, after) = after
        .split_first_chunk::<16>()
        .ok_or_else(|| ContractError::new("the sync marker runs past the end"))?;
    (marker == sync).ok_or_else(|| ContractError::new("a sync marker that is not the header's"))?;
    Ok(after)
}

/// A container of `datums`, each already encoded to `schema_json`, in one
/// block under the `null` codec.
#[must_use]
pub fn write(schema_json: &str, datums: &[impl AsRef<[u8]>]) -> Vec<u8> {
    const SYNC: [u8; 16] = [0x58; 16];
    // What the container writes around its schema and its datums, at most:
    // the magic, the metadata's keys, counts and lengths, and two markers.
    const FRAME: usize = 128;
    let size: usize = datums.iter().map(|datum| datum.as_ref().len()).sum();
    let mut out = Vec::with_capacity(FRAME.saturating_add(schema_json.len()).saturating_add(size));
    out.extend_from_slice(&MAGIC);
    long_into(&mut out, 2);
    bytes_into(&mut out, b"avro.schema");
    bytes_into(&mut out, schema_json.as_bytes());
    bytes_into(&mut out, b"avro.codec");
    bytes_into(&mut out, b"null");
    long_into(&mut out, 0);
    out.extend_from_slice(&SYNC);
    if !datums.is_empty() {
        long_into(&mut out, counted(datums.len()));
        long_into(&mut out, counted(size));
        for datum in datums {
            out.extend_from_slice(datum.as_ref());
        }
        out.extend_from_slice(&SYNC);
    }
    out
}

/// A `malformed` issue placed at `path`: a container can always say which
/// part stopped it being one, so the capability's unplaced one is not used.
fn malformed(error: ContractError, path: &str) -> ValidationIssue {
    ValidationIssue::at("malformed", error.message, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::{encode_long, encode_string};

    const PROBE: &str = r#"{"type":"record","name":"Probe","fields":[
        {"name":"n","type":"int"},{"name":"s","type":"string"}]}"#;

    fn probe(n: i64, s: &str) -> Vec<u8> {
        let mut datum = encode_long(n);
        datum.extend(encode_string(s));
        datum
    }

    #[test]
    fn a_zero_width_block_is_checked_once_regardless_of_count() {
        let parsed = Parsed::parse(r#""null""#).expect("schema");
        let mut block = Vec::new();
        long_into(&mut block, i64::MAX);
        long_into(&mut block, 0);
        block.extend([0; 16]);
        assert_eq!(
            one_block(&block, &[0; 16], &parsed, "null")
                .expect("block")
                .len(),
            0
        );
    }

    #[test]
    fn a_written_container_reads_back_sound() {
        let bytes = write(PROBE, &[probe(1, "ping"), probe(2, "pong")]);
        let header = read_header(&bytes).expect("a written header should read");
        assert_eq!(header.codec, "null");
        assert_eq!(header.schema_json, PROBE);
        let (parsed, issues) = validate(&bytes);
        assert!(issues.is_empty(), "{issues:?}");
        assert_eq!(
            parsed.expect("a written schema should parse").root.name(),
            Some("Probe")
        );
        let (_, issues) = validate(&write(PROBE, &[] as &[Vec<u8>]));
        assert!(issues.is_empty(), "no blocks is sound");
    }

    #[test]
    fn every_departure_is_placed() {
        let sound = write(PROBE, &[probe(1, "ping")]);
        let (_, issues) = validate(b"PK\x03\x04");
        assert_eq!(issues[0].path.as_deref(), Some("header"));
        let mut wrong_sync = sound.clone();
        let last = wrong_sync.len() - 1;
        wrong_sync[last] ^= 0xff;
        let (_, issues) = validate(&wrong_sync);
        assert!(issues[0].message.contains("sync marker"), "{issues:?}");
        assert_eq!(issues[0].path.as_deref(), Some("block 1"));
        let mut truncated = sound.clone();
        truncated.truncate(sound.len() - 20);
        let (_, issues) = validate(&truncated);
        assert!(issues[0].message.contains("past the end"), "{issues:?}");
        let mut bad_datum = sound.clone();
        let header_length = read_header(&sound)
            .expect("a written header should read")
            .body_at;
        bad_datum[header_length + 2] = 0xff;
        let (_, issues) = validate(&bad_datum);
        assert!(
            issues[0].message.contains("block 1 datum[1].s"),
            "{issues:?}"
        );
        let mut deflated = write(PROBE, &[] as &[Vec<u8>]);
        let at = deflated
            .windows(4)
            .position(|w| w == b"null")
            .expect("a written container should name its codec");
        deflated[at..at + 4].copy_from_slice(b"defl");
        let (_, issues) = validate(&deflated);
        assert!(issues[0].message.contains("codec"), "{issues:?}");
        let no_schema = [MAGIC.as_slice(), &[0], &[0; 16]].concat();
        assert!(read_header(&no_schema).is_err());
    }
}
