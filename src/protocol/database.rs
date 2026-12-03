use std::{error::Error, fmt, str::FromStr};

const NOT_FOUND: u16 = 0x04b3;
const IDENTITY_SID: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    Status(u16),
    Truncated,
    RecordTooLarge,
    TrailingData,
    InvalidSid,
    UnsupportedIdentity(u32),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(0x044f) => f.write_str("signature validation failed (0x044f)"),
            Self::Status(status) => write!(f, "device status 0x{status:04x}"),
            Self::Truncated => f.write_str("truncated database reply"),
            Self::RecordTooLarge => f.write_str("database record exceeds the protocol limit"),
            Self::TrailingData => f.write_str("unexpected bytes after database record"),
            Self::InvalidSid => f.write_str("invalid SID"),
            Self::UnsupportedIdentity(kind) => write!(f, "unsupported identity type {kind}"),
        }
    }
}

impl Error for WireError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sid {
    revision: u8,
    authority: u64,
    subauthorities: Vec<u32>,
}

impl Sid {
    pub fn for_uid(uid: u32) -> Self {
        Self {
            revision: 1,
            authority: 5,
            subauthorities: vec![21, 111111111, 1111111111, 1111111111, uid],
        }
    }

    fn from_wire(bytes: &[u8]) -> Result<Self, WireError> {
        let [revision, count, a, b, c, d, e, f, rest @ ..] = bytes else {
            return Err(WireError::InvalidSid);
        };
        let (subauthorities, tail) = rest.as_chunks::<4>();
        if subauthorities.len() != usize::from(*count) || !tail.is_empty() {
            return Err(WireError::InvalidSid);
        }
        Ok(Self {
            revision: *revision,
            authority: u64::from_be_bytes([0, 0, *a, *b, *c, *d, *e, *f]),
            subauthorities: subauthorities
                .iter()
                .copied()
                .map(u32::from_le_bytes)
                .collect(),
        })
    }

    pub(crate) fn identity(&self) -> Vec<u8> {
        let length = 8 + self.subauthorities.len() * 4;
        let mut bytes = Vec::with_capacity((length + 8).max(0x4c));
        bytes.extend(IDENTITY_SID.to_le_bytes());
        bytes.extend((length as u32).to_le_bytes());
        bytes.push(self.revision);
        bytes.push(self.subauthorities.len() as u8);
        bytes.extend(&self.authority.to_be_bytes()[2..]);
        for subauthority in &self.subauthorities {
            bytes.extend(subauthority.to_le_bytes());
        }
        bytes.resize(bytes.len().max(0x4c), 0);
        bytes
    }
}

impl FromStr for Sid {
    type Err = WireError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut parts = text.split('-');
        if parts.next() != Some("S") {
            return Err(WireError::InvalidSid);
        }
        let revision = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or(WireError::InvalidSid)?;
        let authority = parts
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(WireError::InvalidSid)?;
        let subauthorities = parts
            .map(str::parse)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| WireError::InvalidSid)?;
        if authority >= 1 << 48 || subauthorities.len() > usize::from(u8::MAX) {
            return Err(WireError::InvalidSid);
        }
        Ok(Self {
            revision,
            authority,
            subauthorities,
        })
    }
}

struct Reply<'a>(&'a [u8]);

impl<'a> Reply<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], WireError> {
        let (bytes, rest) = self
            .0
            .split_at_checked(length)
            .ok_or(WireError::Truncated)?;
        self.0 = rest;
        Ok(bytes)
    }

    fn word(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn dword(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn finish(self) -> Result<(), WireError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(WireError::TrailingData)
        }
    }
}

fn record_reply(bytes: &[u8]) -> Result<Option<Reply<'_>>, WireError> {
    let mut reply = Reply(bytes);
    match reply.word()? {
        0 => Ok(Some(reply)),
        NOT_FOUND => Ok(None),
        status => Err(WireError::Status(status)),
    }
}

pub fn find_windsor_storage() -> &'static [u8] {
    b"\x4b\x00\x00\x0b\x00StgWindsor\0"
}

pub fn decode_storage_id(bytes: &[u8]) -> Result<Option<u16>, WireError> {
    let Some(mut reply) = record_reply(bytes)? else {
        return Ok(None);
    };
    let id = reply.word()?;
    let users = usize::from(reply.word()?);
    let name_length = usize::from(reply.word()?);
    reply.word()?;
    reply.take(users * 4)?;
    reply.take(name_length)?;
    reply.finish()?;
    Ok(Some(id))
}

pub fn find_user(storage_id: u16, sid: &Sid) -> Vec<u8> {
    let identity = sid.identity();
    let mut command = Vec::with_capacity(7 + identity.len());
    command.extend([0x4a, 0, 0]);
    command.extend(storage_id.to_le_bytes());
    command.extend((identity.len() as u16).to_le_bytes());
    command.extend(identity);
    command
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finger {
    pub record_id: u16,
    pub subtype: u16,
    pub storage_id: u16,
    pub value_size: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub record_id: u16,
    pub sid: Sid,
    pub fingers: Vec<Finger>,
}

pub fn decode_user(bytes: &[u8]) -> Result<Option<User>, WireError> {
    let Some(mut reply) = record_reply(bytes)? else {
        return Ok(None);
    };
    let record_id = reply.word()?;
    let finger_count = usize::from(reply.word()?);
    reply.word()?;
    let identity_length = usize::from(reply.word()?);
    let mut finger_table = Reply(reply.take(finger_count * 8)?);
    let mut identity = Reply(reply.take(identity_length)?);
    reply.finish()?;
    let kind = identity.dword()?;
    if kind != IDENTITY_SID {
        return Err(WireError::UnsupportedIdentity(kind));
    }
    let sid_length = identity.dword()? as usize;
    let sid = Sid::from_wire(identity.take(sid_length)?)?;
    let mut fingers = Vec::with_capacity(finger_count);
    for _ in 0..finger_count {
        fingers.push(Finger {
            record_id: finger_table.word()?,
            subtype: finger_table.word()?,
            storage_id: finger_table.word()?,
            value_size: finger_table.word()?,
        });
    }
    Ok(Some(User {
        record_id,
        sid,
        fingers,
    }))
}

pub fn delete_record(record: u16) -> [u8; 3] {
    let [low, high] = record.to_le_bytes();
    [0x48, low, high]
}

pub fn create_record(
    parent: u16,
    kind: u16,
    storage: u16,
    data: &[u8],
) -> Result<Vec<u8>, WireError> {
    let length = u16::try_from(data.len()).map_err(|_| WireError::RecordTooLarge)?;
    let mut command = Vec::with_capacity(9 + data.len());
    command.push(0x47);
    for value in [parent, kind, storage, length] {
        command.extend(value.to_le_bytes());
    }
    command.extend(data);
    Ok(command)
}
