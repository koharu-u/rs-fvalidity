use super::database::WireError;

pub fn status(reply: &[u8]) -> Result<u16, WireError> {
    let bytes = reply.get(..2).ok_or(WireError::Truncated)?;
    Ok(u16::from_le_bytes(bytes.try_into().unwrap()))
}

pub fn checked(reply: &[u8]) -> Result<&[u8], WireError> {
    match status(reply)? {
        0 => Ok(&reply[2..]),
        code => Err(WireError::Status(code)),
    }
}

pub fn read_command(partition: u8, offset: u32, length: u32) -> [u8; 13] {
    let mut command = [0; 13];
    command[..3].copy_from_slice(&[0x40, partition, 1]);
    command[5..9].copy_from_slice(&offset.to_le_bytes());
    command[9..].copy_from_slice(&length.to_le_bytes());
    command
}

pub fn read_reply(reply: &[u8]) -> Result<&[u8], WireError> {
    let body = checked(reply)?;
    let length = u32::from_le_bytes(
        body.get(..4)
            .ok_or(WireError::Truncated)?
            .try_into()
            .unwrap(),
    );
    body.get(6..)
        .and_then(|bytes| bytes.get(..length as usize))
        .ok_or(WireError::Truncated)
}

pub fn partition_count(reply: &[u8]) -> Result<u16, WireError> {
    let body = checked(reply)?;
    let count = u16::from_le_bytes(
        body.get(12..14)
            .ok_or(WireError::Truncated)?
            .try_into()
            .unwrap(),
    );
    if body.len() < 14 + count as usize * 12 {
        return Err(WireError::Truncated);
    }
    Ok(count)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Firmware {
    pub major: u16,
    pub minor: u16,
    pub build: u32,
}

pub fn firmware(reply: &[u8]) -> Result<Option<Firmware>, WireError> {
    if reply == [0xb0, 0x04] {
        return Ok(None);
    }
    let body = checked(reply)?;
    let header = body.get(..10).ok_or(WireError::Truncated)?;
    let modules = u16::from_le_bytes(header[4..6].try_into().unwrap());
    if body.len() < 10 + modules as usize * 12 {
        return Err(WireError::Truncated);
    }
    Ok(Some(Firmware {
        major: u16::from_le_bytes(header[..2].try_into().unwrap()),
        minor: u16::from_le_bytes(header[2..4].try_into().unwrap()),
        build: u32::from_le_bytes(header[6..10].try_into().unwrap()),
    }))
}
