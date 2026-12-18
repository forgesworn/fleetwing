use crate::Error;

/// Maximum encoded length, with both integers occupying eight bytes.
pub const MAX_HEADER: usize = 17;

/// Visible, unauthenticated routing information until the frame is opened.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Header {
    /// Key identifier, scoped to an application session.
    pub kid: u64,
    /// Sequence number for this sending key.
    pub counter: u64,
}

impl Header {
    /// Write the shortest RFC 9605 §4.3 representation and return its length.
    pub fn encode(self, out: &mut [u8; MAX_HEADER]) -> usize {
        let mut offset = 1;
        let kid = write_int(self.kid, out, &mut offset);
        let counter = write_int(self.counter, out, &mut offset);
        out[0] = kid << 4 | counter;
        offset
    }

    /// Parse a canonical header prefix, returning its length alongside it.
    /// This neither checks the frame body nor authenticates either integer.
    pub fn parse(input: &[u8]) -> Result<(Self, usize), Error> {
        let (&config, mut rest) = input.split_first().ok_or(Error::Truncated)?;
        let kid = read_int(config >> 4, &mut rest)?;
        let counter = read_int(config & 15, &mut rest)?;
        Ok((Self { kid, counter }, input.len() - rest.len()))
    }
}

#[inline]
fn write_int(value: u64, out: &mut [u8; MAX_HEADER], offset: &mut usize) -> u8 {
    if value < 8 {
        return value as u8;
    }
    let start = value.leading_zeros() as usize / 8;
    let len = 8 - start;
    out[*offset..*offset + len].copy_from_slice(&value.to_be_bytes()[start..]);
    *offset += len;
    7 + len as u8
}

#[inline]
fn read_int(code: u8, input: &mut &[u8]) -> Result<u64, Error> {
    if code < 8 {
        return Ok(code.into());
    }
    let len = usize::from(code - 7);
    let (field, rest) = input.split_at_checked(len).ok_or(Error::Truncated)?;
    if field[0] == 0 || (len == 1 && field[0] < 8) {
        return Err(Error::NonCanonical);
    }
    let mut bytes = [0; 8];
    bytes[8 - len..].copy_from_slice(field);
    *input = rest;
    Ok(u64::from_be_bytes(bytes))
}
