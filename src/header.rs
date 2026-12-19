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
    #[inline]
    pub fn encode(self, out: &mut [u8; MAX_HEADER]) -> usize {
        let mut offset = 1;
        let kid = write_int(self.kid, out, &mut offset);
        let counter = write_int(self.counter, out, &mut offset);
        out[0] = kid << 4 | counter;
        offset
    }

    /// Parse a canonical header prefix, returning its length alongside it.
    /// This neither checks the frame body nor authenticates either integer.
    #[inline]
    pub fn parse(input: &[u8]) -> Result<(Self, usize), Error> {
        let (&config, mut rest) = input.split_first().ok_or(Error::Truncated)?;
        let kid = read_int(config >> 4, &mut rest)?;
        let counter = read_int(config & 15, &mut rest)?;
        Ok((Self { kid, counter }, input.len() - rest.len()))
    }
}

/// Pre-encoded canonical key identifier cached per sender or receiver context.
#[derive(Clone, Copy)]
pub(crate) struct EncodedKid {
    pub(crate) kid: u64,
    code_shifted: u8,
    len: u8,
    bytes: [u8; 8],
}

impl EncodedKid {
    pub(crate) fn new(kid: u64) -> Self {
        if kid < 8 {
            return Self {
                kid,
                code_shifted: (kid as u8) << 4,
                len: 0,
                bytes: [0; 8],
            };
        }
        let start = (kid.leading_zeros() >> 3) as usize;
        let len = 8 - start;
        let be = kid.to_be_bytes();
        let mut bytes = [0; 8];
        bytes[..len].copy_from_slice(&be[start..]);
        Self {
            kid,
            code_shifted: (7 + len as u8) << 4,
            len: len as u8,
            bytes,
        }
    }

    /// Encoded header length in bytes for this KID and `counter`.
    #[inline]
    pub(crate) fn header_len(&self, counter: u64) -> usize {
        1 + usize::from(self.len) + int_len(counter)
    }

    /// Write canonical header directly into `out[..header_len(counter)]`.
    #[inline(always)]
    pub(crate) fn write_header(&self, counter: u64, out: &mut [u8]) -> usize {
        let kid_len = usize::from(self.len);
        let (ctr_code, ctr_len) = encode_code_and_len(counter);
        let total = 1 + kid_len + ctr_len;
        out[0] = self.code_shifted | ctr_code;
        copy_short(&mut out[1..1 + kid_len], &self.bytes[..kid_len]);
        write_be_tail(counter, ctr_len, &mut out[1 + kid_len..total]);
        total
    }

    /// Fast-path parse when `wire` begins with this exact canonical KID.
    /// Returns `Ok(Some((counter, header_len)))` on KID match, `Ok(None)` if
    /// the KID prefix differs or is incomplete/non-canonical (caller falls back
    /// to full `Header::parse` to preserve exact error precedence).
    #[inline(always)]
    pub(crate) fn parse_matching(&self, wire: &[u8]) -> Result<Option<(u64, usize)>, Error> {
        let (&config, rest) = wire.split_first().ok_or(Error::Truncated)?;
        let kid_len = usize::from(self.len);
        if (config & 0xf0) == self.code_shifted && rest.len() >= kid_len {
            let matches = match kid_len {
                0 => true,
                1 => rest[0] == self.bytes[0],
                2 => rest[0] == self.bytes[0] && rest[1] == self.bytes[1],
                _ => rest[..kid_len] == self.bytes[..kid_len],
            };
            if matches {
                let mut after_kid = &rest[kid_len..];
                let counter = read_int(config & 15, &mut after_kid)?;
                return Ok(Some((counter, wire.len() - after_kid.len())));
            }
        }
        Ok(None)
    }
}

#[inline]
fn int_len(value: u64) -> usize {
    if value < 8 {
        0
    } else {
        8 - (value.leading_zeros() >> 3) as usize
    }
}

#[inline]
fn encode_code_and_len(value: u64) -> (u8, usize) {
    if value < 8 {
        (value as u8, 0)
    } else {
        let len = 8 - (value.leading_zeros() >> 3) as usize;
        (7 + len as u8, len)
    }
}

#[inline(always)]
fn copy_short(dst: &mut [u8], src: &[u8]) {
    match dst.len() {
        0 => {}
        1 => dst[0] = src[0],
        2 => {
            dst[0] = src[0];
            dst[1] = src[1];
        }
        3 => {
            dst[0] = src[0];
            dst[1] = src[1];
            dst[2] = src[2];
        }
        4 => dst.copy_from_slice(&src[..4]),
        8 => dst.copy_from_slice(&src[..8]),
        _ => dst.copy_from_slice(src),
    }
}

#[inline(always)]
fn write_be_tail(value: u64, len: usize, dst: &mut [u8]) {
    match len {
        0 => {}
        1 => dst[0] = value as u8,
        2 => {
            dst[0] = (value >> 8) as u8;
            dst[1] = value as u8;
        }
        3 => {
            dst[0] = (value >> 16) as u8;
            dst[1] = (value >> 8) as u8;
            dst[2] = value as u8;
        }
        4 => dst.copy_from_slice(&(value as u32).to_be_bytes()),
        8 => dst.copy_from_slice(&value.to_be_bytes()),
        _ => {
            let be = value.to_be_bytes();
            dst.copy_from_slice(&be[8 - len..]);
        }
    }
}

#[inline]
fn write_int(value: u64, out: &mut [u8; MAX_HEADER], offset: &mut usize) -> u8 {
    let (code, len) = encode_code_and_len(value);
    write_be_tail(value, len, &mut out[*offset..*offset + len]);
    *offset += len;
    code
}

#[inline]
fn read_int(code: u8, input: &mut &[u8]) -> Result<u64, Error> {
    if code < 8 {
        return Ok(code.into());
    }
    let len = usize::from(code - 7);
    let (field, rest) = input.split_at_checked(len).ok_or(Error::Truncated)?;
    let first = field[0];
    if first == 0 || (len == 1 && first < 8) {
        return Err(Error::NonCanonical);
    }
    let value = match len {
        1 => u64::from(first),
        2 => u64::from(u16::from_be_bytes([first, field[1]])),
        3 => (u64::from(first) << 16) | u64::from(u16::from_be_bytes([field[1], field[2]])),
        4 => u64::from(u32::from_be_bytes([first, field[1], field[2], field[3]])),
        8 => u64::from_be_bytes([
            first, field[1], field[2], field[3], field[4], field[5], field[6], field[7],
        ]),
        _ => {
            let mut v = u64::from(first);
            for &b in &field[1..] {
                v = (v << 8) | u64::from(b);
            }
            v
        }
    };
    *input = rest;
    Ok(value)
}
