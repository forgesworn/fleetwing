use crate::Error;

/// Bit i records acceptance of highest - i. A zero bitmap means no receipts.
#[derive(Default)]
pub(crate) struct Window {
    highest: u64,
    seen: u128,
}

impl Window {
    /// Pure preview. Only install the result after successful authentication.
    pub(crate) fn preview(&self, counter: u64) -> Result<Self, Error> {
        if counter > self.highest {
            let gap = counter - self.highest;
            let seen = if gap >= 128 { 0 } else { self.seen << gap };
            return Ok(Self {
                highest: counter,
                seen: seen | 1,
            });
        }
        let age = self.highest - counter;
        if age >= 128 || (self.seen >> age) & 1 != 0 {
            return Err(Error::Replay);
        }
        Ok(Self {
            highest: self.highest,
            seen: self.seen | (1 << age),
        })
    }
}
