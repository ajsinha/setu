//! CRC-64/XZ (also known as CRC-64/GO-ECMA): reflected polynomial
//! 0x42F0E1EBA9EA3693, init and xorout all ones.

const POLY_REFLECTED: u64 = 0xC96C_5795_D787_0F42;

const TABLE: [u64; 256] = {
    let mut t = [0u64; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u64;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 {
                (c >> 1) ^ POLY_REFLECTED
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

/// CRC-64/XZ of `data`.
#[must_use]
pub fn crc64_xz(data: &[u8]) -> u64 {
    let mut c = u64::MAX;
    for &b in data {
        c = TABLE[usize::from(c.to_le_bytes()[0] ^ b)] ^ (c >> 8);
    }
    !c
}

#[cfg(test)]
mod tests {
    #[test]
    fn check_value() {
        assert_eq!(super::crc64_xz(b"123456789"), 0x995D_C9BB_DF19_39FA);
        assert_eq!(super::crc64_xz(b""), 0);
    }
}
