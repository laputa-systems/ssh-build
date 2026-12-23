use data_encoding::BASE64;

const BLOCK: usize = 64;
const DIGEST: usize = 20;

/// A `|1|SALT|HASH` host name of a `known_hosts` file: HMAC-SHA1 of the name, keyed by the salt.
///
/// SHA-1 is what the OpenSSH file format fixes. It only hides which host a line names; whether the
/// server is trusted rests on comparing whole key blobs, so no security property depends on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HashedHost {
    salt: Vec<u8>,
    hash: [u8; DIGEST],
}

impl HashedHost {
    pub(crate) fn parse(field: &str) -> Option<Self> {
        let (salt, hash) = field.strip_prefix("|1|")?.split_once('|')?;
        let salt = BASE64.decode(salt.as_bytes()).ok()?;
        let hash = BASE64.decode(hash.as_bytes()).ok()?.try_into().ok()?;
        (salt.len() == DIGEST).then_some(Self { salt, hash })
    }

    pub(crate) fn matches(&self, name: &str) -> bool {
        hmac_sha1(&self.salt, name.as_bytes()) == self.hash
    }
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; DIGEST] {
    debug_assert!(key.len() <= BLOCK);
    let pad = |mask: u8| {
        let mut block = [mask; BLOCK];
        for (byte, key) in block.iter_mut().zip(key) {
            *byte ^= key;
        }
        block
    };
    let inner = sha1(&[&pad(0x36), message].concat());
    sha1(&[pad(0x5c).as_slice(), &inner].concat())
}

fn sha1(message: &[u8]) -> [u8; DIGEST] {
    let mut padded = message.to_vec();
    padded.push(0x80);
    padded.resize(padded.len().next_multiple_of(BLOCK), 0);
    if message.len() % BLOCK >= BLOCK - 8 {
        padded.resize(padded.len() + BLOCK, 0);
    }
    let length_at = padded.len() - 8;
    padded[length_at..].copy_from_slice(&(message.len() as u64 * 8).to_be_bytes());

    let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476, 0xc3d2_e1f0];
    for block in padded.chunks_exact(BLOCK) {
        let mut schedule = [0u32; 80];
        for (word, bytes) in schedule.iter_mut().zip(block.chunks_exact(4)) {
            *word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
        for i in 16..80 {
            schedule[i] = (schedule[i - 3] ^ schedule[i - 8] ^ schedule[i - 14] ^ schedule[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (i, word) in schedule.iter().enumerate() {
            let (f, constant) = match i {
                0..20 => ((b & c) | (!b & d), 0x5a82_7999),
                20..40 => (b ^ c ^ d, 0x6ed9_eba1),
                40..60 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(constant)
                .wrapping_add(*word);
            (a, b, c, d, e) = (next, a, b.rotate_left(30), c, d);
        }
        for (total, value) in state.iter_mut().zip([a, b, c, d, e]) {
            *total = total.wrapping_add(value);
        }
    }
    let mut digest = [0; DIGEST];
    for (bytes, word) in digest.chunks_exact_mut(4).zip(state) {
        bytes.copy_from_slice(&word.to_be_bytes());
    }
    digest
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::HEXLOWER;

    #[test]
    fn sha1_matches_the_fips_180_vectors() {
        let digest = |message: &[u8]| HEXLOWER.encode(&sha1(message));
        assert_eq!(digest(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(digest(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        assert_eq!(digest(&[b'a'; 1_000_000]), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
    }

    #[test]
    fn hmac_matches_the_rfc_2202_vectors() {
        let tag = |key: &[u8], message: &[u8]| HEXLOWER.encode(&hmac_sha1(key, message));
        assert_eq!(tag(&[0x0b; 20], b"Hi There"), "b617318655057264e28bc0b6fb378c8ef146be00");
        assert_eq!(
            tag(b"Jefe", b"what do ya want for nothing?"),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        assert_eq!(tag(&[0xaa; 20], &[0xdd; 50]), "125d7342b9ac11cd91a39af48aa17b4f63f175d3");
    }
}
