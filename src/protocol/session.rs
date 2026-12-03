use crate::transport::{Transport, TransportError};
use aes::{
    Aes256,
    cipher::{
        BlockDecryptMut, BlockEncryptMut, KeyIvInit,
        block_padding::{NoPadding, Pkcs7},
    },
};
use hmac::{Hmac, Mac};
use p256::{
    PublicKey, SecretKey,
    ecdh::diffie_hellman,
    ecdsa::{
        Signature, SigningKey, VerifyingKey,
        signature::{Verifier, hazmat::PrehashSigner},
    },
    elliptic_curve::{
        rand_core::{OsRng, RngCore},
        sec1::ToEncodedPoint,
    },
};
use sha2::{Digest, Sha256};
use std::{error::Error, fmt};
use subtle::ConstantTimeEq;

const PASSWORD: [u8; 32] = [
    0x71, 0x7c, 0xd7, 0x2d, 0x09, 0x62, 0xbc, 0x4a, 0x28, 0x46, 0x13, 0x8d, 0xbb, 0x2c, 0x24, 0x19,
    0x25, 0x12, 0xa7, 0x64, 0x07, 0x06, 0x5f, 0x38, 0x38, 0x46, 0x13, 0x9d, 0x4b, 0xec, 0x20, 0x33,
];
const GWK_SIGN: [u8; 32] = [
    0x3a, 0x4c, 0x76, 0xb7, 0x6a, 0x97, 0x98, 0x1d, 0x12, 0x74, 0x24, 0x7e, 0x16, 0x66, 0x10, 0xe7,
    0x7f, 0x4d, 0x9c, 0x9d, 0x07, 0xd3, 0xc7, 0x28, 0xe5, 0x32, 0x91, 0x6b, 0xdd, 0x28, 0xb4, 0x54,
];
const VENDOR_PUBLIC_KEY: [u8; 65] = [
    4, 0xf7, 0x27, 0x65, 0x3b, 0x4e, 0x16, 0xce, 0x06, 0x65, 0xa6, 0x89, 0x4d, 0x7f, 0x3a, 0x30,
    0xd7, 0xd0, 0xa0, 0xbe, 0x31, 0x0d, 0x12, 0x92, 0xa7, 0x43, 0x67, 0x1f, 0xdf, 0x69, 0xf6, 0xa8,
    0xd3, 0xa8, 0x55, 0x38, 0xf8, 0xb6, 0xbe, 0xc5, 0x0d, 0x6e, 0xef, 0x8b, 0xd5, 0xf4, 0xd0, 0x7a,
    0x88, 0x62, 0x43, 0xc5, 0x8b, 0x23, 0x93, 0x94, 0x8d, 0xf7, 0x61, 0xa8, 0x47, 0x21, 0xa6, 0xca,
    0x94,
];
const CHANGE_CIPHER: u8 = 0x14;
const HANDSHAKE: u8 = 0x16;
const APPLICATION: u8 = 0x17;
const BLOCK: usize = 16;
const MAC_LENGTH: usize = 32;

#[derive(Debug)]
pub enum SessionError {
    Transport(TransportError),
    InvalidMessage(&'static str),
    PairingRequired,
    WrongHost,
    Authentication,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => error.fmt(f),
            Self::InvalidMessage(detail) => write!(f, "invalid reader session message: {detail}"),
            Self::PairingRequired => f.write_str(
                "reader pairing data is missing; provision the reader before starting the daemon",
            ),
            Self::WrongHost => {
                f.write_str("reader pairing data did not authenticate for this host")
            }
            Self::Authentication => f.write_str("reader session authentication failed"),
        }
    }
}

impl Error for SessionError {}

impl From<TransportError> for SessionError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

type Result<T> = std::result::Result<T, SessionError>;
type HmacSha256 = Hmac<Sha256>;

fn mac(key: &[u8], pieces: &[&[u8]]) -> HmacSha256 {
    let mut hmac = HmacSha256::new_from_slice(key).unwrap();
    for piece in pieces {
        hmac.update(piece);
    }
    hmac
}

fn prf<const N: usize>(key: &[u8], label: &[u8], seed: &[u8]) -> [u8; N] {
    let mut result = [0; N];
    let mut next = mac(key, &[label, seed]).finalize().into_bytes();
    for chunk in result.chunks_mut(MAC_LENGTH) {
        let block = mac(key, &[&next, label, seed]).finalize().into_bytes();
        chunk.copy_from_slice(&block[..chunk.len()]);
        next = mac(key, &[&next]).finalize().into_bytes();
    }
    result
}

fn take<'a>(bytes: &mut &'a [u8], length: usize) -> Result<&'a [u8]> {
    let (value, tail) = bytes
        .split_at_checked(length)
        .ok_or(SessionError::InvalidMessage("truncated data"))?;
    *bytes = tail;
    Ok(value)
}

pub struct Pairing {
    certificate: Vec<u8>,
    host_key: SigningKey,
    reader_key: PublicKey,
}

impl Pairing {
    pub fn from_flash(mut data: &[u8], product_name: &str, serial: &str) -> Result<Self> {
        let mut certificate = None;
        let mut host_key = None;
        let mut reader_key = None;
        while !data.is_empty() {
            let header = take(&mut data, 4)?;
            let kind = u16::from_le_bytes(header[..2].try_into().unwrap());
            if kind == 0xffff {
                break;
            }
            let size = u16::from_le_bytes(header[2..].try_into().unwrap());
            let digest = take(&mut data, MAC_LENGTH)?;
            let body = take(&mut data, size.into())?;
            if Sha256::digest(body).as_slice() != digest {
                return Err(SessionError::InvalidMessage("pairing block hash mismatch"));
            }
            match kind {
                0..=2 if body.iter().any(|&byte| byte != 0) => {
                    return Err(SessionError::InvalidMessage(
                        "reserved pairing block is not empty",
                    ));
                }
                3 => certificate = Some(body.to_vec()),
                4 => host_key = Some(read_host_key(body, product_name, serial)?),
                6 => reader_key = Some(read_reader_key(body)?),
                _ => {}
            }
        }
        Ok(Self {
            certificate: certificate
                .filter(|bytes| !bytes.is_empty())
                .ok_or(SessionError::PairingRequired)?,
            host_key: host_key.ok_or(SessionError::PairingRequired)?,
            reader_key: reader_key.ok_or(SessionError::PairingRequired)?,
        })
    }
}

fn read_host_key(mut body: &[u8], product_name: &str, serial: &str) -> Result<SigningKey> {
    if take(&mut body, 1)? != [2] || !product_name.is_ascii() || !serial.is_ascii() {
        return Err(SessionError::InvalidMessage(
            "unsupported pairing key or host identifier",
        ));
    }
    let (ciphertext, digest) = body
        .split_at_checked(body.len().saturating_sub(MAC_LENGTH))
        .unwrap();
    let host = format!("{product_name}\0{serial}\0");
    let encryption_key = prf::<32>(&PASSWORD, b"GWK", host.as_bytes());
    let verification_key = prf::<32>(&encryption_key, b"GWK_SIGN", &GWK_SIGN);
    mac(&verification_key, &[ciphertext])
        .verify_slice(digest)
        .map_err(|_| SessionError::WrongHost)?;
    let mut ciphertext = ciphertext;
    let iv: &[u8; BLOCK] = take(&mut ciphertext, BLOCK)?.try_into().unwrap();
    let mut plaintext = ciphertext.to_vec();
    let plaintext = cbc::Decryptor::<Aes256>::new((&encryption_key).into(), iv.into())
        .decrypt_padded_mut::<Pkcs7>(&mut plaintext)
        .map_err(|_| SessionError::Authentication)?;
    let mut scalar: [u8; 32] = plaintext
        .get(64..96)
        .ok_or(SessionError::InvalidMessage("truncated pairing key"))?
        .try_into()
        .unwrap();
    scalar.reverse();
    SigningKey::from_slice(&scalar).map_err(|_| SessionError::Authentication)
}

fn read_reader_key(mut body: &[u8]) -> Result<PublicKey> {
    let key = take(&mut body, 0x90)?;
    let signature_len = u32::from_le_bytes(take(&mut body, 4)?.try_into().unwrap()) as usize;
    let signature = Signature::from_der(take(&mut body, signature_len)?)
        .map_err(|_| SessionError::Authentication)?;
    if body.iter().any(|&byte| byte != 0) {
        return Err(SessionError::InvalidMessage("nonzero reader key padding"));
    }
    let authority = VerifyingKey::from_sec1_bytes(&VENDOR_PUBLIC_KEY)
        .map_err(|_| SessionError::Authentication)?;
    authority
        .verify(key, &signature)
        .map_err(|_| SessionError::Authentication)?;
    let mut point = [0; 65];
    point[0] = 4;
    for (out, input) in [(1..33, 8..40), (33..65, 0x4c..0x6c)] {
        for (output, input) in point[out].iter_mut().zip(key[input].iter().rev()) {
            *output = *input;
        }
    }
    PublicKey::from_sec1_bytes(&point).map_err(|_| SessionError::Authentication)
}

fn header(kind: u8, length: usize) -> Result<[u8; 5]> {
    let [high, low] = u16::try_from(length)
        .map_err(|_| SessionError::InvalidMessage("record too large"))?
        .to_be_bytes();
    Ok([kind, 3, 3, high, low])
}

fn record(output: &mut Vec<u8>, kind: u8, bytes: &[u8]) -> Result<()> {
    output.extend(header(kind, bytes.len())?);
    output.extend(bytes);
    Ok(())
}

fn read_record<'a>(bytes: &mut &'a [u8]) -> Result<(u8, &'a [u8])> {
    let header = take(bytes, 5)?;
    if header[1..3] != [3, 3] {
        return Err(SessionError::InvalidMessage("unexpected record version"));
    }
    let length = u16::from_be_bytes(header[3..5].try_into().unwrap()).into();
    Ok((header[0], take(bytes, length)?))
}

struct RecordKeys {
    signing: [u8; 32],
    encryption: [u8; 32],
}

impl RecordKeys {
    fn seal(&self, kind: u8, bytes: &[u8], iv: [u8; BLOCK]) -> Result<Vec<u8>> {
        let signature = mac(&self.signing, &[&header(kind, bytes.len())?, bytes])
            .finalize()
            .into_bytes();
        let payload_length = bytes.len() + MAC_LENGTH;
        let pad = BLOCK - payload_length % BLOCK;
        let size = BLOCK + payload_length + pad;
        let mut result = Vec::with_capacity(size);
        result.extend(iv);
        result.extend(bytes);
        result.extend(signature);
        result.resize(size, (pad - 1) as u8);
        cbc::Encryptor::<Aes256>::new((&self.encryption).into(), (&iv).into())
            .encrypt_padded_mut::<NoPadding>(&mut result[BLOCK..], payload_length + pad)
            .map_err(|_| SessionError::Authentication)?;
        Ok(result)
    }

    fn open(&self, kind: u8, mut bytes: &[u8]) -> Result<Vec<u8>> {
        let iv: &[u8; BLOCK] = take(&mut bytes, BLOCK)?.try_into().unwrap();
        let mut plaintext = bytes.to_vec();
        let plaintext = cbc::Decryptor::<Aes256>::new((&self.encryption).into(), iv.into())
            .decrypt_padded_mut::<NoPadding>(&mut plaintext)
            .map_err(|_| SessionError::Authentication)?;
        let pad_byte = *plaintext.last().ok_or(SessionError::Authentication)?;
        let pad = usize::from(pad_byte) + 1;
        let payload_length = plaintext
            .len()
            .checked_sub(pad + MAC_LENGTH)
            .ok_or(SessionError::Authentication)?;
        let signed_length = payload_length + MAC_LENGTH;
        let (payload, signature) = plaintext[..signed_length].split_at(payload_length);
        let valid_padding = plaintext[signed_length..]
            .iter()
            .fold(0, |diff, byte| diff | (byte ^ pad_byte));
        let valid_mac =
            mac(&self.signing, &[&header(kind, payload.len())?, payload]).verify_slice(signature);
        if valid_padding != 0 || valid_mac.is_err() {
            return Err(SessionError::Authentication);
        }
        Ok(payload.to_vec())
    }
}

pub struct Session {
    outbound: RecordKeys,
    inbound: RecordKeys,
}

fn handshake(output: &mut Vec<u8>, kind: u8, bytes: &[u8]) -> Result<()> {
    if bytes.len() > 0xff_ffff {
        return Err(SessionError::InvalidMessage("handshake message too large"));
    }
    output.push(kind);
    output.extend(&u32::try_from(bytes.len()).unwrap().to_be_bytes()[1..]);
    output.extend(bytes);
    Ok(())
}

fn read_handshake<'a>(bytes: &mut &'a [u8]) -> Result<(u8, &'a [u8])> {
    let hdr = take(bytes, 4)?;
    let length = u32::from_be_bytes([0, hdr[1], hdr[2], hdr[3]]) as usize;
    Ok((hdr[0], take(bytes, length)?))
}

fn client_hello(random: &[u8; 32]) -> Result<Vec<u8>> {
    let mut body = Vec::from([3, 3]);
    body.extend(random);
    body.extend([
        7, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0xc0, 0x05, 0, 0x3d, 0, 0x8d, 0, 0, 10, 0, 4, 0, 2, 0, 0x17,
        0, 0x0b, 0, 2, 1, 0,
    ]);
    let mut message = Vec::new();
    handshake(&mut message, 1, &body)?;
    Ok(message)
}

fn server_hello(mut response: &[u8], transcript: &mut Sha256) -> Result<[u8; 32]> {
    let mut random = None;
    let mut certificate_requested = false;
    let mut done = false;
    while !response.is_empty() {
        let (kind, mut messages) = read_record(&mut response)?;
        if kind != HANDSHAKE {
            return Err(SessionError::InvalidMessage("expected server handshake"));
        }
        transcript.update(messages);
        while !messages.is_empty() {
            let (kind, mut body) = read_handshake(&mut messages)?;
            match kind {
                2 if random.is_none() => {
                    if take(&mut body, 2)? != [3, 3] {
                        return Err(SessionError::InvalidMessage("unexpected server version"));
                    }
                    random = Some(take(&mut body, 32)?.try_into().unwrap());
                    let id_length = take(&mut body, 1)?[0];
                    take(&mut body, id_length.into())?;
                    if body != [0xc0, 0x05, 0] {
                        return Err(SessionError::InvalidMessage(
                            "unsupported server cipher suite",
                        ));
                    }
                }
                0x0d if random.is_some()
                    && !certificate_requested
                    && !done
                    && body == [1, 0x40, 0, 0] =>
                {
                    certificate_requested = true;
                }
                0x0e if random.is_some() && !done && body.is_empty() => done = true,
                _ => {
                    return Err(SessionError::InvalidMessage(
                        "unexpected server handshake message",
                    ));
                }
            }
        }
    }
    random
        .filter(|_| done)
        .ok_or(SessionError::InvalidMessage("incomplete server handshake"))
}

impl Session {
    pub async fn open(transport: &mut impl Transport, pairing: &Pairing) -> Result<Self> {
        let mut client_random = [0; 32];
        OsRng.fill_bytes(&mut client_random);
        let hello = client_hello(&client_random)?;
        let mut transcript = Sha256::new();
        transcript.update(&hello);
        let mut command = vec![0x44, 0, 0, 0];
        record(&mut command, HANDSHAKE, &hello)?;
        let random = server_hello(&transport.command(&command).await?, &mut transcript)?;
        let ephemeral = SecretKey::random(&mut OsRng);
        let shared = diffie_hellman(
            ephemeral.to_nonzero_scalar(),
            pairing.reader_key.as_affine(),
        );
        let seed = [client_random, random].concat();
        let master = prf::<48>(shared.raw_secret_bytes(), b"master secret", &seed);
        let material = prf::<128>(&master, b"key expansion", &seed);
        let session = Self {
            outbound: RecordKeys {
                signing: material[0..32].try_into().unwrap(),
                encryption: material[64..96].try_into().unwrap(),
            },
            inbound: RecordKeys {
                signing: material[32..64].try_into().unwrap(),
                encryption: material[96..128].try_into().unwrap(),
            },
        };

        let cert_length = u16::try_from(pairing.certificate.len())
            .map_err(|_| SessionError::InvalidMessage("certificate too large"))?
            .to_be_bytes();
        let mut certificate = vec![
            0,
            cert_length[0],
            cert_length[1],
            0,
            cert_length[0],
            cert_length[1],
            0xac,
            0x16,
        ];
        certificate.extend(&pairing.certificate);
        let mut messages = Vec::new();
        handshake(&mut messages, 0x0b, &certificate)?;
        let point = ephemeral.public_key().to_encoded_point(false);
        let mut key_exchange = vec![4];
        for coordinate in [&point.as_bytes()[1..33], &point.as_bytes()[33..65]] {
            let first = coordinate
                .iter()
                .position(|&byte| byte != 0)
                .unwrap_or(coordinate.len());
            key_exchange.extend(&coordinate[first..]);
        }
        handshake(&mut messages, 0x10, &key_exchange)?;
        transcript.update(&messages);
        let signature: Signature = pairing
            .host_key
            .sign_prehash(&transcript.clone().finalize())
            .map_err(|_| SessionError::Authentication)?;
        let old_length = messages.len();
        handshake(&mut messages, 0x0f, signature.to_der().as_bytes())?;
        transcript.update(&messages[old_length..]);
        let hash = transcript.finalize();
        let mut finish = Vec::new();
        handshake(
            &mut finish,
            0x14,
            &prf::<12>(&master, b"client finished", &hash),
        )?;

        command.truncate(4);
        record(&mut command, HANDSHAKE, &messages)?;
        record(&mut command, CHANGE_CIPHER, &[1])?;
        let mut iv = [0; BLOCK];
        OsRng.fill_bytes(&mut iv);
        record(
            &mut command,
            HANDSHAKE,
            &session.outbound.seal(HANDSHAKE, &finish, iv)?,
        )?;
        let response = transport.command(&command).await?;
        let mut data = response.as_slice();
        if read_record(&mut data)? != (CHANGE_CIPHER, &[1]) {
            return Err(SessionError::InvalidMessage(
                "expected server cipher change",
            ));
        }
        let (kind, payload) = read_record(&mut data)?;
        if kind != HANDSHAKE || !data.is_empty() {
            return Err(SessionError::InvalidMessage(
                "expected encrypted server finish",
            ));
        }
        let plaintext = session.inbound.open(HANDSHAKE, payload)?;
        let mut data = plaintext.as_slice();
        let (kind, finish) = read_handshake(&mut data)?;
        let expected = prf::<12>(&master, b"server finished", &hash);
        if kind != 0x14 || !data.is_empty() || !bool::from(expected.as_slice().ct_eq(finish)) {
            return Err(SessionError::Authentication);
        }
        Ok(session)
    }

    pub async fn command(&self, transport: &mut impl Transport, bytes: &[u8]) -> Result<Vec<u8>> {
        let mut iv = [0; BLOCK];
        OsRng.fill_bytes(&mut iv);
        let protected = self.outbound.seal(APPLICATION, bytes, iv)?;
        let mut command = Vec::new();
        record(&mut command, APPLICATION, &protected)?;
        let response = transport.command(&command).await?;
        let mut remaining = response.as_slice();
        let mut result = Vec::new();
        while !remaining.is_empty() {
            let (kind, payload) = read_record(&mut remaining)?;
            if kind != APPLICATION {
                return Err(SessionError::InvalidMessage(
                    "unexpected application record type",
                ));
            }
            result.extend(self.inbound.open(kind, payload)?);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn hello_key_expansion_and_record_authentication_match_python() {
        let python = std::env::var_os("PYTHON").unwrap_or_else(|| "python3".into());
        let result = Command::new(python)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["-B", "scripts/check-session-wire.py"])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let lines = String::from_utf8(result.stdout).unwrap();
        let mut fixtures = lines.lines().map(|line| {
            line.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>()
        });
        let signing = std::array::from_fn(|i| i as u8);
        assert_eq!(client_hello(&signing).unwrap(), fixtures.next().unwrap());
        let seed: Vec<u8> = (0..64).collect();
        assert_eq!(
            prf::<75>(b"synthetic key", b"key expansion", &seed).as_slice(),
            fixtures.next().unwrap()
        );

        let keys = RecordKeys {
            signing,
            encryption: [17; 32],
        };
        let iv = [27; 16];
        let payload = b"synthetic application message";
        let mut sealed = keys.seal(APPLICATION, payload, iv).unwrap();
        assert_eq!(keys.open(APPLICATION, &sealed).unwrap(), payload);
        let mut blocks = sealed[BLOCK..].to_vec();
        let padded = cbc::Decryptor::<Aes256>::new((&keys.encryption).into(), (&iv).into())
            .decrypt_padded_mut::<NoPadding>(&mut blocks)
            .unwrap();
        assert_eq!(padded, fixtures.next().unwrap());
        sealed[0] ^= 1;
        assert!(matches!(
            keys.open(APPLICATION, &sealed),
            Err(SessionError::Authentication)
        ));
        assert_eq!(PASSWORD.as_slice(), fixtures.next().unwrap());
        assert_eq!(GWK_SIGN.as_slice(), fixtures.next().unwrap());
        assert!(fixtures.next().is_none());
    }
}
