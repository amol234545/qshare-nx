use nx::{
    ipc::sf,
    rand,
    service::{
        self,
        sm::{self, IUserInterfaceClient},
    },
    svc,
};
use p256::{
    elliptic_curve::{sec1::ToSec1Point, CurveArithmetic, PublicKey},
    NistP256,
};
use prost::Message;

use crate::nx::rand::Rng;
use crate::{
    console::ScreenConsole,
    protos::{
        location::nearby::connections::OfflineFrame,
        securegcm::{DeviceToDeviceMessage, GcmMetadata},
        securemessage::{
            EcP256PublicKey, GenericPublicKey, Header, HeaderAndBody, PublicKeyType, SecureMessage,
        },
    },
};
use core::fmt::Debug;
use core::fmt::Write;

use aes::Aes256;
use alloc::vec::Vec;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use cbc::{Decryptor, Encryptor};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub fn show_error(console: &mut ScreenConsole, stage: &str, error: &impl Debug) {
    let message = alloc::format!("{}: {:?}\n", stage, error);
    console.write_always(&message);
    console.present();
    let _ = svc::sleep_thread(10_000_000_000);
}

pub fn match_device_type(device_type: &u8) -> &'static str {
    match device_type {
        0 => "unknown",
        1 => "phone",
        2 => "tablet",
        3 => "laptop",
        4 => "car",
        5 => "foldable",
        6 => "xr",
        _ => "unknown",
    }
}

pub const fn make_endpoint_byte(version: u8, visible: bool, device_type: u8) -> u8 {
    ((version & 7) << 5) | ((!visible as u8) << 4) | ((device_type & 7) << 1)
}

pub const fn parse_endpoint_byte(byte: u8) -> (u8, bool, u8) {
    ((byte >> 5) & 7, (byte & 0x10) == 0, (byte >> 1) & 7)
}

const CHARSET: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

pub fn random_alphanumeric_4() -> nx::result::Result<[u8; 4]> {
    let mut rng = rand::get_rng()?;

    Ok(core::array::from_fn(|_| loop {
        let byte = (rng.next_u32() & 0xff) as u8;

        if byte < 248 {
            break CHARSET[(byte % 62) as usize];
        }
    }))
}

pub fn get_switch_ip() -> nx::result::Result<[u8; 4]> {
    let sm = service::new_named_port_object::<sm::UserInterface>()?;
    let handle = sm.get_service_handle(sm::ServiceName::new("nifm:u"))?;
    let nifm = sf::Session::from_handle(handle.handle);
    // In this nx version ProcessId writes both the PID descriptor and u64 placeholder.
    let process_id = sf::ProcessId::new();
    let general_result: nx::result::Result<sf::MoveHandle> = nx::ipc_client_send_request_command!(
        [nifm.object_info; 5u32]
        (process_id) => (handle: sf::MoveHandle)
    );
    let general_handle = general_result?;
    let general = sf::Session::from_handle(general_handle.handle);
    let ip_result: nx::result::Result<u32> = nx::ipc_client_send_request_command!(
        [general.object_info; 12u32]
        () => (ip_addr: u32)
    );
    Ok(ip_result?.to_le_bytes())
}

pub fn parse_nickname(buf: &[u8; 0x80]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).unwrap_or("")
}

pub fn get_switch_nickname() -> nx::result::Result<[u8; 0x80]> {
    let sm = service::new_named_port_object::<sm::UserInterface>()?;
    let handle = sm.get_service_handle(sf::sm::ServiceName::new("set"))?;
    // Session owns the raw handle. MoveHandle in this nx version has no Drop.
    let session = sf::Session::from_handle(handle.handle);
    let mut nickname = [0u8; 0x80];
    let result: nx::result::Result<()> = nx::ipc_client_send_request_command!(
        [session.object_info; 11u32]
        (sf::OutMapAliasBuffer::from_mut_var(&mut nickname)) => ()
    );
    result?;
    Ok(nickname)
}

pub fn derive_keys(
    dhs: &[u8],
    m1: &[u8],
    m2: &[u8],
    auth_len: usize,
    next_len: usize,
) -> (alloc::vec::Vec<u8>, alloc::vec::Vec<u8>) {
    use hkdf::Hkdf;
    use sha2::{Digest, Sha256};

    let mut transcript = alloc::vec::Vec::new();
    transcript.extend_from_slice(m1);
    transcript.extend_from_slice(m2);

    // UKEY2 P256_SHA512 uses SHA-512 for the ClientFinished commitment.
    // The ECDH output is SHA-256 hashed before the next-protocol HKDF.
    let dhs_hash = Sha256::digest(dhs);

    let auth_hkdf = Hkdf::<Sha256>::new(Some(b"UKEY2 v1 auth"), &dhs_hash);

    let next_hkdf = Hkdf::<Sha256>::new(Some(b"UKEY2 v1 next"), &dhs_hash);

    let mut auth_string = alloc::vec![0u8; auth_len];
    let mut next_secret = alloc::vec![0u8; next_len];

    auth_hkdf
        .expand(&transcript, &mut auth_string)
        .expect("invalid auth length");

    next_hkdf
        .expand(&transcript, &mut next_secret)
        .expect("invalid next secret length");

    (auth_string, next_secret)
}

pub fn encode_ukey2_public_key(public_key: &PublicKey<NistP256>) -> alloc::vec::Vec<u8> {
    let encoded_point = public_key.to_sec1_point(false);

    let mut x = encoded_point.x().unwrap().to_vec();
    let mut y = encoded_point.y().unwrap().to_vec();

    if (x[0] & 0x80) != 0 {
        x.insert(0, 0);
    }

    if (y[0] & 0x80) != 0 {
        y.insert(0, 0);
    }

    (GenericPublicKey {
        r#type: PublicKeyType::EcP256 as i32,
        ec_p256_public_key: Some(EcP256PublicKey { x, y }),
        ..Default::default()
    })
    .encode_to_vec()
}

pub fn to_four_digit_string(bytes: Option<&[u8]>) -> Option<alloc::string::String> {
    let bytes = bytes?;

    const HASH_MODULO: i32 = 9973;
    const HASH_BASE_MULTIPLIER: i32 = 31;

    let mut hash = 0i32;
    let mut multiplier = 1i32;

    for &byte in bytes {
        hash = (hash + (byte as i8 as i32) * multiplier) % HASH_MODULO;
        multiplier = (multiplier * HASH_BASE_MULTIPLIER) % HASH_MODULO;
    }

    Some(alloc::format!("{:04}", hash.abs()))
}

pub enum IncomingMessage {
    SecureMessage(Vec<u8>),
    OfflineFrame(Vec<u8>),
}

pub fn classify_message(data: Vec<u8>) -> Result<IncomingMessage, &'static str> {
    if data.is_empty() {
        return Err("Empty message");
    }

    if let Ok(message) = SecureMessage::decode(data.as_slice()) {
        if !message.header_and_body.is_empty() && !message.signature.is_empty() {
            return Ok(IncomingMessage::SecureMessage(data));
        }
    }

    if let Ok(message) = OfflineFrame::decode(data.as_slice()) {
        if message.version.is_some() && message.v1.as_ref().and_then(|frame| frame.r#type).is_some()
        {
            return Ok(IncomingMessage::OfflineFrame(data));
        }
    }

    Err("Not a valid SecureMessage or OfflineFrame")
}

pub fn decrypt_secure_message(
    data: &[u8],
    keys: &crate::d2d::D2dKeys,
) -> Result<Vec<u8>, &'static str> {
    let message = SecureMessage::decode(data).map_err(|_| "Invalid SecureMessage")?;

    let header_and_body = message.header_and_body;
    let signature = message.signature;

    let parsed =
        HeaderAndBody::decode(header_and_body.as_slice()).map_err(|_| "Invalid HeaderAndBody")?;

    let header = parsed.header;

    if header.signature_scheme != 1 {
        return Err("Unsupported signature scheme");
    }

    if header.encryption_scheme != 2 {
        return Err("Unsupported encryption scheme");
    }

    if header.associated_data_length.unwrap_or(0) != 0 {
        return Err("SecureMessage requires unavailable associated data");
    }

    if signature.len() != 32 {
        return Err("Invalid HMAC-SHA256 signature length");
    }

    if keys.recv_hmac_key.len() != 32 {
        return Err("Invalid receive HMAC key length");
    }

    let mut mac =
        HmacSha256::new_from_slice(&keys.recv_hmac_key).map_err(|_| "Invalid receive HMAC key")?;
    mac.update(&header_and_body);
    mac.verify_slice(&signature)
        .map_err(|_| "SecureMessage HMAC verification failed")?;

    let iv = header.iv.as_ref().ok_or("Missing IV")?;

    if iv.len() != 16 {
        return Err("Invalid IV length");
    }

    if keys.decrypt_key.len() != 32 {
        return Err("Invalid AES-256 key length");
    }

    let mut ciphertext = parsed.body;

    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err("Invalid ciphertext length");
    }

    let decryptor = Decryptor::<Aes256>::new_from_slices(&keys.decrypt_key, iv)
        .map_err(|_| "Invalid AES key or IV")?;

    let metadata = GcmMetadata::decode(
        header
            .public_metadata
            .as_deref()
            .ok_or("Missing SecureMessage public metadata")?,
    )
    .map_err(|_| "Invalid SecureMessage public metadata")?;

    if metadata.r#type != crate::protos::securegcm::Type::DeviceToDeviceMessage as i32
        || metadata.version.unwrap_or(0) != 1
    {
        return Err("Unexpected SecureMessage public metadata");
    }

    let plaintext = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut ciphertext)
        .map_err(|_| "AES-CBC decryption failed")?;

    Ok(plaintext.to_vec())
}

pub fn encrypt_secure_message(
    plaintext: &[u8],
    keys: &crate::d2d::D2dKeys,
    iv: &[u8; 16],
) -> Result<Vec<u8>, &'static str> {
    use crate::protos::securegcm::Type as GcmType;

    if keys.encrypt_key.len() != 32 || keys.send_hmac_key.len() != 32 {
        return Err("Invalid send encryption keys");
    }

    let mut ciphertext = alloc::vec![0u8; plaintext.len() + 16];
    ciphertext[..plaintext.len()].copy_from_slice(plaintext);

    let encryptor = Encryptor::<Aes256>::new_from_slices(&keys.encrypt_key, iv)
        .map_err(|_| "Invalid AES key or IV")?;

    let encrypted = encryptor
        .encrypt_padded_mut::<Pkcs7>(&mut ciphertext, plaintext.len())
        .map_err(|_| "AES-CBC encryption failed")?;
    let encrypted_body = encrypted.to_vec();

    let header = Header {
        signature_scheme: 1,
        encryption_scheme: 2,
        verification_key_id: None,
        decryption_key_id: None,
        iv: Some(iv.to_vec()),
        public_metadata: Some(
            GcmMetadata {
                r#type: GcmType::DeviceToDeviceMessage as i32,
                version: Some(1),
            }
            .encode_to_vec(),
        ),
        associated_data_length: Some(0),
    };

    let header_and_body = HeaderAndBody {
        header,
        body: encrypted_body,
    }
    .encode_to_vec();

    let mut mac =
        HmacSha256::new_from_slice(&keys.send_hmac_key).map_err(|_| "Invalid send HMAC key")?;
    mac.update(&header_and_body);

    Ok(SecureMessage {
        header_and_body,
        signature: mac.finalize().into_bytes().to_vec(),
    }
    .encode_to_vec())
}
