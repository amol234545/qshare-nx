use hkdf::Hkdf;
use sha2::Sha256;

pub struct D2dKeys {
    pub decrypt_key: alloc::vec::Vec<u8>,
    pub recv_hmac_key: alloc::vec::Vec<u8>,
    pub encrypt_key: alloc::vec::Vec<u8>,
    pub send_hmac_key: alloc::vec::Vec<u8>,
}

const D2D_SALT: [u8; 32] = [
    0x82, 0xAA, 0x55, 0xA0, 0xD3, 0x97, 0xF8, 0x83, 0x46, 0xCA, 0x1C, 0xEE, 0x8D, 0x39, 0x09, 0xB9,
    0x5F, 0x13, 0xFA, 0x7D, 0xEB, 0x1D, 0x4A, 0xB3, 0x83, 0x76, 0xB8, 0x25, 0x6D, 0xA8, 0x55, 0x10,
];

const SECURE_MESSAGE_SALT: [u8; 32] = [
    0xBF, 0x9D, 0x2A, 0x53, 0xC6, 0x36, 0x16, 0xD7, 0x5D, 0xB0, 0xA7, 0x16, 0x5B, 0x91, 0xC1, 0xEF,
    0x73, 0xE5, 0x37, 0xF2, 0x42, 0x74, 0x05, 0xFA, 0x23, 0x61, 0x0A, 0x4B, 0xE6, 0x57, 0x64, 0x2E,
];

fn derive_key(ikm: &[u8], salt: &[u8], info: &[u8]) -> alloc::vec::Vec<u8> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut output = alloc::vec![0u8; 32];

    hkdf.expand(info, &mut output)
        .expect("invalid HKDF output length");

    output
}

pub fn derive_d2d_keys(next_secret: &[u8], is_server: bool) -> D2dKeys {
    let d2d_client_key = derive_key(next_secret, &D2D_SALT, b"client");
    let d2d_server_key = derive_key(next_secret, &D2D_SALT, b"server");

    let client_key = derive_key(&d2d_client_key, &SECURE_MESSAGE_SALT, b"ENC:2");

    let client_hmac_key = derive_key(&d2d_client_key, &SECURE_MESSAGE_SALT, b"SIG:1");

    let server_key = derive_key(&d2d_server_key, &SECURE_MESSAGE_SALT, b"ENC:2");

    let server_hmac_key = derive_key(&d2d_server_key, &SECURE_MESSAGE_SALT, b"SIG:1");

    if is_server {
        D2dKeys {
            decrypt_key: client_key,
            recv_hmac_key: client_hmac_key,
            encrypt_key: server_key,
            send_hmac_key: server_hmac_key,
        }
    } else {
        D2dKeys {
            decrypt_key: server_key,
            recv_hmac_key: server_hmac_key,
            encrypt_key: client_key,
            send_hmac_key: client_hmac_key,
        }
    }
}
