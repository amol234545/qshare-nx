use crate::console::ScreenConsole;
use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;
use nx::rand::spl::SplCsrngGenerator;
use nx::rand::Rng;
use nx::socket::net::{traits::SocketCommon, TcpStream};
use p256::elliptic_curve::ecdh::EphemeralSecret;
use p256::elliptic_curve::{Generate, PublicKey};
use prost::Message;

use crate::protos::securegcm::ukey2_message::Type::{ClientFinish, ClientInit, ServerInit};
use crate::protos::securegcm::Ukey2HandshakeCipher::P256Sha512;
use crate::protos::securegcm::{Ukey2ClientFinished, Ukey2ClientInit, Ukey2ServerInit};
use crate::protos::securemessage::GenericPublicKey;
use crate::{protos::securegcm::Ukey2Message, util};
use sha2::{Digest, Sha512};

pub fn recv_exact(stream: &TcpStream, buf: &mut [u8]) -> Result<(), String> {
    let mut offset = 0;

    while offset < buf.len() {
        match stream.recv(&mut buf[offset..]) {
            Ok(0) => return Err("Connection closed by peer".into()),
            Ok(n) => offset += n,
            Err(err) => return Err(format!("TCP recv() failed: {:?}", err)),
        }
    }

    Ok(())
}

pub fn recv_frame(stream: &TcpStream) -> Result<Vec<u8>, String> {
    let mut header = [0u8; 4];
    recv_exact(stream, &mut header)?;

    let length = u32::from_be_bytes(header) as usize;
    if length == 0 {
        return Err("Received an empty TCP frame".into());
    }
    if length > 1024 * 1024 {
        return Err(format!("TCP frame too large: {} bytes", length));
    }

    let mut payload = alloc::vec![0u8; length];
    recv_exact(stream, &mut payload)?;

    Ok(payload)
}

pub fn read_protobuf_message<T: prost::Message + Default>(
    stream: &TcpStream,
    _message: T,
) -> Result<(T, Vec<u8>), (String, Vec<u8>)> {
    let payload = recv_frame(stream).map_err(|err| (err, Vec::new()))?;

    let decoded = T::decode(payload.as_slice()).map_err(|err| {
        (
            format!("Protobuf decode failed: {:?}", err),
            payload.clone(),
        )
    })?;

    Ok((decoded, payload))
}

pub fn send_protobuf_message<T: prost::Message + Default>(
    stream: &TcpStream,
    _message: T,
) -> Vec<u8> {
    let mut buf = Vec::new();
    _message.encode(&mut buf).expect("failed to encode message");

    let length: [u8; 4] = u32::try_from(buf.len())
        .expect("length exceeds u32::MAX")
        .to_be_bytes();

    let mut frame = length.to_vec();
    frame.extend_from_slice(&buf);

    let _ = stream.send(&frame);
    buf
}

pub fn start_ukey_encryption(
    stream: &TcpStream,
    mut console: &mut ScreenConsole,
    rng: &mut SplCsrngGenerator,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let secret = EphemeralSecret::generate_from_rng(rng);
    let public_key = PublicKey::from(&secret);
    let (message_1, message_1_bytes) = match read_protobuf_message(&stream, Ukey2Message::default())
    {
        Ok(message) => message,
        Err(err) => {
            util::show_error(console, "could not decode ", &err);
            return None;
        }
    };

    if message_1.message_type != Some(ClientInit as i32) {
        let _ = writeln!(console, "Expected UKEY2 ClientInit");
        return None;
    }

    let _ = writeln!(console, "{:?}", message_1);

    let decoded: Ukey2ClientInit = match Ukey2ClientInit::decode(message_1.message_data()) {
        Ok(message) => message,
        Err(err) => {
            util::show_error(console, "could not decode ", &err);
            return None;
        }
    };

    let _ = writeln!(console, "{:?}", decoded);

    if decoded.version != Some(1) || decoded.random.as_ref().map(|v| v.len()) != Some(32) {
        let _ = writeln!(console, "Invalid UKEY2 ClientInit version or random");
        return None;
    }

    let mut random_bytes: [u8; 32] = [0; 32];

    for commit in &decoded.cipher_commitments {
        if commit.handshake_cipher == Some(P256Sha512 as i32) {
            let _ = &rng.fill_bytes(&mut random_bytes);

            let mut server_init = Ukey2ServerInit::default();
            server_init.version = Some(1);
            server_init.handshake_cipher = Some(P256Sha512 as i32);
            server_init.random = Some(random_bytes.to_vec());
            server_init.public_key = Some(util::encode_ukey2_public_key(&public_key));

            let _ = writeln!(console, "{:?}", server_init);

            let mut data = Vec::new();
            server_init
                .encode(&mut data)
                .expect("failed to encode message");

            let mut final_packet = Ukey2Message::default();
            final_packet.message_data = Some(data);
            final_packet.message_type = Some(ServerInit as i32);
            let server_init_bytes = send_protobuf_message(stream, final_packet);

            console.present();

            let (finished_message, finished_bytes) =
                match read_protobuf_message(stream, Ukey2Message::default()) {
                    Ok(message) => message,
                    Err(err) => {
                        util::show_error(&mut console, "could not decode ", &err);
                        return None;
                    }
                };

            if finished_message.message_type != Some(ClientFinish as i32) {
                let _ = writeln!(console, "Expected UKEY2 ClientFinished");
                return None;
            }

            let commitment = Sha512::digest(&finished_bytes);
            let expected_commitment = decoded
                .cipher_commitments
                .iter()
                .find(|c| c.handshake_cipher == Some(P256Sha512 as i32))
                .and_then(|c| c.commitment.as_ref());

            if expected_commitment.map(|v| v.as_slice()) != Some(commitment.as_slice()) {
                let _ = writeln!(console, "UKEY2 ClientFinished commitment mismatch");
                return None;
            }

            let finished: Ukey2ClientFinished =
                match Ukey2ClientFinished::decode(finished_message.message_data()) {
                    Ok(message) => message,
                    Err(err) => {
                        util::show_error(&mut console, "could not decode ", &err);
                        return None;
                    }
                };
            let pk = match finished.public_key {
                Some(pk) => pk,
                None => {
                    let _ = writeln!(console, "Missing UKEY2 ClientFinished public key");
                    return None;
                }
            };

            let generic_key = match GenericPublicKey::decode(pk.as_slice()) {
                Ok(key) => key,
                Err(error) => {
                    util::show_error(&mut console, "could not decode GenericPublicKey: ", &error);
                    continue;
                }
            };

            let ec = match generic_key.ec_p256_public_key {
                Some(key) => key,
                None => {
                    writeln!(console, "Missing EC P256 public key");
                    continue;
                }
            };

            let mut x = ec.x;
            let mut y = ec.y;

            if x.len() > 32 {
                x = x.split_off(x.len() - 32);
            }

            if y.len() > 32 {
                y = y.split_off(y.len() - 32);
            }

            if x.len() > 32 || y.len() > 32 {
                writeln!(console, "Invalid public key coordinates");
                continue;
            }

            let mut sec1 = alloc::vec![0x04];

            sec1.extend_from_slice(&alloc::vec![0; 32 - x.len()]);
            sec1.extend_from_slice(&x);

            sec1.extend_from_slice(&alloc::vec![0; 32 - y.len()]);
            sec1.extend_from_slice(&y);

            let public = match PublicKey::from_sec1_bytes(&sec1) {
                Ok(public) => public,
                Err(error) => {
                    util::show_error(&mut console, "Invalid client public key: ", &error);
                    continue;
                }
            };

            let dhs = secret.diffie_hellman(&public);

            let (auth_string, next_proto_secret) = util::derive_keys(
                dhs.raw_secret_bytes(),
                &message_1_bytes,
                &server_init_bytes,
                32,
                32,
            );
            console.present();
            return Some((auth_string, next_proto_secret));
        }
    }
    return None;
}
