use crate::connection::send_protobuf_message;
use crate::d2d;
use crate::protos::location::nearby::connections::v1_frame::FrameType;
use crate::protos::location::nearby::connections::{
    payload_transfer_frame::{
        payload_header::PayloadType, PacketType, PayloadChunk, PayloadHeader,
    },
    OfflineFrame, PayloadTransferFrame,
};
use crate::protos::securegcm::DeviceToDeviceMessage;
use crate::util;
use alloc::vec::Vec;
use nx::rand::Rng;
use prost::Message;
pub(crate) fn send_encrypted_offline_frame(
    stream: &nx::socket::net::TcpStream,
    frame: OfflineFrame,
    keys: &d2d::D2dKeys,
    sequence: &mut i32,
    rng: &mut nx::rand::spl::SplCsrngGenerator,
) -> Result<(), &'static str> {
    let inner = frame.encode_to_vec();
    let d2d_message = DeviceToDeviceMessage {
        message: Some(inner),
        sequence_number: Some(*sequence),
    };
    let plaintext = d2d_message.encode_to_vec();

    let mut iv = [0u8; 16];
    rng.fill_bytes(&mut iv);

    let encrypted = util::encrypt_secure_message(&plaintext, keys, &iv)?;
    send_protobuf_message(
        stream,
        crate::protos::securemessage::SecureMessage::decode(encrypted.as_slice())
            .map_err(|_| "Could not encode SecureMessage")?,
    );
    *sequence += 1;
    Ok(())
}

pub(crate) fn send_keep_alive(
    stream: &nx::socket::net::TcpStream,
    keys: &d2d::D2dKeys,
    sequence: &mut i32,
    rng: &mut nx::rand::spl::SplCsrngGenerator,
) -> Result<(), &'static str> {
    let frame = OfflineFrame {
        version: Some(
            crate::protos::location::nearby::connections::offline_frame::Version::V1 as i32,
        ),
        v1: Some(crate::protos::location::nearby::connections::V1Frame {
            r#type: Some(FrameType::KeepAlive as i32),
            ..Default::default()
        }),
        ..Default::default()
    };

    send_encrypted_offline_frame(stream, frame, keys, sequence, rng)
}

pub(crate) fn send_payload_bytes(
    stream: &nx::socket::net::TcpStream,
    bytes: Vec<u8>,
    payload_id: i64,
    keys: &d2d::D2dKeys,
    sequence: &mut i32,
    rng: &mut nx::rand::spl::SplCsrngGenerator,
) -> Result<(), &'static str> {
    let total_size = bytes.len() as i64;
    let header = PayloadHeader {
        id: Some(payload_id),
        r#type: Some(PayloadType::Bytes as i32),
        total_size: Some(total_size),
        ..Default::default()
    };

    let first = OfflineFrame {
        version: Some(
            crate::protos::location::nearby::connections::offline_frame::Version::V1 as i32,
        ),
        v1: Some(crate::protos::location::nearby::connections::V1Frame {
            r#type: Some(FrameType::PayloadTransfer as i32),
            payload_transfer: Some(PayloadTransferFrame {
                packet_type: Some(PacketType::Data as i32),
                payload_header: Some(header.clone()),
                payload_chunk: Some(PayloadChunk {
                    flags: Some(0),
                    offset: Some(0),
                    body: Some(bytes),
                    index: None,
                }),
                control_message: None,
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    send_encrypted_offline_frame(stream, first, keys, sequence, rng)?;

    let last = OfflineFrame {
        version: Some(
            crate::protos::location::nearby::connections::offline_frame::Version::V1 as i32,
        ),
        v1: Some(crate::protos::location::nearby::connections::V1Frame {
            r#type: Some(FrameType::PayloadTransfer as i32),
            payload_transfer: Some(PayloadTransferFrame {
                packet_type: Some(PacketType::Data as i32),
                payload_header: Some(header),
                payload_chunk: Some(PayloadChunk {
                    flags: Some(1),
                    offset: Some(total_size),
                    body: Some(Vec::new()),
                    index: None,
                }),
                control_message: None,
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    send_encrypted_offline_frame(stream, last, keys, sequence, rng)
}
