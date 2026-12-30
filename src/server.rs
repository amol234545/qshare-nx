use crate::console::ScreenConsole;
use alloc::vec::Vec;
use core::result::Result::Ok;
use core::str::from_utf8;
use core::{fmt::Write, net::Ipv4Addr, time::Duration};
use nx::rand::{self, Rng};
use nx::service::hid;
use nx::socket::net::traits::SocketCommon;
use nx::{input, svc, thread};
use prost::Message;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::protos::location::nearby::connections::v1_frame::FrameType::{self, ConnectionResponse};
use crate::protos::location::nearby::connections::{ConnectionResponseFrame, OfflineFrame};
use crate::protos::securegcm::DeviceToDeviceMessage;
use crate::protos::sharing::nearby::{
    connection_response_frame::Status as SharingResponseStatus,
    paired_key_result_frame::Status as PairedKeyResultStatus,
    v1_frame::FrameType as SharingFrameType,
    ConnectionResponseFrame as SharingConnectionResponseFrame, Frame as SharingFrame,
    PairedKeyEncryptionFrame, PairedKeyResultFrame, WifiCredentials,
};

fn ask_wifi_connection(console: &mut ScreenConsole, ssid: &str) -> bool {
    console.write_always(&alloc::format!(
        "\nWi-Fi credentials received for: {}\nL: Connect    R: Skip\n",
        ssid
    ));
    console.present();

    let styles = hid::NpadStyleTag::Handheld()
        | hid::NpadStyleTag::FullKey()
        | hid::NpadStyleTag::JoyDual()
        | hid::NpadStyleTag::JoyLeft()
        | hid::NpadStyleTag::JoyRight();

    match input::Context::new(styles, 2) {
        Ok(input_ctx) => loop {
            for controller in [hid::NpadIdType::Handheld, hid::NpadIdType::No1] {
                let mut player = input_ctx.get_player(controller);
                let buttons = player.get_buttons_down();

                if buttons.contains(hid::NpadButton::L()) {
                    return true;
                }
                if buttons.contains(hid::NpadButton::R()) {
                    return false;
                }
            }
            let _ = svc::sleep_thread(16_000_000);
        },
        Err(_) => false,
    }
}

use crate::connection::send_protobuf_message;
use crate::util::{classify_message, decrypt_secure_message, IncomingMessage};
use crate::{connection, d2d, discovery, mdns, notifications, transport, util};

pub(crate) fn run() {
    let mut console = match ScreenConsole::new() {
        Ok(console) => console,
        Err(_) => {
            return;
        }
    };

    let verbose = Arc::new(AtomicBool::new(false));
    console.set_verbose_flag(verbose.clone());
    console.write_always("qshare-nx\nPress - to toggle debug logging, + to quit.\n");
    console.present();

    if let Err(err) = rand::initialize() {
        util::show_error(&mut console, "RNG initialization failed", &err);
        return;
    }

    let mut rng = match rand::get_rng() {
        Ok(rng) => rng,
        Err(err) => {
            util::show_error(&mut console, "RNG unavailable", &err);
            rand::finalize();
            return;
        }
    };

    if let Err(err) = nx::fs::initialize_fspsrv_session() {
        util::show_error(&mut console, "Filesystem initialization failed: ", &err);
        rand::finalize();
        return;
    }

    if let Err(err) = nx::fs::mount_sd_card("sdmc") {
        util::show_error(&mut console, "SD card mount failed: ", &err);
        rand::finalize();
        return;
    }

    let _ = nx::fs::create_directory("sdmc:/config/ultrahand/notifications");

    let port = 49152 + ((rng.next_u32() % 16384) as u16);

    let ip = match util::get_switch_ip() {
        Ok([0, 0, 0, 0]) => {
            let _ = writeln!(console, "No active IPv4 connection.");
            console.present();
            let _ = svc::sleep_thread(10_000_000_000);
            rand::finalize();
            return;
        }
        Ok(ip) => ip,
        Err(err) => {
            util::show_error(&mut console, "IP lookup failed", &err);
            rand::finalize();
            return;
        }
    };

    let ip_addr = Ipv4Addr::from(ip);

    let styles = hid::NpadStyleTag::Handheld()
        | hid::NpadStyleTag::FullKey()
        | hid::NpadStyleTag::JoyDual()
        | hid::NpadStyleTag::JoyLeft()
        | hid::NpadStyleTag::JoyRight();

    if let Err(err) = nx::socket::initialize(
        nx::socket::BsdSrvkind::User,
        Default::default(),
        None,
        nx::socket::Paralellism::Two,
    ) {
        util::show_error(&mut console, "Socket initialization failed", &err);
        rand::finalize();
        return;
    }

    let listener = match nx::socket::net::TcpListener::bind(ip_addr, port) {
        Ok(listener) => listener,
        Err(err) => {
            util::show_error(&mut console, "TCP listener failed", &err);
            rand::finalize();
            return;
        }
    };

    if let Err(err) = listener.set_nonblocking(true) {
        util::show_error(&mut console, "Nonblocking setup failed", &err);
        rand::finalize();
        return;
    }

    let mdns_socket = match mdns::init_mdns(ip_addr) {
        Ok(socket) => socket,
        Err(err) => {
            util::show_error(&mut console, "mDNS socket setup failed", &err);
            rand::finalize();
            return;
        }
    };

    let discovery = match discovery::Discovery::new(&mut console, port) {
        Some(discovery) => discovery,
        None => {
            rand::finalize();
            return;
        }
    };

    console.write_always(&alloc::format!("Listening on {}:{}\n", ip_addr, port));
    console.present();

    let running = Arc::new(AtomicBool::new(true));

    let button_running = running.clone();
    let button_verbose = verbose.clone();

    let button_thread = match thread::Builder::new()
        .name("button-check")
        .stack_size(0x4000)
        .spawn(move || {
            let input_ctx = match input::Context::new(styles, 2) {
                Ok(ctx) => ctx,
                Err(_) => {
                    button_running.store(false, Ordering::Release);
                    return;
                }
            };

            while button_running.load(Ordering::Acquire) {
                for controller in [hid::NpadIdType::Handheld, hid::NpadIdType::No1] {
                    let mut player = input_ctx.get_player(controller);

                    let buttons = player.get_buttons_down();
                    if buttons.contains(hid::NpadButton::Minus()) {
                        let current = button_verbose.load(Ordering::Acquire);
                        button_verbose.store(!current, Ordering::Release);
                    }
                    if buttons.contains(hid::NpadButton::Plus()) {
                        button_running.store(false, Ordering::Release);
                        return;
                    }
                }

                let _ = svc::sleep_thread(16_000_000);
            }
        }) {
        Ok(handle) => handle,
        Err(err) => {
            util::show_error(&mut console, "Button thread failed", &err);
            rand::finalize();
            return;
        }
    };

    let mdns_running = running.clone();
    let mdns_failures = Arc::new(core::sync::atomic::AtomicU32::new(0));
    let mdns_thread_failures = mdns_failures.clone();

    let mdns_thread = match thread::Builder::new()
        .name("mdns-announcer")
        .stack_size(0x4000)
        .spawn(move || {
            while mdns_running.load(Ordering::Acquire) {
                if discovery.announce(&mdns_socket).is_err() {
                    mdns_thread_failures.fetch_add(1, Ordering::Relaxed);
                }
                let _ = svc::sleep_thread(1_000_000_000);
            }
        }) {
        Ok(handle) => handle,
        Err(err) => {
            running.store(false, Ordering::Release);
            let _ = button_thread.join();
            util::show_error(&mut console, "mDNS thread failed", &err);
            rand::finalize();
            return;
        }
    };

    let mut last_verbose_state = verbose.load(Ordering::Acquire);

    while running.load(Ordering::Acquire) {
        let current_verbose_state = verbose.load(Ordering::Acquire);
        if current_verbose_state != last_verbose_state {
            console.write_always(if current_verbose_state {
                "Debug logging enabled.\n"
            } else {
                "Debug logging disabled.\n"
            });
            console.present();
            last_verbose_state = current_verbose_state;
        }

        let failed_announcements = mdns_failures.swap(0, Ordering::AcqRel);
        if failed_announcements > 0 {
            console.write_always(&alloc::format!(
                "mDNS send failed {} time(s).\n",
                failed_announcements
            ));
            console.present();
        }

        if let Ok((stream, addr)) = listener.accept() {
            let _ = writeln!(console, "Accepted connection: {:?}", addr);
            console.present();

            if let Err(err) = stream.set_nonblocking(false) {
                util::show_error(
                    &mut console,
                    "Could not set accepted TCP stream to blocking mode: ",
                    &err,
                );
                continue;
            }

            let (decoded, _) =
                match connection::read_protobuf_message(&stream, OfflineFrame::default()) {
                    Ok(message) => message,
                    Err(err) => {
                        util::show_error(&mut console, "could not decode ", &err);
                        continue;
                    }
                };

            let Some(endpoint_info) = decoded
                .v1
                .and_then(|v1| v1.connection_request)
                .and_then(|request| request.endpoint_info)
            else {
                let _ = writeln!(console, "Missing endpoint info.");
                console.present();
                continue;
            };

            if endpoint_info.len() < 18 {
                let _ = writeln!(console, "Endpoint info is too short.");
                console.present();
                continue;
            }

            let (version, visible, device_type) = util::parse_endpoint_byte(endpoint_info[0]);

            let _ = writeln!(
                console,
                "Version: {}; Visible: {}; Device Type: {}",
                version,
                visible,
                util::match_device_type(&device_type)
            );

            let name_length = endpoint_info[17] as usize;
            let name_start = 18;

            let Some(name_bytes) = endpoint_info.get(name_start..name_start + name_length) else {
                let _ = writeln!(console, "Invalid receiver name length.");
                console.present();
                continue;
            };

            let name = match from_utf8(name_bytes) {
                Ok(name) => name,
                Err(err) => {
                    util::show_error(&mut console, "Could not parse receiver name", &err);
                    continue;
                }
            };

            let _ = writeln!(console, "Name: {}", name);
            console.present();

            let mut rng = match rand::get_rng() {
                Ok(rng) => rng,
                Err(err) => {
                    util::show_error(&mut console, "RNG unavailable", &err);
                    continue;
                }
            };

            let Some((_auth_string, next_proto_secret)) =
                connection::start_ukey_encryption(&stream, &mut console, &mut rng).take()
            else {
                continue;
            };
            let keys = d2d::derive_d2d_keys(&next_proto_secret[..], true);
            let _ = writeln!(console, "UKEY2 handshake complete.");

            let mut buf = Vec::new();

            let response = OfflineFrame {
                version: Some(
                    crate::protos::location::nearby::connections::offline_frame::Version::V1 as i32
                ),
                v1: Some(crate::protos::location::nearby::connections::V1Frame {
                    r#type: Some(ConnectionResponse as i32),
                    connection_response: Some(ConnectionResponseFrame {
                        response: Some(
                            crate::protos::location::nearby::connections::connection_response_frame::ResponseStatus::Accept as i32
                        ),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            };

            if let Err(err) = response.encode(&mut buf) {
                util::show_error(&mut console, "Connection response encoding failed: ", &err);
                continue;
            }
            send_protobuf_message(&stream, response);

            let (client_response, _) =
                match connection::read_protobuf_message(&stream, OfflineFrame::default()) {
                    Ok(message) => message,
                    Err(err) => {
                        util::show_error(&mut console, "Client ConnectionResponse failed: ", &err);
                        continue;
                    }
                };

            if client_response.v1.as_ref().and_then(|v| v.r#type) != Some(ConnectionResponse as i32)
            {
                let _ = writeln!(console, "Expected plaintext client ConnectionResponse");
                console.present();
                continue;
            }

            let mut send_sequence = 1i32;
            let mut receive_sequence = 1i32;

            let mut signed_data = [0u8; 72];
            let mut secret_id_hash = [0u8; 6];
            rng.fill_bytes(&mut signed_data);
            rng.fill_bytes(&mut secret_id_hash);

            let paired_key = PairedKeyEncryptionFrame {
                signed_data: Some(Vec::from(signed_data)),
                secret_id_hash: Some(Vec::from(secret_id_hash)),
                ..Default::default()
            };

            let paired_frame = SharingFrame {
                version: Some(crate::protos::sharing::nearby::frame::Version::V1 as i32),
                v1: Some(crate::protos::sharing::nearby::V1Frame {
                    r#type: Some(SharingFrameType::PairedKeyEncryption as i32),
                    paired_key_encryption: Some(paired_key),
                    ..Default::default()
                }),
                ..Default::default()
            };

            if let Err(err) = transport::send_payload_bytes(
                &stream,
                paired_frame.encode_to_vec(),
                1,
                &keys,
                &mut send_sequence,
                &mut rng,
            ) {
                let _ = writeln!(console, "PairedKeyEncryption send failed: {}", err);
                console.present();
                continue;
            }

            let mut incoming_payload_id: Option<i64> = None;
            let mut incoming_payload_type: Option<i32> = None;
            let mut incoming_file_name: Option<alloc::string::String> = None;
            let mut incoming_payload_total = 0u64;
            let mut incoming_payload_received = 0u64;
            let mut last_progress_percent = u32::MAX;
            let mut transfer_notification: Option<notifications::LiveNotification> = None;
            let mut notification_dismissed = false;
            let mut last_notification_tick = 0u64;
            let mut incoming_payload = Vec::new();
            let mut incoming_text_payloads: Vec<(i64, alloc::string::String)> = Vec::new();
            let mut incoming_wifi_payloads: Vec<(i64, alloc::string::String)> = Vec::new();

            if let Err(err) = stream.set_read_timeout(Some(Duration::from_secs(5))) {
                util::show_error(&mut console, "Could not set TCP read timeout: ", &err);
                continue;
            }

            let mut idle_timeouts = 0u8;

            loop {
                let frame = match connection::recv_frame(&stream) {
                    Ok(frame) => frame,
                    Err(error) if error.contains("TimedOut") || error.contains("timeout") => {
                        idle_timeouts = idle_timeouts.saturating_add(1);

                        if idle_timeouts >= 2 {
                            if let Err(err) = transport::send_keep_alive(
                                &stream,
                                &keys,
                                &mut send_sequence,
                                &mut rng,
                            ) {
                                let _ = writeln!(console, "KeepAlive send failed: {}", err);
                                console.present();
                                break;
                            }

                            let _ = writeln!(console, "Sent encrypted KeepAlive.");
                            console.present();
                            idle_timeouts = 0;
                        }

                        continue;
                    }
                    Err(error) => {
                        let _ = writeln!(console, "TCP receive ended: {}", error);
                        console.present();
                        break;
                    }
                };

                let incoming = match classify_message(frame) {
                    Ok(message) => message,
                    Err(error) => {
                        let _ = writeln!(console, "Unknown incoming message: {}", error);
                        console.present();
                        continue;
                    }
                };

                match incoming {
                    IncomingMessage::SecureMessage(data) => {
                        let plaintext = match decrypt_secure_message(&data, &keys) {
                            Ok(plaintext) => plaintext,
                            Err(err) => {
                                let _ = writeln!(console, "SecureMessage failed: {}", err);
                                console.present();
                                continue;
                            }
                        };

                        let d2d = match DeviceToDeviceMessage::decode(plaintext.as_slice()) {
                            Ok(message) => message,
                            Err(err) => {
                                let _ = writeln!(
                                    console,
                                    "DeviceToDeviceMessage decode failed: {:?}",
                                    err
                                );
                                console.present();
                                continue;
                            }
                        };

                        if d2d.sequence_number != Some(receive_sequence) {
                            let _ = writeln!(
                                console,
                                "Invalid D2D sequence: expected {}, received {:?}",
                                receive_sequence, d2d.sequence_number
                            );
                            console.present();
                            continue;
                        }
                        receive_sequence += 1;

                        let offline = match OfflineFrame::decode(d2d.message()) {
                            Ok(message) => message,
                            Err(err) => {
                                let _ = writeln!(
                                    console,
                                    "Inner OfflineFrame decode failed: {:?}",
                                    err
                                );
                                console.present();
                                continue;
                            }
                        };

                        let offline_type = offline.v1.as_ref().and_then(|v| v.r#type);

                        if offline_type == Some(FrameType::KeepAlive as i32) {
                            let _ = writeln!(console, "Received encrypted KeepAlive.");
                            console.present();
                            continue;
                        }

                        let transfer = offline
                            .v1
                            .as_ref()
                            .and_then(|v| v.payload_transfer.as_ref());
                        if let Some(transfer) = transfer {
                            if let Some(header) = transfer.payload_header.as_ref() {
                                if let Some(id) = header.id {
                                    if incoming_payload_id != Some(id) {
                                        incoming_payload.clear();
                                        incoming_payload_id = Some(id);
                                        incoming_payload_type = header.r#type;
                                        incoming_file_name = header.file_name.clone();
                                        incoming_payload_total =
                                            header.total_size.unwrap_or(0).max(0) as u64;
                                        incoming_payload_received = 0;
                                        last_progress_percent = u32::MAX;
                                        transfer_notification = None;
                                        notification_dismissed = false;
                                        last_notification_tick = 0;
                                    }
                                }
                            }

                            if let Some(chunk) = transfer.payload_chunk.as_ref() {
                                let body = chunk.body.as_deref().unwrap_or_default();
                                let is_last = (chunk.flags.unwrap_or_default() & 1) != 0;
                                let is_file = incoming_payload_type == Some(
                                    crate::protos::location::nearby::connections::payload_transfer_frame::payload_header::PayloadType::File as i32
                                );

                                if is_file {
                                    let id = incoming_payload_id.unwrap_or_default();
                                    let chunk_offset = chunk.offset.unwrap_or(0);
                                    let _ = writeln!(
                                        console,
                                        "File chunk id={} offset={} bytes={} last={}",
                                        id,
                                        chunk_offset,
                                        body.len(),
                                        is_last
                                    );

                                    match crate::receive::write_file_chunk(
                                        id,
                                        incoming_file_name.as_deref(),
                                        chunk_offset,
                                        body,
                                    ) {
                                        Ok(path) => {
                                            let chunk_end = (chunk.offset.unwrap_or(0).max(0)
                                                as u64)
                                                .saturating_add(body.len() as u64);
                                            incoming_payload_received =
                                                incoming_payload_received.max(chunk_end);
                                            let percent = if incoming_payload_total == 0 {
                                                0
                                            } else {
                                                (incoming_payload_received.saturating_mul(100)
                                                    / incoming_payload_total)
                                                    .min(100)
                                                    as u32
                                            };
                                            let filename = incoming_file_name
                                                .as_deref()
                                                .unwrap_or("Receiving file");

                                            if percent != last_progress_percent || is_last {
                                                console.draw_progress(
                                                    filename,
                                                    incoming_payload_received,
                                                    incoming_payload_total,
                                                );
                                                console.present();
                                                last_progress_percent = percent;
                                            }

                                            if transfer_notification.is_none()
                                                && !notification_dismissed
                                            {
                                                let filled = ((percent * 16) / 100) as usize;
                                                let bar = alloc::format!(
                                                    "[{}{}] {}%",
                                                    "▰".repeat(filled),
                                                    "▱".repeat(16 - filled),
                                                    percent
                                                );
                                                transfer_notification =
                                                    match notifications::LiveNotification::start(
                                                        "qshare",
                                                        &alloc::format!("{}\n{}", filename, bar),
                                                    ) {
                                                        Ok(notification) => Some(notification),
                                                        Err(err) => {
                                                            console.write_always(&alloc::format!(
                                                                "Ultrahand notification failed: {}\n",
                                                                err
                                                            ));
                                                            notification_dismissed = true;
                                                            None
                                                        }
                                                    };
                                                if transfer_notification.is_some() {
                                                    last_notification_tick =
                                                        nx::arm::get_system_tick();
                                                }
                                            }

                                            let filled = ((percent * 16) / 100) as usize;
                                            let bar = alloc::format!(
                                                "[{}{}] {}%",
                                                "▰".repeat(filled),
                                                "▱".repeat(16 - filled),
                                                percent
                                            );
                                            let notification_text =
                                                alloc::format!("{}\n{}", filename, bar);
                                            let now = nx::arm::get_system_tick();
                                            let update_interval =
                                                nx::arm::get_system_tick_frequency() / 3;

                                            if let Some(notification) =
                                                transfer_notification.as_ref()
                                            {
                                                if is_last
                                                    || now.saturating_sub(last_notification_tick)
                                                        >= update_interval
                                                {
                                                    if !notification
                                                        .update("qshare", &notification_text)
                                                    {
                                                        transfer_notification = None;
                                                        notification_dismissed = true;
                                                    } else {
                                                        last_notification_tick = now;
                                                    }
                                                }
                                            }

                                            if is_last {
                                                if let Some(notification) =
                                                    transfer_notification.as_ref()
                                                {
                                                    if !notification.finish(
                                                        "qshare",
                                                        &alloc::format!(
                                                            "{}\nFile received",
                                                            filename
                                                        ),
                                                    ) {
                                                        console.write_always(
                                                            "Ultrahand final notification update failed.\n",
                                                        );
                                                    }
                                                }
                                                transfer_notification = None;
                                                notification_dismissed = false;
                                                last_notification_tick = 0;
                                                if incoming_payload_total > 0 {
                                                    match crate::receive::file_size(&path) {
                                                        Ok(actual_size)
                                                            if actual_size as u64
                                                                == incoming_payload_total =>
                                                        {
                                                            console.write_always(&alloc::format!(
                                                                "Saved {} bytes to {}\n",
                                                                actual_size,
                                                                path
                                                            ));
                                                        }
                                                        Ok(actual_size) => {
                                                            console.write_always(&alloc::format!(
                                                                "File size mismatch: expected {}, got {} at {}\n",
                                                                incoming_payload_total,
                                                                actual_size,
                                                                path
                                                            ));
                                                        }
                                                        Err(err) => {
                                                            console.write_always(&alloc::format!(
                                                                "File saved, but verification failed: {}\n",
                                                                err
                                                            ));
                                                        }
                                                    }
                                                } else {
                                                    console.write_always(&alloc::format!(
                                                        "Saved file to {}\n",
                                                        path
                                                    ));
                                                }
                                            }
                                        }
                                        Err(err) => {
                                            let _ =
                                                writeln!(console, "File receive failed: {}", err);
                                            console.present();
                                            break;
                                        }
                                    }
                                    if is_last {
                                        incoming_payload_id = None;
                                        incoming_payload_type = None;
                                        incoming_file_name = None;
                                        incoming_payload_total = 0;
                                        incoming_payload_received = 0;
                                        last_progress_percent = u32::MAX;
                                    }
                                } else {
                                    let offset = chunk.offset.unwrap_or(0);
                                    if offset < 0 || offset as usize > 64 * 1024 * 1024 {
                                        let _ = writeln!(
                                            console,
                                            "Invalid byte payload offset: {}",
                                            offset
                                        );
                                        console.present();
                                        continue;
                                    }

                                    let start = offset as usize;
                                    let end = match start.checked_add(body.len()) {
                                        Some(end) if end <= 64 * 1024 * 1024 => end,
                                        _ => {
                                            let _ = writeln!(
                                                console,
                                                "Byte payload exceeds the receive limit."
                                            );
                                            console.present();
                                            continue;
                                        }
                                    };

                                    if incoming_payload.len() < end {
                                        incoming_payload.resize(end, 0);
                                    }
                                    incoming_payload[start..end].copy_from_slice(body);

                                    if is_last {
                                        let payload = core::mem::take(&mut incoming_payload);
                                        let completed_payload_id =
                                            incoming_payload_id.unwrap_or_default();
                                        incoming_payload_id = None;
                                        incoming_payload_type = None;
                                        incoming_file_name = None;

                                        if let Some((_, title)) = incoming_text_payloads
                                            .iter()
                                            .find(|(id, _)| *id == completed_payload_id)
                                        {
                                            match from_utf8(payload.as_slice()) {
                                                Ok(text) => {
                                                    console.write_always(&alloc::format!(
                                                        "\n{}\n{}\n",
                                                        title,
                                                        text
                                                    ));
                                                }
                                                Err(err) => {
                                                    let _ = writeln!(
                                                        console,
                                                        "Shared text was not valid UTF-8: {:?}",
                                                        err
                                                    );
                                                }
                                            }
                                            console.present();
                                            continue;
                                        }

                                        if let Some((_, ssid)) = incoming_wifi_payloads
                                            .iter()
                                            .find(|(id, _)| *id == completed_payload_id)
                                        {
                                            match WifiCredentials::decode(payload.as_slice()) {
                                                Ok(_credentials) => {
                                                    if ask_wifi_connection(&mut console, ssid) {
                                                        console.write_always(&alloc::format!(
                                                            "Selected Wi-Fi network: {}\nOpen System Settings > Internet > Internet Settings to join it.\n",
                                                            ssid
                                                        ));
                                                    } else {
                                                        console.write_always(
                                                            "Skipped Wi-Fi connection.\n",
                                                        );
                                                    }
                                                    console.present();
                                                }
                                                Err(err) => {
                                                    let _ = writeln!(
                                                        console,
                                                        "Wi-Fi credentials decode failed: {:?}",
                                                        err
                                                    );
                                                    console.present();
                                                }
                                            }
                                            continue;
                                        }

                                        match SharingFrame::decode(payload.as_slice()) {
                                            Ok(share_frame) => {
                                                let share_v1 = share_frame.v1.as_ref();
                                                let share_type = share_v1.and_then(|v| v.r#type);

                                                if share_type
                                                    == Some(
                                                        SharingFrameType::PairedKeyEncryption
                                                            as i32,
                                                    )
                                                {
                                                    let _ = writeln!(
                                                        console,
                                                        "Received PairedKeyEncryption."
                                                    );

                                                    let result = SharingFrame {
                                                    version: Some(
                                                        crate::protos::sharing::nearby::frame::Version::V1 as i32
                                                    ),
                                                    v1: Some(
                                                        crate::protos::sharing::nearby::V1Frame {
                                                            r#type: Some(
                                                                SharingFrameType::PairedKeyResult as i32
                                                            ),
                                                            paired_key_result: Some(
                                                                PairedKeyResultFrame {
                                                                    status: Some(
                                                                        PairedKeyResultStatus::Unable as i32
                                                                    ),
                                                                    ..Default::default()
                                                                }
                                                            ),
                                                            ..Default::default()
                                                        }
                                                    ),
                                                    ..Default::default()
                                                };

                                                    if let Err(err) = transport::send_payload_bytes(
                                                        &stream,
                                                        result.encode_to_vec(),
                                                        2,
                                                        &keys,
                                                        &mut send_sequence,
                                                        &mut rng,
                                                    ) {
                                                        let _ = writeln!(
                                                            console,
                                                            "PairedKeyResult send failed: {}",
                                                            err
                                                        );
                                                    } else {
                                                        let _ = writeln!(
                                                            console,
                                                            "Sent PairedKeyResult: UNABLE."
                                                        );
                                                    }
                                                } else if share_type
                                                    == Some(
                                                        SharingFrameType::PairedKeyResult as i32,
                                                    )
                                                {
                                                    let status = share_v1
                                                        .and_then(|v| v.paired_key_result.as_ref())
                                                        .and_then(|v| v.status);
                                                    let _ = writeln!(
                                                        console,
                                                        "Received PairedKeyResult: {:?}",
                                                        status
                                                    );
                                                } else if share_type
                                                    == Some(SharingFrameType::Introduction as i32)
                                                {
                                                    console.write_always("Incoming transfer\n");

                                                    if let Some(introduction) = share_v1
                                                        .and_then(|v| v.introduction.as_ref())
                                                    {
                                                        incoming_text_payloads.clear();
                                                        incoming_wifi_payloads.clear();

                                                        for metadata in &introduction.text_metadata
                                                        {
                                                            if let Some(payload_id) =
                                                                metadata.payload_id
                                                            {
                                                                incoming_text_payloads.push((
                                                                    payload_id,
                                                                    metadata.text_title.clone().unwrap_or_else(|| {
                                                                        alloc::string::String::from("Shared text")
                                                                    }),
                                                                ));
                                                            }
                                                        }

                                                        for metadata in
                                                            &introduction.wifi_credentials_metadata
                                                        {
                                                            if let Some(payload_id) =
                                                                metadata.payload_id
                                                            {
                                                                incoming_wifi_payloads.push((
                                                                    payload_id,
                                                                    metadata.ssid.clone().unwrap_or_else(|| {
                                                                        alloc::string::String::from("Unknown network")
                                                                    }),
                                                                ));
                                                            }
                                                        }

                                                        for file in &introduction.file_metadata {
                                                            console.write_always(&alloc::format!(
                                                                "{} | {} bytes\n",
                                                                file.name
                                                                    .as_deref()
                                                                    .unwrap_or("Unnamed file"),
                                                                file.size.unwrap_or_default()
                                                            ));
                                                        }

                                                        if introduction.file_metadata.is_empty()
                                                            && introduction.text_metadata.is_empty()
                                                            && introduction
                                                                .wifi_credentials_metadata
                                                                .is_empty()
                                                            && introduction.app_metadata.is_empty()
                                                            && introduction
                                                                .stream_metadata
                                                                .is_empty()
                                                        {
                                                            console.write_always("Introduction contains no attachments.\n");
                                                        }
                                                    }

                                                    console
                                                        .write_always("L: Accept    R: Reject\n");
                                                    console.present();

                                                    let intro_styles =
                                                        hid::NpadStyleTag::Handheld()
                                                            | hid::NpadStyleTag::FullKey()
                                                            | hid::NpadStyleTag::JoyDual()
                                                            | hid::NpadStyleTag::JoyLeft()
                                                            | hid::NpadStyleTag::JoyRight();

                                                    let accepted = match input::Context::new(
                                                        intro_styles,
                                                        2,
                                                    ) {
                                                        Ok(input_ctx) => 'decision: loop {
                                                            for controller in [
                                                                hid::NpadIdType::Handheld,
                                                                hid::NpadIdType::No1,
                                                            ] {
                                                                let mut player = input_ctx
                                                                    .get_player(controller);
                                                                let buttons =
                                                                    player.get_buttons_down();

                                                                if buttons
                                                                    .contains(hid::NpadButton::L())
                                                                {
                                                                    break 'decision true;
                                                                }

                                                                if buttons
                                                                    .contains(hid::NpadButton::R())
                                                                {
                                                                    break 'decision false;
                                                                }
                                                            }

                                                            let _ = svc::sleep_thread(16_000_000);
                                                        },
                                                        Err(err) => {
                                                            let _ = writeln!(
                                                                console,
                                                                "Input initialization failed: {:?}",
                                                                err
                                                            );
                                                            false
                                                        }
                                                    };

                                                    let response = SharingFrame {
                                                    version: Some(crate::protos::sharing::nearby::frame::Version::V1 as i32),
                                                    v1: Some(crate::protos::sharing::nearby::V1Frame {
                                                        r#type: Some(SharingFrameType::Response as i32),
                                                        connection_response: Some(SharingConnectionResponseFrame {
                                                            status: Some(if accepted {
                                                                SharingResponseStatus::Accept as i32
                                                            } else {
                                                                SharingResponseStatus::Reject as i32
                                                            }),
                                                            ..Default::default()
                                                        }),
                                                        ..Default::default()
                                                    }),
                                                    ..Default::default()
                                                };

                                                    if let Err(err) = transport::send_payload_bytes(
                                                        &stream,
                                                        response.encode_to_vec(),
                                                        3,
                                                        &keys,
                                                        &mut send_sequence,
                                                        &mut rng,
                                                    ) {
                                                        let _ = writeln!(
                                                            console,
                                                            "Introduction response send failed: {}",
                                                            err
                                                        );
                                                        console.present();
                                                        break;
                                                    }

                                                    let decision_text = if accepted {
                                                        "Incoming transfer accepted"
                                                    } else {
                                                        "Incoming transfer rejected"
                                                    };

                                                    let _ = writeln!(
                                                        console,
                                                        "Sent introduction response: {}",
                                                        if accepted { "ACCEPT" } else { "REJECT" }
                                                    );

                                                    if !accepted {
                                                        if let Ok(notification) =
                                                            notifications::LiveNotification::start(
                                                                "qshare",
                                                                decision_text,
                                                            )
                                                        {
                                                            notification
                                                                .finish("qshare", decision_text);
                                                        }
                                                    }
                                                    console.present();
                                                } else {
                                                    let _ = writeln!(
                                                        console,
                                                        "Received sharing frame: {:?}",
                                                        share_frame
                                                    );
                                                }
                                            }
                                            Err(err) => {
                                                let _ = writeln!(
                                                    console,
                                                    "Sharing payload decode failed: {:?}",
                                                    err
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            let _ =
                                writeln!(console, "Received encrypted OfflineFrame: {:?}", offline);
                        }
                    }

                    IncomingMessage::OfflineFrame(data) => {
                        let offline = match OfflineFrame::decode(data.as_slice()) {
                            Ok(message) => message,
                            Err(err) => {
                                let _ = writeln!(console, "OfflineFrame decode failed: {:?}", err);
                                console.present();
                                continue;
                            }
                        };

                        let _ = writeln!(
                            console,
                            "Unexpected plaintext OfflineFrame after encryption: {:?}",
                            offline
                        );
                    }
                }

                let current_verbose_state = verbose.load(Ordering::Acquire);
                if current_verbose_state != last_verbose_state {
                    console.write_always(if current_verbose_state {
                        "Debug logging enabled.\n"
                    } else {
                        "Debug logging disabled.\n"
                    });
                    last_verbose_state = current_verbose_state;
                }

                let failed_announcements = mdns_failures.swap(0, Ordering::AcqRel);
                if failed_announcements > 0 {
                    console.write_always(&alloc::format!(
                        "mDNS send failed {} time(s).\n",
                        failed_announcements
                    ));
                }

                console.present();
            }

            console.present();
            drop(stream);
        }

        let _ = svc::sleep_thread(16_000_000);
    }

    running.store(false, Ordering::Release);

    let _ = button_thread.join();
    let _ = mdns_thread.join();

    drop(listener);

    rand::finalize();
}
