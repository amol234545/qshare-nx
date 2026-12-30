extern crate alloc;
extern crate nx;

use crate::console::ScreenConsole;
use crate::{mdns, util};

use alloc::{format, vec::Vec};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use core::fmt::Write;
use nx::rand::{self, Rng};
use nx::socket::net::UdpSocket;

pub struct Discovery {
    packet: Vec<u8>,
}

impl Discovery {
    pub fn new(console: &mut ScreenConsole, port: u16) -> Option<Self> {
        let mut gen = match rand::get_rng() {
            Ok(rng) => rng,
            Err(err) => {
                util::show_error(console, "RNG unavailable", &err);
                return None;
            }
        };

        let endpoint_id = match util::random_alphanumeric_4() {
            Ok(id) => id,
            Err(err) => {
                util::show_error(console, "Endpoint ID generation failed", &err);
                return None;
            }
        };

        let mut identification = [0u8; 16];
        gen.fill_bytes(&mut identification);

        let nickname = match util::get_switch_nickname() {
            Ok(buf) => buf,
            Err(err) => {
                let _ = writeln!(console, "Nickname IPC failed: {:?}", err);

                let mut fallback = [0u8; 0x80];
                let name = b"Nintendo Switch";
                fallback[..name.len()].copy_from_slice(name);
                fallback
            }
        };

        let nick = util::parse_nickname(&nickname);

        let mut n_record = Vec::new();
        n_record.push(util::make_endpoint_byte(1, true, 2));
        n_record.extend_from_slice(&identification);
        n_record.push(nick.len() as u8);
        n_record.extend_from_slice(nick.as_bytes());

        let n_record_encoded = URL_SAFE_NO_PAD.encode(n_record);

        let mdns_name = URL_SAFE_NO_PAD.encode([
            0x23,
            endpoint_id[0],
            endpoint_id[1],
            endpoint_id[2],
            endpoint_id[3],
            0xfc,
            0x9f,
            0x5e,
            0x00,
            0x00,
        ]);

        let _ = writeln!(console, "Checking network connection...");
        console.present();

        let ip = match util::get_switch_ip() {
            Ok([0, 0, 0, 0]) => {
                let _ = writeln!(console, "No active IPv4 connection.");
                console.present();
                return None;
            }
            Ok(ip) => ip,
            Err(err) => {
                util::show_error(console, "IP lookup failed", &err);
                return None;
            }
        };

        let _ = writeln!(
            console,
            "Switch IP: {}.{}.{}.{}",
            ip[0], ip[1], ip[2], ip[3]
        );

        let _ = writeln!(console, "mDNS name: {}", mdns_name);
        console.present();

        let txt = format!("n={}", n_record_encoded);

        let packet = match mdns::mdns_service(
            &mdns_name,
            "_FC9F5ED42C8A._tcp",
            port,
            "local.",
            &[&txt],
            ip,
        ) {
            Ok(packet) => packet,
            Err(err) => {
                util::show_error(console, "mDNS packet formatting failed", &err);
                return None;
            }
        };

        Some(Self { packet })
    }

    pub fn announce(&self, socket: &UdpSocket) -> nx::result::Result<()> {
        mdns::send_mdns(socket, &self.packet)
    }
}
