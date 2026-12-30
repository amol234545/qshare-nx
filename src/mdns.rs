extern crate alloc;

use core::net::Ipv4Addr;

use alloc::{format, vec::Vec};
use nx::socket::net::UdpSocket;
use simple_dns::rdata::{RData, A, PTR, SRV, TXT};
use simple_dns::{Name, Packet, PacketFlag, ResourceRecord, CLASS};

pub fn mdns_service(
    name: &str,
    service_type: &str,
    port: u16,
    domain: &str,
    txt_records: &[&str],
    ip: [u8; 4],
) -> simple_dns::Result<Vec<u8>> {
    let service_str = format!("{service_type}.{domain}");
    let instance_str = format!("{name}.{service_type}.{domain}");
    let host_str = format!("qshare-{}.{}", name.replace('_', ""), domain);

    let service = Name::new_unchecked(&service_str);
    let instance = Name::new_unchecked(&instance_str);
    let host = Name::new_unchecked(&host_str);

    let mut txt = TXT::new();

    if txt_records.is_empty() {
        txt.add_string("")?;
    } else {
        for record in txt_records {
            txt.add_string(record)?;
        }
    }

    let mut packet = Packet::new_reply(0);
    packet.set_flags(PacketFlag::AUTHORITATIVE_ANSWER);

    // PTR
    packet.answers.push(ResourceRecord::new(
        service,
        CLASS::IN,
        4500,
        RData::PTR(PTR(instance.clone())),
    ));

    // SRV
    packet.answers.push(
        ResourceRecord::new(
            instance.clone(),
            CLASS::IN,
            120,
            RData::SRV(SRV {
                priority: 0,
                weight: 0,
                port,
                target: host.clone(),
            }),
        )
        .with_cache_flush(true),
    );

    // TXT
    packet.answers.push(
        ResourceRecord::new(instance, CLASS::IN, 4500, RData::TXT(txt)).with_cache_flush(true),
    );

    // IPv4 address
    packet.answers.push(
        ResourceRecord::new(
            host,
            CLASS::IN,
            120,
            RData::A(A {
                address: u32::from_be_bytes(ip),
            }),
        )
        .with_cache_flush(true),
    );

    packet.build_bytes_vec()
}

pub fn init_mdns(interface_ip: Ipv4Addr) -> nx::result::Result<UdpSocket> {
    let sock = UdpSocket::bind(Ipv4Addr::UNSPECIFIED, Some(5353))?;
    sock.set_multicast_ttl(255)?;
    sock.set_multicast_loop(true)?;
    sock.join_multicast_group(Ipv4Addr::new(224, 0, 0, 251), interface_ip)?;
    Ok(sock)
}

pub fn send_mdns(sock: &UdpSocket, packet: &[u8]) -> nx::result::Result<()> {
    sock.send_to(packet, (Ipv4Addr::new(224, 0, 0, 251), 5353))
}
