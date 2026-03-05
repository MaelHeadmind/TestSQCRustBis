use std::{net::{IpAddr, Ipv4Addr, Ipv6Addr}, time::Duration};

use etherparse::{EtherType, IpNumber, LinkHeader, NetHeaders, PacketHeaders, TransportHeader};

#[derive(Debug)]
pub enum Service {
    FTP, // 20 & 21
    SSHSFTP, // 22
    TELNET, // 23
    SMTP, // 25
    DNS, // 53
    HTTP, // 80
    KERBEROS, // 88
    LDAP, // 389
    HTTPS, // 443
    Uknown,
}
#[derive(Debug)]
pub struct ParsedPacket {
    ethertype: String,
    timestamp: Duration,
    protocol: String,
    src_port: u16,
    dst_port: u16,
    service: Service,
    payload: Vec<u8>,
    src_ip: Option<IpAddr>,
    dst_ip: Option<IpAddr>,
    syn_flag: Option<bool>,
    ack_flag: Option<bool>, 
}

pub fn parse_packet(data: &[u8], ts: Duration) -> Option<ParsedPacket> {
    let headers = PacketHeaders::from_ethernet_slice(data) // Result is either Ok or Err
    .ok()?; // If Ok continue else stop function 

    let ethertype = get_ethertype(&headers)?;
    let proto = get_protocol_transport(&headers)?;
    let s_port = get_src_port(&headers)?;
    let d_port = get_dst_port(&headers)?;
    // No "?" here because some ports don't have services (port > 1023)
    let detected_service = get_service(d_port);
    let some_data = headers.payload.slice().to_vec();
    let src = get_src_ip(&headers);
    let dst = get_dst_ip(&headers);
    let syn = get_tcp_syn(&headers);
    let ack = get_tcp_ack(&headers);

    Some(ParsedPacket {
        ethertype: format!("{:?}", ethertype),
        timestamp: ts,
        protocol: format!("{:?}", proto),
        src_port: s_port,
        dst_port: d_port,
        service: detected_service,
        payload: some_data,
        src_ip: src,
        dst_ip: dst,
        syn_flag: syn,
        ack_flag: ack,
    })
}

fn get_ethertype(headers : &PacketHeaders) -> Option<EtherType> {
    match &headers.link {
        Some(LinkHeader::Ethernet2(h)) => Some(h.ether_type),
        _other => None,
    }
}

// Return if frame is either IPv4, IPv6, ARP or None (Uknown)
fn get_protocol_transport(headers : &PacketHeaders) -> Option<IpNumber> {
    match &headers.net {
        Some(NetHeaders::Ipv4(ipv4_header, _extensions)) => {
            return Some(ipv4_header.protocol)
        }
        Some(NetHeaders::Ipv6(ipv6_header, _extensions)) => {
            return Some(ipv6_header.next_header)
        }
        Some(NetHeaders::Arp(_)) => {
            return None
        }
        None => return None,
    }
}

fn get_src_port(headers: &PacketHeaders) -> Option<u16> {
    match &headers.transport {
        Some(TransportHeader::Tcp(t)) => Some(t.source_port),
        Some(TransportHeader::Udp(u)) => Some(u.source_port),
        _other => None,
    }
}

// Retrieves the destination port of a PacketHeaders
fn get_dst_port(headers: &PacketHeaders) -> Option<u16> {
    match &headers.transport {
        Some(TransportHeader::Tcp(t)) => Some(t.destination_port),
        Some(TransportHeader::Udp(u)) => Some(u.destination_port),
        _other => None,
    }
}

// Match the given port to a service listed in Service enum
fn get_service(d_port: u16) -> Service {
    match d_port {
        20 | 21 => Service::FTP,
        22 => Service::SSHSFTP,
        23 => Service::TELNET,
        25 => Service::SMTP,
        53 => Service::DNS,
        80 => Service::HTTP,
        88 => Service::KERBEROS,
        389 => Service::LDAP,
        443 => Service::HTTPS,
        _other => Service::Uknown,
    }
}

fn get_src_ip(headers : &PacketHeaders) -> Option<IpAddr> {
    match &headers.net {
        Some(NetHeaders::Ipv4(ipv4, _)) => Some(IpAddr::V4(Ipv4Addr::from(ipv4.source))),
        Some(NetHeaders::Ipv6(ipv6, _)) => Some(IpAddr::V6(Ipv6Addr::from(ipv6.source))),
        _other => None
    }
}

fn get_dst_ip(headers : &PacketHeaders) -> Option<IpAddr> {
    match &headers.net {
        Some(NetHeaders::Ipv4(ipv4, _)) => Some(IpAddr::V4(Ipv4Addr::from(ipv4.destination))),
        Some(NetHeaders::Ipv6(ipv6, _)) => Some(IpAddr::V6(Ipv6Addr::from(ipv6.destination))),
        _other => None
    }
}

fn get_tcp_syn(headers : &PacketHeaders) -> Option<bool> {
    match &headers.transport {
        Some(TransportHeader::Tcp(t)) => Some(t.syn),
        Some(TransportHeader::Udp(_u)) => None,
        _other => None,
    }
}

fn get_tcp_ack(headers : &PacketHeaders) -> Option<bool> {
    match &headers.transport {
        Some(TransportHeader::Tcp(t)) => Some(t.ack),
        Some(TransportHeader::Udp(_u)) => None,
        _other => None,
    }
}

pub fn check_payload(packet: &ParsedPacket) {
    let decoded_payload = String::from_utf8_lossy(&packet.payload);
    println!("Decoded payload : {}\n", decoded_payload);
}

impl ParsedPacket {
    pub fn display_packet(&self) {
        println!(
            "   Ethertype : {},\n   Protocol : {},\n   Src Port : {:?},\n   Dst Port : {:?},\n   Service : {:?},\n   Payload : {:?}\n   src_ip : {:?}\n   dst_ip : {:?}\n",
    self.ethertype, 
    self.protocol,
    self.src_port, 
    self.dst_port, 
    self.service,
    self.payload,
    self.src_ip,
    self.dst_ip,
        )
    }
    pub fn get_ethertype(&self) -> &str {
        &self.ethertype
    }
    pub fn get_timestamp(&self) -> Duration {
        self.timestamp
    }
    pub fn get_protocol(&self) -> &str {
        &self.protocol
    }
    pub fn get_dst_port(&self) -> u16 {
        self.dst_port
    }
    pub fn get_service(&self) -> &Service {
        &self.service
    }
    pub fn get_src_ip(&self) -> Option<IpAddr> {
        self.src_ip
    }
    pub fn get_dst_ip(&self) -> Option<IpAddr> {
        self.dst_ip
    }
    pub fn get_syn(&self) -> Option<bool> {
        self.syn_flag
    }
    pub fn get_ack(&self) -> Option<bool> {
        self.ack_flag
    }

}