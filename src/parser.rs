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
    protocol: String,
    dst_port: u16,
    service: Service,
    payload: Vec<u8>,
    src_ipv4: [u8; 4],
    dst_ipv4: [u8;  4],
    src_ipv6: [u8; 16],
    dst_ipv6: [u8;  16]
}

pub fn parse_packet(data: &[u8]) -> Option<ParsedPacket> {
    let headers = PacketHeaders::from_ethernet_slice(data) // Result is either Ok or Err
    .ok()?; // If Ok continue else stop function 

    let ethertype = get_ethertype(&headers)?;
    println!("Got ethertype");
    let proto = get_port_transport(&headers)?;
    println!("Got proto");
    let d_port = get_dst_port(&headers)?;
    println!("Got dst port");
    // No "?" here because some ports don't have services (port > 1023)
    let detected_service = get_service(d_port);
    println!("Got service");
    let some_data = headers.payload.slice().to_vec();
    println!("Got payload");
    let src_ip4 = get_src_ipv4(&headers);
    println!("Got srcip4");
    let dst_ip4 = get_dst_ipv4(&headers);
    println!("Got dstip4");
    let src_ip6 = get_src_ipv6(&headers);
    println!("Got srcip6");
    let dst_ip6 = get_dst_ipv6(&headers);
    println!("Got dstip6");

    Some(ParsedPacket {
        ethertype: format!("{:?}", ethertype),
        protocol: format!("{:?}", proto),
        dst_port: d_port,
        service: detected_service,
        payload: some_data,
        src_ipv4: src_ip4?,
        dst_ipv4: dst_ip4?,
        src_ipv6: src_ip6?,
        dst_ipv6: dst_ip6?,
    })
}

fn get_ethertype(headers : &PacketHeaders) -> Option<EtherType> {
    match &headers.link {
        Some(LinkHeader::Ethernet2(h)) => Some(h.ether_type),
        _other => None,
    }
}

// Return if frame is either IPv4, IPv6, ARP or None (Uknown)
fn get_port_transport(headers : &PacketHeaders) -> Option<IpNumber> {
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

fn get_dst_ipv4(headers: &PacketHeaders) -> Option<[u8; 4]> {
    match &headers.net {
        Some(NetHeaders::Ipv4(ipv4_header, _)) => Some(ipv4_header.destination),
        _other => None 
    }
}

fn get_src_ipv4(headers: &PacketHeaders) -> Option<[u8; 4]> {
    println!("Got into getsrcip4");
    match &headers.net {
        Some(NetHeaders::Ipv4(ipv4_header, _)) => Some(ipv4_header.source),
        _other => None 
    }
}

fn get_dst_ipv6(headers: &PacketHeaders) -> Option<[u8; 16]> {
    match &headers.net {
        Some(NetHeaders::Ipv6(ipv6_header, _)) => Some(ipv6_header.destination),
        _other => None 
    }
}

fn get_src_ipv6(headers: &PacketHeaders) -> Option<[u8; 16]> {
    match &headers.net {
        Some(NetHeaders::Ipv6(ipv6_header, _)) => Some(ipv6_header.source),
        _other => None 
    }
}



pub fn check_payload(packet: &ParsedPacket) {
    let decoded_payload = String::from_utf8_lossy(&packet.payload);
    println!("Decoded payload : {:?}\n", decoded_payload);
}

impl ParsedPacket {
    pub fn display_packet(&self) {
        println!(
            "   Ethertype : {:?},\n   Protocol : {:?},\n   Dst Port : {:?},\n   Service : {:?},\n   Payload : {:?}\n   src_ipv4 : {:?}\n   dst_ipv4 : {:?}\n   src_ipv6 : {:?}\n   dst_ipv6 : {:?}\n", 
    self.ethertype, 
    self.protocol, 
    self.dst_port, 
    self.service,
    self.payload,
    self.src_ipv4,
    self.dst_ipv4,
    self.src_ipv6,
    self.dst_ipv6
        )
    }
}