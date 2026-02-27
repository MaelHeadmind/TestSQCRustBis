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
}

pub fn parse_packet(data: &[u8]) -> Option<ParsedPacket> {
    let headers = PacketHeaders::from_ethernet_slice(data) // Result is either Ok or Err
    .ok()?; // If Ok continue else stop function 

    let ethertype = get_ethertype(&headers)?;
    let proto = get_port_transport(&headers)?;
    let d_port = get_dst_port(&headers)?;
    // No "?" here because some ports don't have services (port > 1023)
    let detected_service = get_service(d_port);

    Some(ParsedPacket {
        ethertype: format!("{:?}", ethertype),
        protocol: format!("{:?}", proto),
        dst_port: d_port,
        service: detected_service,
    })
}

fn get_ethertype(headers : &PacketHeaders) -> Option<EtherType> {
    let ethertype_str = match &headers.link {
        Some(LinkHeader::Ethernet2(h)) => Some(h.ether_type),
        _other => None,
    };

    return ethertype_str;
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
    let mut d_port: u16 = 0;
    if let Some(transport) = &headers.transport {
        d_port = match transport {
            TransportHeader::Tcp(t) => t.destination_port,
            TransportHeader::Udp(u) => u.destination_port,
            _ => 0,
        };
    }
    return Some(d_port)
}

// Match the given port to a service listed in Service enum
fn get_service(d_port: u16) -> Service {
    let detected_service: Service;
    detected_service = match d_port {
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
        };
    return detected_service
}

impl ParsedPacket {
    pub fn display_packet(self) {
        println!(
            "   Ethertype : {:?},\n   Protocol : {:?},\n   Dst Port : {:?},\n   Service : {:?}\n", 
    self.ethertype, 
    self.protocol, 
    self.dst_port, 
    self.service
        )
    }
}