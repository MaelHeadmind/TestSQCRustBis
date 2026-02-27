use etherparse::{PacketHeaders, LinkHeader, TransportHeader};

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

    let ethertype_str = match headers.link {
        Some(LinkHeader::Ethernet2(h)) => format!("0x{:?}", h.ether_type),
        _ => "Unknown".to_string(),
    };

    let prot = headers.net;
    let mut d_port = 0;
    let mut detected_service = Service::Uknown;

    if let Some(transport) = headers.transport {
        d_port = match transport {
            TransportHeader::Tcp(t) => t.destination_port,
            TransportHeader::Udp(u) => u.destination_port,
            _ => 0,
        };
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
    }

    Some(ParsedPacket {
        ethertype: ethertype_str,
        protocol: format!("{:?}", prot),
        dst_port: d_port,
        service: detected_service,
    })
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