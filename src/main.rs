use pcap::{Capture, Device, Packet};

// This file is gathering everything for now, modules are going to be created/organized during the development process

#[derive(Debug)]
enum EtherType {
    IPv4, // 0x0800
    ARP, // 0x0806
    IPv6, // 0x86DD
    Uknown(),
}
#[derive(Debug)]
enum IPProtocol {
    ICMP, // 1
    TCP, // 6
    UDP, // 17
    Uknown(),
}
#[derive(Debug)]
enum ServicePort {
    FTP, // 20 & 21
    SSHSFTP, // 22
    TELNET, // 23
    SMTP, // 25
    DNS, // 53
    HTTP, // 80
    KERBEROS, // 88
    LDAP, // 389
    HTTPS, // 443
    Uknown(),
}

fn sniffer(device_name: &str) {
    let mut cap = Capture::from_device(device_name)
        .unwrap()
        .promisc(true)
        .immediate_mode(true)
        .open()
        .unwrap();

    while let Ok(packet) = cap.next_packet() {
       println!("\nReceived packet : {:?}", packet);
       //println!("Packet's data : {:?}", packet.data);
       let et = determine_ethertype(&packet);
       println!("EtherType found : {:?}", et);
       let ipp = determine_ip_protocol(&packet);
       println!("IP Protocol found : {:?}", ipp);
       let sp = determine_service_port(&packet);
       println!("Service port found : {:?}", sp);
    }
}

fn determine_ethertype(packet: &Packet) -> Option<EtherType>{
    let data = packet.data;

    if data.len() < 14 {
        return None;
    }

    let ethertype = u16::from_be_bytes([data[12], data[13]]);
    match ethertype {
        0x0800 => Some(EtherType::IPv4),
        0x0806 => Some(EtherType::ARP),
        0x86DD => Some(EtherType::IPv6),
        _other => Some(EtherType::Uknown()),
    }
}

fn determine_ip_protocol(packet: &Packet) -> Option<IPProtocol> {
    let data = packet.data;

    if data.len() < 34 {
        return None;
    }

    let ip_start = 14;

    let version = data[ip_start] >> 4;
    if version != 4 {   
        return None;
    }

    let ip_protocol = data[ip_start + 9];

    match ip_protocol {
        1 => Some(IPProtocol::ICMP),
        6 => Some(IPProtocol::TCP),
        17 => Some(IPProtocol::UDP),
        _other => Some(IPProtocol::Uknown()),
    }
}

fn determine_service_port(packet: &Packet) -> Option<ServicePort> {
    let data = packet.data;

     if data.len() < 54 {
        return None;
    }

    let ip_start = 14;
    let ihl = data[ip_start] & 0x0F;
    let ip_header_len = (ihl * 4) as usize;

    let tcp_start = ip_start + ip_header_len;

    if data.len() < tcp_start + 4 {
        return None;
    }

    let dst_port = u16::from_be_bytes([data[tcp_start + 2], data[tcp_start + 3],
    ]);

    match dst_port {
        20 | 21 => Some(ServicePort::FTP),
        22 => Some(ServicePort::SSHSFTP),
        23 => Some(ServicePort::TELNET),
        25 => Some(ServicePort::SMTP),
        53 => Some(ServicePort::DNS),
        80 => Some(ServicePort::HTTP),
        88 => Some(ServicePort::KERBEROS),
        389 => Some(ServicePort::LDAP),
        443 => Some(ServicePort::HTTPS),
        _other => Some(ServicePort::Uknown()),
    }
}

struct IPPacket {
    
}

fn parse_ip_packet(packet: &Packet) {
    
}

fn list_devices() {
    let devices = Device::list().unwrap();
    for dev in devices {
        println!("Device found : {:?} with adresses : {:?}", dev.name, dev.addresses)
    }
}

fn main() {

    let device_name = "wlp3s0";
    //let device_name = "any";
    list_devices();
    sniffer(device_name);

}
