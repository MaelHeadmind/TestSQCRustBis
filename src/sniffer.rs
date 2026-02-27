use pcap::{Capture, Device, Packet};

use crate::parser::parse_packet;

pub fn sniffer(device_name: &str) {
    let mut cap = Capture::from_device(device_name)
        .unwrap()
        .promisc(true)
        .immediate_mode(true)
        .open()
        .unwrap();

    while let Ok(packet) = cap.next_packet() {
        if let Some(parsed) = parse_packet(&packet.data) {
            parsed.display_packet();
        } else {
            // Optionnel : afficher un message discret pour le debug
            eprintln!("Packet ignored (malformed or unsupported)");
        }
    }
}

pub fn list_devices() {
    let devices = Device::list().unwrap();
    for dev in devices {
        println!("Device found : {:?} with adresses : {:?}", dev.name, dev.addresses)
    }
}
