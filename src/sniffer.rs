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
        let parsed_packet = parse_packet(&packet.data);
        parsed_packet.expect("Error in parsed_packet").display_packet() 
    }
}

pub fn list_devices() {
    let devices = Device::list().unwrap();
    for dev in devices {
        println!("Device found : {:?} with adresses : {:?}", dev.name, dev.addresses)
    }
}
