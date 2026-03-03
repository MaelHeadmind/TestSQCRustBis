use etherparse::err::packet;
use pcap::{Capture, Device};

use crate::{engine::DetectionEngine, parser::{check_payload, parse_packet}};

pub fn sniffer(device_name: &str) {
    let mut detection_engine = DetectionEngine::new();
    let mut cap = Capture::from_device(device_name)
        .unwrap()
        .promisc(true)
        .immediate_mode(true)
        .open()
        .unwrap();

    while let Ok(packet) = cap.next_packet() {
        if let Some(parsed) = parse_packet(&packet.data) {
            if parsed.get_dst_port() == 22 {
                detection_engine.add_entry_ssh(&parsed);
            }
            if let Some(syn) = parsed.get_syn() && let Some(ack) = parsed.get_ack() {
                if syn == true && ack == false {
                    detection_engine.add_entry_port_scan(&parsed);
                }
            }
            println!("State of detection engine : \n - SSH attempts{:?}\n - PORT SCAN : {:?}\n", &detection_engine.ssh_attempts, &detection_engine.port_scan_attempts);
            parsed.display_packet();
            check_payload(&parsed);
        } else {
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
