use std::time::Duration;

use pcap::Capture;

use crate::{engine::DetectionEngine, parser::{check_payload, parse_packet}};

const MAX_PACKET_BEFORE_CLEAN: u32 = 1000;
const MAX_TIME_BEFORE_CLEAN: u64 = 600; // seconds

pub fn sniffer(device_name: &str, verbose: bool) {
    let mut detection_engine = DetectionEngine::new();
    let mut cap = Capture::from_device(device_name)
        .unwrap()
        .promisc(true)
        .immediate_mode(true)
        .open()
        .unwrap();
    let mut packet_count: u32 = 0;
    let mut current_timer: u64 = 0;

    loop {
        let packet = cap.next_packet();
        match &packet {
            Ok(packet) => {
                let ts = Duration::new(
                packet.header.ts.tv_sec as u64,           
                (packet.header.ts.tv_usec as u32) * 1000 
                );
                if let Some(parsed) = parse_packet(&packet.data, ts) {
                    packet_count += 1;
                    if packet_count >= MAX_PACKET_BEFORE_CLEAN || packet.header.ts.tv_sec as u64 - current_timer >= MAX_TIME_BEFORE_CLEAN {
                        detection_engine.clean_storages();
                        packet_count = 0;
                        current_timer = packet.header.ts.tv_sec as u64;
                    }
                    if parsed.get_dst_port() == 22 {
                        detection_engine.add_entry_ssh(&parsed);
                    }
                    if let Some(syn) = parsed.get_syn() && let Some(ack) = parsed.get_ack() {
                        if syn == true && ack == false {
                            detection_engine.add_entry_port_scan(&parsed);
                        }
                    }
                    if verbose {
                        println!("State of detection engine : \n - SSH attempts{:?}\n - PORT SCAN : {:?}\n", &detection_engine.ssh_attempts, &detection_engine.port_scan_attempts);
                        parsed.display_packet();
                        check_payload(&parsed);
                    }            
                } else {
                    eprintln!("Packet ignored (malformed or unsupported)");
                    println!("Untreated packet : {:?}\n", packet);
                }
            }
            Err(pcap::Error::TimeoutExpired) => {
                continue;
            }
            Err(e) => {
                eprintln!("Pcap error: {:?}. Continuing...", e);
                continue;
            }
        }
    }
}
