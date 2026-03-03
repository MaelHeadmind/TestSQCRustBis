use std::{collections::{HashMap, HashSet}, net::IpAddr, time::Instant};

use crate::{alarm, parser::ParsedPacket};

const TIME_ALERT_THRESHOLD: u128 = 1_000_000_000;
const SSH_ATTEMPT_THRESHOLD: u8 = 50;
const PORT_SCAN_ATTEMPTS_THRESHOLD: usize = 100;
const CLEANING_TIMEOUT: u64 = 600;

// The dection engine is the componant responsible of detecting suspect frames or flow of frames within the network :
// ssh_attempts : - Key : IP in string to cover IPv4 and IPv6 format more easily
//                - Val : Tuple (number of tries, timestamp of first try)
#[derive(Debug)]
// Contains :
// - A Hashmap to store all ssh attempts from a key source ip to detect ssh brute force attempts
// - Another to store all port scan attempts from a key source ip
pub struct DetectionEngine {
    // Key : Source IP adress, Value : (attempts counter, timestamp of first try)
    pub ssh_attempts: HashMap<IpAddr, (u8, Instant)>,
    // Key : Source IP adress, Value : aimed ports
    pub port_scan_attempts : HashMap<IpAddr, HashSet<u16>>
}

impl DetectionEngine {
    pub fn new() -> Self {
        Self { ssh_attempts: HashMap::new(), port_scan_attempts: HashMap::new() }
    }

    // * Need to reset if elapsed time between two tries is long enough (slow attack or error in attacker setup)
    pub fn add_entry_ssh(&mut self, packet: &ParsedPacket) {
        if packet.get_dst_port() != 22 {
            return
        }
        let src_ip = match packet.get_src_ip() {
            Some(src_ip) => src_ip,
            None => return
        };

        if !self.ssh_attempts.contains_key(&src_ip) {
            self.ssh_attempts.insert(src_ip, (1, Instant::now()));
        } else {
            self.ssh_attempts.get_mut(&src_ip).unwrap().0 += 1;
            if self.ssh_attempts.get(&src_ip).unwrap().0 >= SSH_ATTEMPT_THRESHOLD {
                if self.ssh_attempts
                .get(&src_ip)
                .unwrap()
                .1
                .elapsed()
                .as_nanos() <= TIME_ALERT_THRESHOLD {
                    let msg = format!("SSH BRUTE FORCE ATTEMPT FROM SOURCE IP : {}\n", src_ip);
                    alarm::alert(msg);
                }
            }
        }
        
    }

    pub fn add_entry_port_scan(&mut self, packet: &ParsedPacket) {
        
        let src_ip = match packet.get_src_ip() {
            Some(src_ip) => src_ip,
            None => return,
        };

        println!("In add entry port scan, port : {}", packet.get_dst_port());

        let scanned_ports = self.port_scan_attempts
        .entry(src_ip)
        .or_insert_with(HashSet::new);

        scanned_ports.insert(packet.get_dst_port());

        if scanned_ports.len() >= PORT_SCAN_ATTEMPTS_THRESHOLD {
            let msg = format!("PORT SCANNING DETECTED FROM SOURCE IP {} ({} ports scanned)", src_ip, scanned_ports.len()); 
            alarm::alert(msg);
        }
    }

    // Clean_storages' purpose is to clean ips that are too old and are thus not relevant anymore. It keeps the data structures clean and prevents overloading in order to not saturate the CPU and RAM usage.
    pub fn clean_storages(&mut self) {
        self.ssh_attempts.retain(|_, v| v.1.elapsed().as_secs() <= CLEANING_TIMEOUT);

        //self.port_scan_attempts.retain(f);
    }
}