use std::{collections::HashMap, net::IpAddr, time::Duration};

use crate::{alarm, parser::ParsedPacket};

const TIME_ALERT_THRESHOLD: u128 = 5_000_000_000; // If SSH_ATTEMPT_THRESHOLD ssh connections have been tried in less than this amount of time (in nano seconds), checing the amount of tries
const SSH_ATTEMPT_THRESHOLD: u8 = 50; // Amount of attempted ssh connection that triggers an alert
const PORT_SCAN_ATTEMPTS_THRESHOLD: usize = 100; // Amount of scanned ports that triggers an alert
const TIMEOUT_SSH_RESET: u64 = 5; // Reset ssh attempts counter after 5 seconds
const CLEANING_TIMEOUT: u64 = 60; // * Period of time used for cleaning function (clean_storages) -> might change

// The dection engine is the componant responsible of detecting suspect frames or flow of frames within the network :
// ssh_attempts : - Key : IP in string to cover IPv4 and IPv6 format more easily
//                - Val : Tuple (number of tries, timestamp of first try)
#[derive(Debug)]
// Contains :
// - A Hashmap to store all ssh attempts from a key source ip to detect ssh brute force attempts
// - Another to store all port scan attempts from a key source ip
pub struct DetectionEngine {
    // Key : Source IP adress, Value : (attempts counter, timestamp of first try)
    pub ssh_attempts: HashMap<IpAddr, (u8, Duration)>,
    // Key : Source IP adress, Value : (aimed ports, timestamp of first scan)
    pub port_scan_attempts : HashMap<IpAddr, HashMap<u16, Duration>>
}

impl DetectionEngine {
    pub fn new() -> Self {
        Self { ssh_attempts: HashMap::new(), port_scan_attempts: HashMap::new() }
    }

    pub fn add_entry_ssh(&mut self, packet: &ParsedPacket) {
        if packet.get_dst_port() != 22 {
            return
        }
        let src_ip = match packet.get_src_ip() {
            Some(src_ip) => src_ip,
            None => return
        };

        let ssh_val = self
        .ssh_attempts
        .entry(src_ip)
        .or_insert_with(||(0, packet.get_timestamp()));

        ssh_val.0 += 1;

        // Logic here :
        // If number of tries by a single IP >= SSH_ATTEMPT_THRESHOLD -> checking if done under TIME_ALERT_THRESHOLD -> if yes -> ALERT SSH BRUTE FORCE
        // If timestamp of first connection too old (>= TIMEOUT_SSH_RESET) -> reset counter of tries at 0

        let current_timestamp = packet.get_timestamp();

        if ssh_val.0 >= SSH_ATTEMPT_THRESHOLD {
            // If time elapsed since first ssh attemps : alert
            if &current_timestamp.as_nanos() - ssh_val.1.as_nanos() <= TIME_ALERT_THRESHOLD {
                let msg = format!("SSH BRUTE FORCE ATTEMPT FROM SOURCE IP : {} ({} total tries)\n", src_ip, ssh_val.0);
                alarm::alert(msg);
                ssh_val.0 = 0;
                ssh_val.1 = current_timestamp;
                return;
            }
        }

        if &current_timestamp.as_secs() - ssh_val.1.as_secs() >= TIMEOUT_SSH_RESET {
                ssh_val.1 = current_timestamp;
                ssh_val.0 = 1;
            }
        
    }

    pub fn add_entry_port_scan(&mut self, packet: &ParsedPacket) {
        
        // Source ip is IP of a possible "attacker" (or just a sending IP in general)
        let src_ip = match packet.get_src_ip() {
            Some(src_ip) => src_ip,
            None => return,
        };

        let tmp_scanned_ports = &mut self.port_scan_attempts;

        // If IP not registered, insert it with a new hasmap as value
        let scanned_ports = tmp_scanned_ports
        .entry(src_ip)
        .or_insert_with(HashMap::new);

        // Add the scaned port to the corresponding source IP
        scanned_ports
        .entry(packet.get_dst_port())
        .or_insert(packet.get_timestamp());

        // * Must reset properly after alarm to not saturate logs
        let scanned_ports_amount = scanned_ports.len();
        if scanned_ports_amount >= PORT_SCAN_ATTEMPTS_THRESHOLD {
            let msg = format!("PORT SCANNING FROM SOURCE IP : {} ({} ports scanned)", src_ip, scanned_ports_amount); 
            alarm::alert(msg);
            alarm::details(format!("{:?}", scanned_ports));
            let reset_hashmap :HashMap<u16,Duration> = HashMap::new();
            tmp_scanned_ports
            .entry(src_ip)
            .insert_entry(reset_hashmap);
        }
    }

    // Clean_storages' purpose is to clean ips that are too old and are thus not relevant anymore. It keeps the data structures clean and prevents overloading in order to not saturate the CPU and RAM usage.
    pub fn clean_storages(&mut self) {
        println!("\n-- Cleaning storages to erase outdated data... --\n");
        // Get rid of IPs which did not do an SSH request for a long time
        self.ssh_attempts.retain(|_, v| v.1.as_secs() <= CLEANING_TIMEOUT);

        self.port_scan_attempts.retain(|_ip, ports_map| {
            // Get rid of ports which timestamp is greater than CLEANING_TIMEOUT
            ports_map.retain(|_port, timestamp| {
                return timestamp.as_secs() <= CLEANING_TIMEOUT
            });

            // If no more ports for an IP, get rid of the IP
            return !ports_map.is_empty()
        });
    }
}