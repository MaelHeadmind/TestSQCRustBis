use std::{collections::HashMap, net::IpAddr, time::Instant};

use crate::{alarm, parser::ParsedPacket};

const TIME_ALERT_THRESHOLD: u128 = 1_000_000_000;
const ATTEMPT_THRESHOLD: u8 = 50;

// The dection engine is the componant responsible of detecting suspect frames or flow of frames within the network :
// ssh_attempts : - Key : IP in string to cover IPv4 and IPv6 format more easily
//                - Val : Tuple (number of tries, timestamp of first try)
#[derive(Debug)]
pub struct DetectionEngine {
    pub ssh_attempts: HashMap<IpAddr, (u8, Instant)>,
}

impl DetectionEngine {
    pub fn new() -> Self {
        Self { ssh_attempts: HashMap::new() }
    }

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
            if self.ssh_attempts.get(&src_ip).unwrap().0 >= ATTEMPT_THRESHOLD {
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
}