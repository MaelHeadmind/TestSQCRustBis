use std::{collections::HashMap, net::IpAddr, time::Instant};

use crate::{alarm, parser::ParsedPacket};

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
        let dst_ip = match packet.dst_ip {
            Some(dst_ip) => dst_ip,
            None => return
        };

        if !self.ssh_attempts.contains_key(&dst_ip) {
            self.ssh_attempts.insert(dst_ip, (1, Instant::now()));
        } else {
            self.ssh_attempts.get_mut(&dst_ip).unwrap().0 += 1;
            if self.ssh_attempts.get(&dst_ip).unwrap().0 >= 50 {
                if self.ssh_attempts
                .get(&dst_ip)
                .unwrap()
                .1
                .elapsed()
                .as_nanos() <= 1_000_000_000 {
                let msg = format!("SSH BRUTE FORCE ATTEMPT ON DESTINATION IP : {}\n", dst_ip);
                alarm::alert(msg);
                }
            }
        }
        
    }
}