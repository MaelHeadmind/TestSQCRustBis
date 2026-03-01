use std::collections::HashMap;

// The dection engine is the componant responsible of detecting suspect frames or flow of frames within the network :
// ssh_attempts : - Key : IP in string to cover IPv4 and IPv6 format more easily
//                - Val : Tuple (number of tries, timestamp of first try)
struct DetectionEngine {
    ssh_attempts: HashMap<String, (u8, f64)>,
}