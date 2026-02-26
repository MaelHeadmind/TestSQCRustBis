use pcap::{Capture, Device};

fn sniffer(device_name: &str) {
    let mut cap = Capture::from_device(device_name)
        .unwrap()
        .promisc(true)
        .immediate_mode(true)
        .open()
        .unwrap();

    while let Ok(packet) = cap.next_packet() {
       println!("Received packet : {:?}", packet)   
    }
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
