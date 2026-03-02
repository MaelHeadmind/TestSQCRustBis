mod sniffer;
mod parser;
mod engine;
mod alarm;

fn main() {

    let device_name = "lo";
    //let device_name = "any";
    sniffer::list_devices();
    sniffer::sniffer(device_name);

}
