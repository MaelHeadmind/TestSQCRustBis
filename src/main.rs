mod sniffer;
mod parser;
mod engine;

fn main() {

    let device_name = "wlp3s0";
    //let device_name = "any";
    sniffer::list_devices();
    sniffer::sniffer(device_name);

}
