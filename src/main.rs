mod sniffer;
mod parser;
mod engine;
mod alarm;
use std::env;
fn main() {

    let mut verbose : bool = false;
    let args : Vec<String> = env::args().collect();

    if args.len() == 2 {
        if &args[1] == "-v" || &args[1] == "--verbose" {
            verbose = true;
        }
    }

    let device_name = "lo";
    //let device_name = "any";
    //sniffer::list_devices();
    sniffer::sniffer(device_name, verbose);

}
