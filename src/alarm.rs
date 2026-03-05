use colored_text::Colorize;

pub fn alert(msg: String) {
    println!("- Alert detected : {}", msg.bright_red())
} 

pub fn details(msg: String) {
    println!("- Details : {}", msg.yellow())
}