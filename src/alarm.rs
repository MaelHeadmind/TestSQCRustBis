use colored_text::Colorize;

pub fn alert(msg: String) {
    println!("- Alert detected : {}", msg.red())
} 