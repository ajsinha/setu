const HELP: &str = "setu - Setu command line\n\nUSAGE:\n    setu [OPTIONS]\n\nOPTIONS:\n    -h, --help       Print help\n    -V, --version    Print version";

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("-V" | "--version") => println!("setu {}", env!("CARGO_PKG_VERSION")),
        _ => println!("{HELP}"),
    }
}
