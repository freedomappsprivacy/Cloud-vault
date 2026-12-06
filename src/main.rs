use vault::{cli, gui, secure};

#[global_allocator]
static ALLOC: secure::ZeroOnFree = secure::ZeroOnFree;

fn main() {
    secure::harden_process();
    if !secure::install_sqlite_zeroing() {
        eprintln!("Warning: could not make SQLite wipe freed memory.");
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        if let Err(e) = gui::run() {
            eprintln!("Could not open the window: {e:#}\n\n{}", cli::HELP);
            std::process::exit(1);
        }
        return;
    }
    match cli::run(&args) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("Error: {e:#}");
            std::process::exit(1);
        }
    }
}
