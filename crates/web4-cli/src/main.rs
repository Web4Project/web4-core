//! `web4` — command-line program for the Web4 network.

use clap::Parser;

/// Web4: identity, posts and sync that keep working without the internet.
#[derive(Parser)]
#[command(name = "web4", version, about)]
struct Cli {}

fn main() {
    let _cli = Cli::parse();
}
