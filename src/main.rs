mod cli;
mod dns;
mod scanner;
mod takeover;
mod fingerprints;
mod subdomain;
mod output;

use anyhow::Result;
use clap::Parser;
use colored::*;
use tracing_subscriber;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let args = cli::Args::parse();

    println!();
    println!("{}", "╔══════════════════════════════════════════════════════════╗".bright_cyan());
    println!("{}", "║                                                          ║".bright_cyan());
    println!("{} {} {}", "║".bright_cyan(), "                SUBOVER v1.0                 ".bright_white().bold(), "║".bright_cyan());
    println!("{} {} {}", "║".bright_cyan(), "            Advanced Vulnerability Detection      ".bright_yellow(), "║".bright_cyan());
    println!("{}", "║                                                          ║".bright_cyan());
    println!("{}", "╚══════════════════════════════════════════════════════════╝".bright_cyan());
    println!();

    let scanner = scanner::Scanner::new(args).await?;
    scanner.run().await?;

    Ok(())
}
