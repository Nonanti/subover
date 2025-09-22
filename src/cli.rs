use clap::Parser;

#[derive(Parser, Debug, Clone)]
#[command(name = "subover")]
#[command(author = "Security Researcher")]
#[command(version = "1.0.0")]
#[command(about = "Fast subdomain takeover vulnerability scanner for bug bounty hunters", long_about = None)]
pub struct Args {
    #[arg(short, long, help = "Target domain to scan")]
    pub domain: String,

    #[arg(short = 'w', long, help = "Wordlist file for subdomain enumeration")]
    pub wordlist: Option<String>,

    #[arg(short = 't', long, default_value = "100", help = "Number of concurrent threads")]
    pub threads: usize,

    #[arg(short = 'o', long, help = "Output file path")]
    pub output: Option<String>,

    #[arg(short = 'j', long, help = "Output in JSON format")]
    pub json: bool,

    #[arg(short = 'v', long, help = "Verbose output")]
    pub verbose: bool,

    #[arg(long, help = "Timeout for HTTP requests in seconds", default_value = "10")]
    pub timeout: u64,

    #[arg(long, help = "Check for specific service takeover")]
    pub service: Option<String>,

    #[arg(long, help = "Use external APIs for subdomain enumeration")]
    pub use_apis: bool,

    #[arg(long, help = "Verify takeover with HTTP requests")]
    pub verify: bool,
}