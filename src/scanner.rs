use anyhow::Result;
use colored::*;
use futures::stream::{self, StreamExt};
use indicatif::{ProgressBar, ProgressStyle};
use std::sync::Arc;
use tokio::sync::Semaphore;

use crate::cli::Args;
use crate::dns::{DnsResolver, DnsRecord};
use crate::output::OutputFormatter;
use crate::subdomain::{Subdomain, SubdomainEnumerator};
use crate::takeover::{TakeoverChecker, TakeoverResult};

pub struct Scanner {
    args: Args,
    dns_resolver: DnsResolver,
    takeover_checker: TakeoverChecker,
    output_formatter: OutputFormatter,
}

impl Scanner {
    pub async fn new(args: Args) -> Result<Self> {
        let dns_resolver = DnsResolver::new()?;
        let takeover_checker = TakeoverChecker::new(args.timeout, args.verify)?;
        let output_formatter = OutputFormatter::new(args.json);

        Ok(Self {
            args,
            dns_resolver,
            takeover_checker,
            output_formatter,
        })
    }

    pub async fn run(&self) -> Result<()> {
        println!("{}", "┌─────────────────────────────────────────────────────────┐".bright_black());
        println!("{}  {} {}", "│".bright_black(), "Target:".bright_yellow().bold(), self.args.domain.bright_white().bold());
        println!("{}  {} {}", "│".bright_black(), "Threads:".bright_cyan(), self.args.threads.to_string().bright_white());
        println!("{}  {} {}", "│".bright_black(), "Timeout:".bright_cyan(), format!("{}s", self.args.timeout).bright_white());
        println!("{}  {} {}", "│".bright_black(), "Mode:".bright_cyan(), if self.args.verify { "Deep Scan".bright_green() } else { "Fast Scan".bright_yellow() });
        println!("{}", "└─────────────────────────────────────────────────────────┘".bright_black());
        println!();

        println!("{} {} {}", "[1/3]".bright_magenta().bold(), "▶".bright_cyan(), "SUBDOMAIN ENUMERATION".bright_white().bold());
        println!("{}", "     ════════════════════════════════".bright_black());
        let subdomains = self.enumerate_subdomains().await?;
        println!("     {} {} {}", "[+]".green().bold(), "Found".bright_white(), format!("{} subdomains", subdomains.len()).bright_green().bold());
        println!();

        println!("{} {} {}", "[2/3]".bright_magenta().bold(), "▶".bright_cyan(), "DNS RESOLUTION".bright_white().bold());
        println!("{}", "     ════════════════════════════════".bright_black());
        let dns_records = self.resolve_dns(&subdomains).await?;
        let resolved_count = dns_records.iter().filter(|r| r.is_resolved).count();
        let unresolved_count = dns_records.len() - resolved_count;
        println!("     {} {} {} | {} {}",
            "[+]".green().bold(),
            "Resolved:".bright_white(),
            resolved_count.to_string().bright_green().bold(),
            "[-] Unresolved:".bright_red(),
            unresolved_count.to_string().bright_red()
        );
        println!();

        println!("{} {} {}", "[3/3]".bright_magenta().bold(), "▶".bright_cyan(), "VULNERABILITY DETECTION".bright_white().bold());
        println!("{}", "     ════════════════════════════════".bright_black());
        let results = self.check_takeovers(&dns_records).await?;

        let vulnerable_count = results.iter().filter(|r| r.vulnerable).count();
        println!();

        if vulnerable_count > 0 {
            println!("{}", "╔══════════════════════════════════════════════════════════╗".bright_red());
            println!("{} {}", "║".bright_red(), format!(" [!] {} VULNERABILITIES DETECTED! ", vulnerable_count).bright_red().bold().on_black());
            println!("{}", "╚══════════════════════════════════════════════════════════╝".bright_red());
            println!();
            self.print_vulnerabilities(&results);
        } else {
            println!("{}", "╔══════════════════════════════════════════════════════════╗".bright_green());
            println!("{} {} {}", "║".bright_green(), "   [+] ALL CLEAR - No vulnerabilities found!   ".bright_green().bold(), "║".bright_green());
            println!("{}", "╚══════════════════════════════════════════════════════════╝".bright_green());
        }

        if let Some(output_path) = &self.args.output {
            self.output_formatter.save_to_file(&results, output_path)?;
            println!();
            println!("{} Results saved to {}", "✓".green().bold(), output_path.bright_white());
        }

        Ok(())
    }

    async fn enumerate_subdomains(&self) -> Result<Vec<Subdomain>> {
        let mut enumerator = SubdomainEnumerator::new(self.args.domain.clone());

        let pb = ProgressBar::new_spinner();
        pb.set_style(
            ProgressStyle::default_spinner()
                .template("     {spinner:.cyan} {msg}")
                .unwrap()
                .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"),
        );
        pb.set_message("Searching for subdomains...".bright_yellow().to_string());

        let subdomains = enumerator.enumerate(
            self.args.wordlist.clone(),
            self.args.use_apis,
        ).await?;

        pb.finish_and_clear();
        Ok(subdomains)
    }

    async fn resolve_dns(&self, subdomains: &[Subdomain]) -> Result<Vec<DnsRecord>> {
        let semaphore = Arc::new(Semaphore::new(self.args.threads));
        let pb = ProgressBar::new(subdomains.len() as u64);

        pb.set_style(
            ProgressStyle::default_bar()
                .template("     [{elapsed_precise}] {bar:40.cyan/blue} {pos:>4}/{len:4} {msg}")
                .unwrap()
                .progress_chars("█▓▒░ "),
        );

        let dns_resolver = Arc::new(self.dns_resolver.clone());

        let results: Vec<DnsRecord> = stream::iter(subdomains.iter())
            .map(|subdomain| {
                let sem = semaphore.clone();
                let resolver = dns_resolver.clone();
                let domain = subdomain.full_domain.clone();
                let pb = pb.clone();

                async move {
                    let _permit = sem.acquire().await.unwrap();
                    pb.set_message(format!("Resolving {}", domain));
                    let result = resolver.resolve(&domain).await.unwrap_or_else(|_| DnsRecord {
                        subdomain: domain.clone(),
                        ips: Vec::new(),
                        cnames: Vec::new(),
                        is_resolved: false,
                    });
                    pb.inc(1);
                    result
                }
            })
            .buffer_unordered(self.args.threads)
            .collect()
            .await;

        pb.finish_and_clear();
        Ok(results)
    }

    async fn check_takeovers(&self, dns_records: &[DnsRecord]) -> Result<Vec<TakeoverResult>> {
        let semaphore = Arc::new(Semaphore::new(self.args.threads));
        let pb = ProgressBar::new(dns_records.len() as u64);

        pb.set_style(
            ProgressStyle::default_bar()
                .template("     [{elapsed_precise}] {bar:40.cyan/blue} {pos:>4}/{len:4} {msg}")
                .unwrap()
                .progress_chars("█▓▒░ "),
        );

        let takeover_checker = Arc::new(self.takeover_checker.clone());

        let results: Vec<TakeoverResult> = stream::iter(dns_records.iter())
            .map(|dns_record| {
                let sem = semaphore.clone();
                let checker = takeover_checker.clone();
                let record = dns_record.clone();
                let pb = pb.clone();

                async move {
                    let _permit = sem.acquire().await.unwrap();
                    pb.set_message(format!("Checking {}", record.subdomain));
                    let result = checker.check(&record).await.unwrap_or_else(|_| TakeoverResult {
                        subdomain: record.subdomain.clone(),
                        vulnerable: false,
                        service: None,
                        cname: record.cnames.clone(),
                        reason: "Check failed".to_string(),
                        confidence: "Error".to_string(),
                        http_status: None,
                        response_snippet: None,
                    });
                    pb.inc(1);
                    result
                }
            })
            .buffer_unordered(self.args.threads)
            .collect()
            .await;

        pb.finish_and_clear();
        Ok(results)
    }

    fn print_vulnerabilities(&self, results: &[TakeoverResult]) {
        let mut vuln_index = 1;
        for result in results {
            if result.vulnerable {
                let severity_prefix = match result.confidence.as_str() {
                    "Critical" => "[CRITICAL]",
                    "High" => "[HIGH]",
                    "Medium" => "[MEDIUM]",
                    _ => "[LOW]",
                };

                println!("{}", "╔══════════════════════════════════════════════════════════════════════════╗".bright_magenta());
                println!("{} {} {} {}",
                    "║".bright_magenta(),
                    severity_prefix.bright_red().bold(),
                    format!("VULNERABILITY #{}", vuln_index).bright_white().bold(),
                    "║".bright_magenta()
                );
                println!("{}", "╠══════════════════════════════════════════════════════════════════════════╣".bright_magenta());

                println!("{} {} {} {}",
                    "║".bright_magenta(),
                    "Subdomain:".bright_cyan().bold(),
                    result.subdomain.bright_red().bold().underline(),
                    " ".repeat(75 - result.subdomain.len() - 10) + &"║".bright_magenta().to_string()
                );

                if let Some(service) = &result.service {
                    println!("{} {} {} {}",
                        "║".bright_magenta(),
                        "Service:  ".bright_cyan().bold(),
                        service.bright_yellow(),
                        " ".repeat(75 - service.len() - 10) + &"║".bright_magenta().to_string()
                    );
                }

                if !result.cname.is_empty() {
                    let cname_chain = result.cname.join(" -> ");
                    println!("{} {} {}",
                        "║".bright_magenta(),
                        "CNAME:    ".bright_cyan().bold(),
                        "║".bright_magenta()
                    );
                    println!("{} {}    {} {}",
                        "║".bright_magenta(),
                        " ".repeat(10),
                        cname_chain.bright_white().italic(),
                        "║".bright_magenta()
                    );
                }

                let confidence_display = match result.confidence.as_str() {
                    "Critical" => format!("[{}]", result.confidence).bright_red().bold().blink(),
                    "High" => format!("[{}]", result.confidence).bright_red().bold(),
                    "Medium" => format!("[{}]", result.confidence).bright_yellow().bold(),
                    _ => format!("[{}]", result.confidence).bright_blue(),
                };

                println!("{} {} {}",
                    "║".bright_magenta(),
                    format!("Severity:  {}", confidence_display).bright_cyan(),
                    " ".repeat(50) + &"║".bright_magenta().to_string()
                );

                println!("{} {} {}",
                    "║".bright_magenta(),
                    "Reason:   ".bright_cyan().bold(),
                    "║".bright_magenta()
                );
                println!("{} {}    {} {}",
                    "║".bright_magenta(),
                    " ".repeat(10),
                    result.reason.bright_white(),
                    "║".bright_magenta()
                );

                if let Some(status) = result.http_status {
                    let status_color = match status {
                        200 => status.to_string().bright_green(),
                        404 => status.to_string().bright_red(),
                        403 => status.to_string().bright_yellow(),
                        _ => status.to_string().bright_white(),
                    };
                    println!("{} {} {} {}",
                        "║".bright_magenta(),
                        "HTTP:     ".bright_cyan().bold(),
                        status_color.bold(),
                        " ".repeat(70 - status.to_string().len()) + &"║".bright_magenta().to_string()
                    );
                }

                if self.args.verbose {
                    if let Some(snippet) = &result.response_snippet {
                        println!("{}", "╠══════════════════════════════════════════════════════════════════════════╣".bright_magenta());
                        println!("{} {}", "║".bright_magenta(), "Response Preview:".bright_cyan().bold());
                        let snippet_lines: Vec<&str> = snippet.lines().take(3).collect();
                        for line in snippet_lines {
                            let truncated = if line.len() > 70 { &line[..70] } else { line };
                            println!("{} {}  {} {}",
                                "║".bright_magenta(),
                                " ".repeat(3),
                                truncated.bright_black().italic(),
                                "║".bright_magenta()
                            );
                        }
                    }
                }

                println!("{}", "╚══════════════════════════════════════════════════════════════════════════╝".bright_magenta());
                println!();
                vuln_index += 1;
            }
        }
    }
}

impl Clone for DnsResolver {
    fn clone(&self) -> Self {
        DnsResolver::new().unwrap()
    }
}

impl Clone for TakeoverChecker {
    fn clone(&self) -> Self {
        TakeoverChecker::new(10, false).unwrap()
    }
}