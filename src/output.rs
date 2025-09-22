use anyhow::Result;
use serde_json;
use std::fs::File;
use std::io::Write;
use crate::takeover::TakeoverResult;

pub struct OutputFormatter {
    json_format: bool,
}

impl OutputFormatter {
    pub fn new(json_format: bool) -> Self {
        Self { json_format }
    }

    pub fn save_to_file(&self, results: &[TakeoverResult], path: &str) -> Result<()> {
        let mut file = File::create(path)?;

        if self.json_format {
            let json = serde_json::to_string_pretty(results)?;
            file.write_all(json.as_bytes())?;
        } else {
            for result in results {
                if result.vulnerable {
                    writeln!(file, "=====================================").ok();
                    writeln!(file, "Subdomain: {}", result.subdomain).ok();

                    if let Some(service) = &result.service {
                        writeln!(file, "Service: {}", service).ok();
                    }

                    if !result.cname.is_empty() {
                        writeln!(file, "CNAME: {}", result.cname.join(" -> ")).ok();
                    }

                    writeln!(file, "Confidence: {}", result.confidence).ok();
                    writeln!(file, "Reason: {}", result.reason).ok();

                    if let Some(status) = result.http_status {
                        writeln!(file, "HTTP Status: {}", status).ok();
                    }

                    if let Some(snippet) = &result.response_snippet {
                        writeln!(file, "Response Snippet:").ok();
                        writeln!(file, "{}", snippet).ok();
                    }

                    writeln!(file).ok();
                }
            }
        }

        Ok(())
    }

    pub fn format_results(&self, results: &[TakeoverResult]) -> String {
        if self.json_format {
            serde_json::to_string_pretty(results).unwrap_or_default()
        } else {
            let mut output = String::new();

            let vulnerable_count = results.iter().filter(|r| r.vulnerable).count();
            let total_count = results.len();

            output.push_str(&format!("Scan Summary\n"));
            output.push_str(&format!("============\n"));
            output.push_str(&format!("Total Subdomains Checked: {}\n", total_count));
            output.push_str(&format!("Vulnerable Subdomains: {}\n\n", vulnerable_count));

            if vulnerable_count > 0 {
                output.push_str("Vulnerable Subdomains:\n");
                output.push_str("===================\n");

                for result in results {
                    if result.vulnerable {
                        output.push_str(&format!("- {} ", result.subdomain));

                        if let Some(service) = &result.service {
                            output.push_str(&format!("[{}] ", service));
                        }

                        output.push_str(&format!("({})\n", result.confidence));
                    }
                }
            }

            output
        }
    }
}