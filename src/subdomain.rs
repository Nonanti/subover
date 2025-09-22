use anyhow::Result;
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader};
use reqwest;
use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subdomain {
    pub name: String,
    pub full_domain: String,
}

pub struct SubdomainEnumerator {
    domain: String,
    subdomains: HashSet<String>,
}

impl SubdomainEnumerator {
    pub fn new(domain: String) -> Self {
        Self {
            domain,
            subdomains: HashSet::new(),
        }
    }

    pub async fn enumerate(&mut self, wordlist: Option<String>, use_apis: bool) -> Result<Vec<Subdomain>> {
        if let Some(wl) = wordlist {
            self.enumerate_from_wordlist(&wl)?;
        } else {
            self.use_default_wordlist();
        }

        if use_apis {
            self.enumerate_from_apis().await?;
        }

        Ok(self.subdomains
            .iter()
            .map(|s| Subdomain {
                name: s.clone(),
                full_domain: format!("{}.{}", s, self.domain),
            })
            .collect())
    }

    fn enumerate_from_wordlist(&mut self, wordlist_path: &str) -> Result<()> {
        let file = File::open(wordlist_path)?;
        let reader = BufReader::new(file);

        for line in reader.lines() {
            if let Ok(subdomain) = line {
                let subdomain = subdomain.trim();
                if !subdomain.is_empty() && !subdomain.starts_with('#') {
                    self.subdomains.insert(subdomain.to_string());
                }
            }
        }

        Ok(())
    }

    fn use_default_wordlist(&mut self) {
        let default_subs = vec![
            "www", "mail", "ftp", "localhost", "webmail", "smtp", "webdisk", "cpanel", "whm",
            "autodiscover", "autoconfig", "m", "imap", "blog", "pop", "api", "dev", "www2",
            "admin", "test", "portal", "ns", "mobile", "ns1", "ns2", "smtp", "secure", "vpn",
            "shop", "mail2", "mx", "news", "media", "app", "remote", "blog", "support",
            "server", "ns3", "mail3", "help", "services", "staging", "beta", "demo", "ssl",
            "email", "cloud", "oauth", "auth", "login", "cdn", "cdn1", "cdn2", "static",
            "assets", "images", "img", "www1", "www3", "www4", "www5", "web", "webapp",
            "api1", "api2", "api3", "rest", "graphql", "backend", "frontend", "dashboard",
            "panel", "manager", "console", "status", "health", "monitor", "analytics",
            "stats", "metrics", "logs", "backup", "archive", "storage", "files", "data",
            "database", "db", "mysql", "postgres", "redis", "mongo", "ldap", "search",
            "elastic", "kibana", "grafana", "prometheus", "jenkins", "gitlab", "github",
            "bitbucket", "jira", "confluence", "wiki", "docs", "documentation", "kb",
            "forum", "community", "social", "chat", "slack", "discord", "teams", "meet",
            "zoom", "conference", "webinar", "stream", "live", "broadcast", "radio",
            "video", "audio", "podcast", "download", "upload", "share", "transfer"
        ];

        for sub in default_subs {
            self.subdomains.insert(sub.to_string());
        }
    }

    async fn enumerate_from_apis(&mut self) -> Result<()> {
        self.crtsh_enumeration().await?;
        self.hackertarget_enumeration().await?;
        self.virustotal_passive_dns().await?;
        Ok(())
    }

    async fn crtsh_enumeration(&mut self) -> Result<()> {
        let url = format!("https://crt.sh/?q=%.{}&output=json", self.domain);

        match reqwest::get(&url).await {
            Ok(response) => {
                if response.status().is_success() {
                    if let Ok(text) = response.text().await {
                        let re = Regex::new(r#""name_value":"([^"]+)""#)?;
                        for cap in re.captures_iter(&text) {
                            if let Some(domain) = cap.get(1) {
                                let domain = domain.as_str();
                                if domain.ends_with(&self.domain) {
                                    let subdomain = domain.trim_end_matches(&format!(".{}", self.domain));
                                    if !subdomain.is_empty() && !subdomain.contains('*') {
                                        self.subdomains.insert(subdomain.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Err(_) => {}
        }

        Ok(())
    }

    async fn hackertarget_enumeration(&mut self) -> Result<()> {
        let url = format!("https://api.hackertarget.com/hostsearch/?q={}", self.domain);

        match reqwest::get(&url).await {
            Ok(response) => {
                if response.status().is_success() {
                    if let Ok(text) = response.text().await {
                        for line in text.lines() {
                            if let Some(domain) = line.split(',').next() {
                                if domain.ends_with(&self.domain) {
                                    let subdomain = domain.trim_end_matches(&format!(".{}", self.domain));
                                    if !subdomain.is_empty() {
                                        self.subdomains.insert(subdomain.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Err(_) => {}
        }

        Ok(())
    }

    async fn virustotal_passive_dns(&mut self) -> Result<()> {
        let url = format!("https://www.virustotal.com/ui/domains/{}/subdomains?limit=40", self.domain);

        match reqwest::get(&url).await {
            Ok(response) => {
                if response.status().is_success() {
                    if let Ok(text) = response.text().await {
                        let re = Regex::new(r#""id":"([^"]+)""#)?;
                        for cap in re.captures_iter(&text) {
                            if let Some(domain) = cap.get(1) {
                                let domain = domain.as_str();
                                if domain.ends_with(&self.domain) {
                                    let subdomain = domain.trim_end_matches(&format!(".{}", self.domain));
                                    if !subdomain.is_empty() {
                                        self.subdomains.insert(subdomain.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Err(_) => {}
        }

        Ok(())
    }
}