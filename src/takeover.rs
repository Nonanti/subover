use anyhow::Result;
use reqwest::Client;
use std::time::Duration;
use crate::fingerprints::{Fingerprint, FingerprintDB};
use crate::dns::DnsRecord;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TakeoverResult {
    pub subdomain: String,
    pub vulnerable: bool,
    pub service: Option<String>,
    pub cname: Vec<String>,
    pub reason: String,
    pub confidence: String,
    pub http_status: Option<u16>,
    pub response_snippet: Option<String>,
}

pub struct TakeoverChecker {
    client: Client,
    fingerprint_db: FingerprintDB,
    verify_http: bool,
}

impl TakeoverChecker {
    pub fn new(timeout: u64, verify_http: bool) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(timeout))
            .danger_accept_invalid_certs(true)
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
            .build()?;

        Ok(Self {
            client,
            fingerprint_db: FingerprintDB::new(),
            verify_http,
        })
    }

    pub async fn check(&self, dns_record: &DnsRecord) -> Result<TakeoverResult> {
        let mut result = TakeoverResult {
            subdomain: dns_record.subdomain.clone(),
            vulnerable: false,
            service: None,
            cname: dns_record.cnames.clone(),
            reason: String::new(),
            confidence: "Low".to_string(),
            http_status: None,
            response_snippet: None,
        };

        if !dns_record.is_resolved && !dns_record.cnames.is_empty() {
            result.vulnerable = true;
            result.reason = "Subdomain points to non-existent domain (NXDOMAIN)".to_string();
            result.confidence = "High".to_string();

            for cname in &dns_record.cnames {
                if let Some(fingerprint) = self.check_cname_pattern(cname) {
                    result.service = Some(fingerprint.service);
                    result.confidence = "Critical".to_string();
                    break;
                }
            }
        }

        if self.verify_http || (!result.vulnerable && !dns_record.cnames.is_empty()) {
            if let Ok(http_result) = self.check_http(&dns_record.subdomain).await {
                if let Some(vuln) = http_result {
                    result = vuln;
                }
            }
        }

        if dns_record.cnames.is_empty() && dns_record.is_resolved {
            result.reason = "Subdomain resolves to IP address directly".to_string();
            result.confidence = "Info".to_string();
        }

        Ok(result)
    }

    fn check_cname_pattern(&self, cname: &str) -> Option<Fingerprint> {
        for pattern in self.fingerprint_db.get_all_cname_patterns() {
            if cname.contains(&pattern) {
                return Some(Fingerprint {
                    service: pattern.clone(),
                    cname: vec![pattern],
                    response: vec![],
                    status_code: None,
                    vulnerable: true,
                });
            }
        }
        None
    }

    async fn check_http(&self, subdomain: &str) -> Result<Option<TakeoverResult>> {
        let urls = vec![
            format!("https://{}", subdomain),
            format!("http://{}", subdomain),
        ];

        for url in urls {
            match self.client.get(&url).send().await {
                Ok(response) => {
                    let status = response.status().as_u16();
                    let body = response.text().await.unwrap_or_default();

                    let snippet = if body.len() > 500 {
                        body.chars().take(500).collect::<String>()
                    } else {
                        body.clone()
                    };

                    for cname in self.fingerprint_db.get_all_cname_patterns() {
                        if subdomain.contains(&cname) || body.contains(&cname) {
                            if let Some(fingerprint) = self.fingerprint_db.check_vulnerability(&cname, &body, status) {
                                return Ok(Some(TakeoverResult {
                                    subdomain: subdomain.to_string(),
                                    vulnerable: true,
                                    service: Some(fingerprint.service.clone()),
                                    cname: vec![cname],
                                    reason: format!("Service fingerprint detected: {}", fingerprint.service),
                                    confidence: "High".to_string(),
                                    http_status: Some(status),
                                    response_snippet: Some(snippet),
                                }));
                            }
                        }
                    }

                    if status == 404 || status == 403 {
                        if body.contains("not found") || body.contains("does not exist") ||
                           body.contains("unavailable") || body.contains("not configured") {
                            return Ok(Some(TakeoverResult {
                                subdomain: subdomain.to_string(),
                                vulnerable: true,
                                service: None,
                                cname: vec![],
                                reason: format!("Potential takeover: HTTP {} with error message", status),
                                confidence: "Medium".to_string(),
                                http_status: Some(status),
                                response_snippet: Some(snippet),
                            }));
                        }
                    }
                }
                Err(_) => continue,
            }
        }

        Ok(None)
    }

    pub async fn deep_check(&self, subdomain: &str, cnames: &[String]) -> Result<TakeoverResult> {
        let mut result = TakeoverResult {
            subdomain: subdomain.to_string(),
            vulnerable: false,
            service: None,
            cname: cnames.to_vec(),
            reason: String::new(),
            confidence: "Low".to_string(),
            http_status: None,
            response_snippet: None,
        };

        for cname in cnames {
            match self.client.get(&format!("https://{}", cname)).send().await {
                Ok(response) => {
                    let status = response.status().as_u16();
                    let body = response.text().await.unwrap_or_default();

                    if let Some(fingerprint) = self.fingerprint_db.check_vulnerability(cname, &body, status) {
                        result.vulnerable = true;
                        result.service = Some(fingerprint.service);
                        result.reason = "Deep check confirmed vulnerability".to_string();
                        result.confidence = "Critical".to_string();
                        result.http_status = Some(status);
                        break;
                    }
                }
                Err(_) => {
                    result.reason = format!("CNAME {} is not responding", cname);
                    result.confidence = "Medium".to_string();
                }
            }
        }

        Ok(result)
    }
}