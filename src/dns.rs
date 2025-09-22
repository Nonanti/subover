use anyhow::Result;
use std::net::IpAddr;
use std::time::Duration;
use trust_dns_resolver::config::{ResolverConfig, ResolverOpts};
use trust_dns_resolver::TokioAsyncResolver;

#[derive(Debug, Clone)]
pub struct DnsRecord {
    pub subdomain: String,
    pub ips: Vec<IpAddr>,
    pub cnames: Vec<String>,
    pub is_resolved: bool,
}

pub struct DnsResolver {
    resolver: TokioAsyncResolver,
}

impl DnsResolver {
    pub fn new() -> Result<Self> {
        let mut opts = ResolverOpts::default();
        opts.timeout = Duration::from_secs(5);
        opts.attempts = 2;

        let resolver = TokioAsyncResolver::tokio(ResolverConfig::default(), opts);

        Ok(Self { resolver })
    }

    pub async fn resolve(&self, domain: &str) -> Result<DnsRecord> {
        let mut record = DnsRecord {
            subdomain: domain.to_string(),
            ips: Vec::new(),
            cnames: Vec::new(),
            is_resolved: false,
        };

        match self.resolver.lookup_ip(domain).await {
            Ok(lookup) => {
                record.is_resolved = true;
                for ip in lookup.iter() {
                    record.ips.push(ip);
                }
            }
            Err(_) => {}
        }

        match self.resolver.lookup(domain, trust_dns_resolver::proto::rr::RecordType::CNAME).await {
            Ok(lookup) => {
                for rdata in lookup.iter() {
                    if let Some(cname) = rdata.as_cname() {
                        let cname_str = cname.to_string();
                        if !cname_str.is_empty() {
                            record.cnames.push(cname_str.trim_end_matches('.').to_string());
                        }
                    }
                }
            }
            Err(_) => {}
        }

        if record.cnames.is_empty() && record.is_resolved {
            match self.resolver.lookup(domain, trust_dns_resolver::proto::rr::RecordType::A).await {
                Ok(lookup) => {
                    for rdata in lookup.iter() {
                        if let Some(a_record) = rdata.as_a() {
                            record.ips.push(IpAddr::V4(a_record.0));
                        }
                    }
                }
                Err(_) => {}
            }
        }

        Ok(record)
    }

    pub async fn get_cname_chain(&self, domain: &str) -> Vec<String> {
        let mut chain = Vec::new();
        let mut current_domain = domain.to_string();
        let mut visited = std::collections::HashSet::new();

        while visited.len() < 10 {
            if visited.contains(&current_domain) {
                break;
            }
            visited.insert(current_domain.clone());

            match self.resolver.lookup(&current_domain, trust_dns_resolver::proto::rr::RecordType::CNAME).await {
                Ok(lookup) => {
                    let mut found_cname = false;
                    for rdata in lookup.iter() {
                        if let Some(cname) = rdata.as_cname() {
                            let cname_str = cname.to_string().trim_end_matches('.').to_string();
                            chain.push(cname_str.clone());
                            current_domain = cname_str;
                            found_cname = true;
                            break;
                        }
                    }
                    if !found_cname {
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        chain
    }

    pub async fn check_wildcard(&self, domain: &str) -> bool {
        let random_subdomain = format!("random-test-{}.{}", uuid::Uuid::new_v4(), domain);

        match self.resolver.lookup_ip(&random_subdomain).await {
            Ok(_) => true,
            Err(_) => false,
        }
    }
}

pub fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => {
            ipv4.is_private()
                || ipv4.is_loopback()
                || ipv4.is_link_local()
                || ipv4.is_broadcast()
                || ipv4.is_documentation()
                || ipv4.is_unspecified()
        }
        IpAddr::V6(ipv6) => {
            ipv6.is_loopback()
                || ipv6.is_unspecified()
                || ipv6.is_multicast()
        }
    }
}