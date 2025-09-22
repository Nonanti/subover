use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fingerprint {
    pub service: String,
    pub cname: Vec<String>,
    pub response: Vec<String>,
    pub status_code: Option<u16>,
    pub vulnerable: bool,
}

pub struct FingerprintDB {
    fingerprints: HashMap<String, Fingerprint>,
}

impl FingerprintDB {
    pub fn new() -> Self {
        let mut fingerprints = HashMap::new();

        fingerprints.insert("github".to_string(), Fingerprint {
            service: "GitHub Pages".to_string(),
            cname: vec!["github.io".to_string(), "github.com".to_string()],
            response: vec!["There isn't a GitHub Pages site here.".to_string()],
            status_code: Some(404),
            vulnerable: true,
        });

        fingerprints.insert("aws_s3".to_string(), Fingerprint {
            service: "AWS S3".to_string(),
            cname: vec!["s3.amazonaws.com".to_string(), "s3-website".to_string()],
            response: vec!["NoSuchBucket".to_string(), "The specified bucket does not exist".to_string()],
            status_code: Some(404),
            vulnerable: true,
        });

        fingerprints.insert("heroku".to_string(), Fingerprint {
            service: "Heroku".to_string(),
            cname: vec!["herokuapp.com".to_string()],
            response: vec!["no-such-app.herokuapp.com".to_string(), "No such app".to_string()],
            status_code: Some(404),
            vulnerable: true,
        });

        fingerprints.insert("azure".to_string(), Fingerprint {
            service: "Azure".to_string(),
            cname: vec!["azurewebsites.net".to_string(), "blob.core.windows.net".to_string()],
            response: vec!["404 Web Site not found".to_string()],
            status_code: Some(404),
            vulnerable: true,
        });

        fingerprints.insert("cloudfront".to_string(), Fingerprint {
            service: "AWS CloudFront".to_string(),
            cname: vec!["cloudfront.net".to_string()],
            response: vec!["Bad request".to_string(), "ERROR: The request could not be satisfied".to_string()],
            status_code: Some(403),
            vulnerable: true,
        });

        fingerprints.insert("shopify".to_string(), Fingerprint {
            service: "Shopify".to_string(),
            cname: vec!["myshopify.com".to_string()],
            response: vec!["Sorry, this shop is currently unavailable".to_string()],
            status_code: None,
            vulnerable: true,
        });

        fingerprints.insert("tumblr".to_string(), Fingerprint {
            service: "Tumblr".to_string(),
            cname: vec!["tumblr.com".to_string()],
            response: vec!["Whatever you were looking for doesn't currently exist at this address".to_string()],
            status_code: Some(404),
            vulnerable: true,
        });

        fingerprints.insert("bitbucket".to_string(), Fingerprint {
            service: "Bitbucket".to_string(),
            cname: vec!["bitbucket.io".to_string()],
            response: vec!["Repository not found".to_string()],
            status_code: None,
            vulnerable: true,
        });

        fingerprints.insert("surge".to_string(), Fingerprint {
            service: "Surge.sh".to_string(),
            cname: vec!["surge.sh".to_string()],
            response: vec!["project not found".to_string()],
            status_code: None,
            vulnerable: true,
        });

        fingerprints.insert("ghost".to_string(), Fingerprint {
            service: "Ghost".to_string(),
            cname: vec!["ghost.io".to_string()],
            response: vec!["The thing you were looking for is no longer here".to_string()],
            status_code: Some(404),
            vulnerable: true,
        });

        fingerprints.insert("helpjuice".to_string(), Fingerprint {
            service: "HelpJuice".to_string(),
            cname: vec!["helpjuice.com".to_string()],
            response: vec!["We could not find what you're looking for.".to_string()],
            status_code: None,
            vulnerable: true,
        });

        fingerprints.insert("helpscout".to_string(), Fingerprint {
            service: "HelpScout".to_string(),
            cname: vec!["helpscoutdocs.com".to_string()],
            response: vec!["No settings were found for this company".to_string()],
            status_code: Some(404),
            vulnerable: true,
        });

        fingerprints.insert("cargo".to_string(), Fingerprint {
            service: "Cargo Collective".to_string(),
            cname: vec!["cargocollective.com".to_string()],
            response: vec!["404 Not Found".to_string()],
            status_code: Some(404),
            vulnerable: true,
        });

        fingerprints.insert("feedpress".to_string(), Fingerprint {
            service: "FeedPress".to_string(),
            cname: vec!["redirect.feedpress.me".to_string()],
            response: vec!["The feed has not been found.".to_string()],
            status_code: Some(404),
            vulnerable: true,
        });

        fingerprints.insert("freshdesk".to_string(), Fingerprint {
            service: "Freshdesk".to_string(),
            cname: vec!["freshdesk.com".to_string()],
            response: vec!["May be this is still fresh".to_string()],
            status_code: None,
            vulnerable: true,
        });

        fingerprints.insert("fastly".to_string(), Fingerprint {
            service: "Fastly".to_string(),
            cname: vec!["fastly.net".to_string()],
            response: vec!["Fastly error: unknown domain".to_string()],
            status_code: None,
            vulnerable: true,
        });

        fingerprints.insert("wordpress".to_string(), Fingerprint {
            service: "WordPress.com".to_string(),
            cname: vec!["wordpress.com".to_string()],
            response: vec!["Do you want to register".to_string()],
            status_code: None,
            vulnerable: true,
        });

        fingerprints.insert("pantheon".to_string(), Fingerprint {
            service: "Pantheon".to_string(),
            cname: vec!["pantheonsite.io".to_string()],
            response: vec!["404 error unknown site!".to_string()],
            status_code: Some(404),
            vulnerable: true,
        });

        fingerprints.insert("zendesk".to_string(), Fingerprint {
            service: "Zendesk".to_string(),
            cname: vec!["zendesk.com".to_string()],
            response: vec!["Help Center Closed".to_string()],
            status_code: None,
            vulnerable: true,
        });

        fingerprints.insert("readme".to_string(), Fingerprint {
            service: "Readme.io".to_string(),
            cname: vec!["readme.io".to_string()],
            response: vec!["Project doesnt exist".to_string()],
            status_code: Some(404),
            vulnerable: true,
        });

        Self { fingerprints }
    }

    pub fn check_vulnerability(&self, cname: &str, response_body: &str, status_code: u16) -> Option<Fingerprint> {
        for (_, fingerprint) in &self.fingerprints {
            for cname_pattern in &fingerprint.cname {
                if cname.contains(cname_pattern) {
                    for response_pattern in &fingerprint.response {
                        if response_body.contains(response_pattern) {
                            if let Some(expected_code) = fingerprint.status_code {
                                if status_code == expected_code {
                                    return Some(fingerprint.clone());
                                }
                            } else {
                                return Some(fingerprint.clone());
                            }
                        }
                    }
                }
            }
        }
        None
    }

    pub fn get_all_cname_patterns(&self) -> Vec<String> {
        self.fingerprints
            .values()
            .flat_map(|f| f.cname.clone())
            .collect()
    }
}