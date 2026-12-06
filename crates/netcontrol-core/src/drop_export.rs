use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DropExportConfig {
    pub url: String,
    pub token_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_interface: Option<String>,
}

impl DropExportConfig {
    pub fn validate(&self, ipv6_enabled: bool) -> Result<()> {
        if let Some(interface) = &self.source_interface {
            ensure!(
                crate::valid_interface_name(interface),
                "invalid firewall drop export source interface"
            );
        }
        let url = url::Url::parse(&self.url)?;
        ensure!(
            self.url.len() <= 2048
                && matches!(url.scheme(), "http" | "https")
                && url.host().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path() == "/v1/firewall/drops"
                && url.as_str() == self.url,
            "drop export requires a canonical HTTP(S) URL ending in /v1/firewall/drops without credentials, query or fragment"
        );
        ensure!(
            ipv6_enabled || !matches!(url.host(), Some(url::Host::Ipv6(_))),
            "IPv6 drop export destination requires ipv6_enabled"
        );
        ensure!(
            self.token_ref.len() == 32
                && self
                    .token_ref
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "drop export token_ref must be a 32-character lowercase hexadecimal reference"
        );
        Ok(())
    }
}

pub const DROP_EXPORT_QUEUE_LIMIT: usize = 4096;

pub struct DropExportBatch {
    pub generation: u64,
    pub records: Vec<crate::DenyRecord>,
    pub discarded_records: u64,
}
