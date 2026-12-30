//! Early warning for certificates that are about to expire.
//!
//! An expired certificate looks like any other TLS failure from the outside, and a host that
//! reboots after that point gets no secrets at all, so it must be announced well in advance.

use crate::error::{Error, Result};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::path::Path;
use x509_parser::prelude::{FromDer, X509Certificate};

const DAY: i64 = 86_400;
/// Start warning this many days before expiry.
pub const WARN_DAYS: i64 = 30;

/// When the certificates loaded from one PEM file stop being valid.
///
/// Read once at startup, together with the certificate itself: a renewed file that the running
/// process has not loaded yet must not silence the warning.
#[derive(Debug, Clone)]
pub struct CertExpiry {
    what: String,
    not_after: i64,
}

impl CertExpiry {
    /// Read the earliest `notAfter` in `pem`. `what` names the setting in warnings.
    ///
    /// # Errors
    /// [`Error::Transport`] if the file is unreadable or contains no valid certificate.
    pub fn load(what: &str, pem: &Path) -> Result<Self> {
        let err = |m: String| Error::Transport(format!("{what} {}: {m}", pem.display()));
        let mut earliest: Option<i64> = None;
        for der in CertificateDer::pem_file_iter(pem).map_err(|e| err(e.to_string()))? {
            let der = der.map_err(|e| err(e.to_string()))?;
            let (_, cert) = X509Certificate::from_der(&der).map_err(|e| err(e.to_string()))?;
            let t = cert.validity().not_after.timestamp();
            earliest = Some(earliest.map_or(t, |e| e.min(t)));
        }
        Ok(Self {
            what: format!("{what} ({})", pem.display()),
            not_after: earliest.ok_or_else(|| err("no certificate found".into()))?,
        })
    }

    /// Unix time of the earliest expiry.
    #[must_use]
    pub fn not_after(&self) -> i64 {
        self.not_after
    }

    /// A warning if the certificate has expired or will within [`WARN_DAYS`].
    #[must_use]
    pub fn warning(&self, now: u64) -> Option<String> {
        let left = self.not_after - i64::try_from(now).unwrap_or(i64::MAX);
        if left < 0 {
            Some(format!(
                "{} has EXPIRED; renew it (see \"Renewing certificates\" in the README)",
                self.what
            ))
        } else if left < WARN_DAYS * DAY {
            Some(format!(
                "{} expires in {} day(s); renew it (see \"Renewing certificates\" in the README)",
                self.what,
                left / DAY
            ))
        } else {
            None
        }
    }
}
