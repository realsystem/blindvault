//! Certificate expiry warnings, on real certificates.

use bv_proto::expiry::CertExpiry;
use rcgen::{CertificateParams, KeyPair, date_time_ymd};

fn pem(year: i32) -> String {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.not_before = date_time_ymd(2020, 1, 1);
    p.not_after = date_time_ymd(year, 1, 1);
    p.self_signed(&KeyPair::generate().unwrap()).unwrap().pem()
}

#[test]
fn warns_before_and_after_expiry_but_not_long_before() {
    const DAY: u64 = 86_400;
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("c.pem");
    // The earliest certificate in the file counts, wherever it is.
    std::fs::write(&f, pem(2040) + &pem(2030)).unwrap();
    let c = CertExpiry::load("client_cert", &f).unwrap();
    assert_eq!(c.not_after(), 1_893_456_000); // 2030-01-01T00:00:00Z
    let end = 1_893_456_000;
    assert_eq!(c.warning(end - 31 * DAY), None);
    let soon = c.warning(end - 10 * DAY).unwrap();
    assert!(
        soon.contains("client_cert") && soon.contains("expires in 10 day(s)"),
        "{soon}"
    );
    assert!(c.warning(end + 1).unwrap().contains("EXPIRED"));
}

#[test]
fn file_without_a_certificate_is_an_error() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("empty.pem");
    std::fs::write(&f, "").unwrap();
    assert!(CertExpiry::load("ca_cert", &f).is_err());
}
