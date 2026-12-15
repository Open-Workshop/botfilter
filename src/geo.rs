//! Offline IP classification. Database files are loaded once, not per request.

use std::{net::IpAddr, path::Path};

use anyhow::{Context, ensure};
use maxminddb::{Reader, path};

pub struct GeoDb {
    country: Reader<Vec<u8>>,
    asn: Reader<Vec<u8>>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct GeoRecord<'a> {
    pub country: Option<&'a str>,
    pub asn: Option<u32>,
}

impl GeoDb {
    pub fn open(country_path: &Path, asn_path: &Path) -> anyhow::Result<Self> {
        let country = Reader::open_readfile(country_path).context("open country MMDB")?;
        let asn = Reader::open_readfile(asn_path).context("open ASN MMDB")?;
        let country_type = &country.metadata().database_type;
        ensure!(
            country_type.contains("Country") || country_type.contains("City"),
            "country database is not a country or city MMDB"
        );
        ensure!(
            asn.metadata().database_type.contains("ASN"),
            "ASN database is not an ASN MMDB"
        );
        Ok(Self { country, asn })
    }

    pub fn lookup(&self, ip: IpAddr) -> anyhow::Result<GeoRecord<'_>> {
        let country = self
            .country
            .lookup(ip)?
            .decode_path(&path!["country", "iso_code"])?;
        let asn = self
            .asn
            .lookup(ip)?
            .decode_path(&path!["autonomous_system_number"])?;
        Ok(GeoRecord { country, asn })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn country_lookup_and_unknown_address() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let db = GeoDb::open(
            &dir.join("GeoIP2-City-Test.mmdb"),
            &dir.join("GeoLite2-ASN-Test.mmdb"),
        )
        .unwrap();
        assert_eq!(
            db.lookup("81.2.69.142".parse().unwrap()).unwrap().country,
            Some("GB")
        );
        let unknown = db.lookup("192.0.2.1".parse().unwrap()).unwrap();
        assert_eq!(
            unknown,
            GeoRecord {
                country: None,
                asn: None
            }
        );
    }

    #[test]
    fn rejects_swapped_databases() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        assert!(
            GeoDb::open(
                &dir.join("GeoLite2-ASN-Test.mmdb"),
                &dir.join("GeoIP2-City-Test.mmdb")
            )
            .is_err()
        );
    }
}
