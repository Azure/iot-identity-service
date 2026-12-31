// Copyright (c) Microsoft. All rights reserved.

use std::collections::BTreeSet;

use foreign_types_shared::ForeignTypeRef as _;
use openssl::nid::Nid;
use openssl::stack::Stack;
use openssl::x509::{X509Extension, X509ReqRef};

use aziot_certd_config::{CertIssuance, CertIssuanceMethod};

use crate::{Error, InternalError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Profile {
    Leaf,
    Ca,
}

pub(super) fn profile(issuance: &CertIssuance, id: &str, explicit_issuer: bool) -> Option<Profile> {
    if explicit_issuer {
        return Some(Profile::Leaf);
    }

    let options = issuance.certs.get(id)?;
    if matches!(options.method, CertIssuanceMethod::Est { .. }) {
        return None;
    }

    // Edge 1.7 config generators do not set ca_cert_ids. Limit compatibility to
    // the two exact IDs and only when their local issuance is configured.
    if matches!(id, "aziot-edged-ca" | "aziot-edged-ca-temp")
        || issuance.ca_cert_ids.iter().any(|ca_id| ca_id == id)
    {
        Some(Profile::Ca)
    } else {
        Some(Profile::Leaf)
    }
}

pub(super) fn extensions(
    req: &X509ReqRef,
    profile: Profile,
) -> Result<Stack<X509Extension>, Error> {
    let extensions = match req.extensions() {
        Ok(extensions) => extensions,
        // Older OpenSSL versions return NULL when the CSR has no extension request.
        Err(_) if !has_extension_request(req) => {
            Stack::new().map_err(|err| Error::Internal(InternalError::CreateCert(Box::new(err))))?
        }
        Err(_) => {
            return Err(Error::invalid_parameter(
                "csr",
                "could not decode requested extensions",
            ));
        }
    };
    let mut seen = BTreeSet::new();

    for ext in &extensions {
        let (name, value) = openssl2::extension::parse(ext);
        let value = value.as_slice();
        let allowed = match name {
            Nid::SUBJECT_ALT_NAME => true,
            // CA:FALSE is the DER default, so a leaf BasicConstraints is an empty SEQUENCE.
            Nid::BASIC_CONSTRAINTS => profile == Profile::Ca || value == [0x30, 0x00],
            Nid::KEY_USAGE => match value {
                [0x03, 0x02, unused, first] => {
                    *unused < 8
                        && *first != 0
                        && first.trailing_zeros() == u32::from(*unused)
                        && (profile == Profile::Ca || first & 0x06 == 0)
                }
                // The only defined bit in the second octet is decipherOnly.
                [0x03, 0x03, 7, first, 0x80] => profile == Profile::Ca || first & 0x06 == 0,
                _ => false,
            },
            Nid::EXT_KEY_USAGE => tls_extended_key_usage(value),
            _ => false,
        };

        if !allowed {
            return Err(Error::invalid_parameter(
                "csr",
                match name {
                    Nid::BASIC_CONSTRAINTS => {
                        "only CA:FALSE without path length is allowed for leaf certificates"
                    }
                    Nid::KEY_USAGE => "invalid KeyUsage for the certificate profile",
                    Nid::EXT_KEY_USAGE => {
                        "only TLS clientAuth and serverAuth extended key usages are allowed"
                    }
                    _ => "requested extension is not allowed for local issuance",
                },
            ));
        }
        if !seen.insert(name.as_raw()) {
            return Err(Error::invalid_parameter(
                "csr",
                "duplicate requested extension",
            ));
        }
    }

    Ok(extensions)
}

fn has_extension_request(req: &X509ReqRef) -> bool {
    [openssl_sys::NID_ext_req, openssl_sys::NID_ms_ext_req]
        .into_iter()
        .any(|nid| unsafe { openssl_sys::X509_REQ_get_attr_by_NID(req.as_ptr(), nid, -1) >= 0 })
}

fn tls_extended_key_usage(value: &[u8]) -> bool {
    // DER OIDs for id-kp-serverAuth and id-kp-clientAuth.
    const SERVER: [u8; 10] = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
    const CLIENT: [u8; 10] = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
    match value {
        [0x30, 10, oid @ ..] => oid == SERVER || oid == CLIENT,
        [0x30, 20, oids @ ..] if oids.len() == 20 => {
            let (first, second) = oids.split_at(10);
            (first == SERVER && second == CLIENT) || (first == CLIENT && second == SERVER)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::x509::extension::{
        BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    };
    use openssl::x509::{X509Name, X509Req};

    use super::*;

    fn request(extensions: impl IntoIterator<Item = X509Extension>) -> X509Req {
        let key = PKey::generate_ed25519().unwrap();
        let mut builder = X509Req::builder().unwrap();
        let mut subject = X509Name::builder().unwrap();
        subject.append_entry_by_text("CN", "leaf.example").unwrap();
        builder.set_subject_name(&subject.build()).unwrap();
        builder.set_pubkey(&key).unwrap();
        let mut stack = Stack::new().unwrap();
        for ext in extensions {
            stack.push(ext).unwrap();
        }
        if !stack.is_empty() {
            builder.add_extensions(&stack).unwrap();
        }
        builder.sign(&key, MessageDigest::null()).unwrap();
        builder.build()
    }

    #[test]
    fn accepts_identity_and_workload_leaf_extensions() {
        assert!(extensions(&request([]), Profile::Leaf).unwrap().is_empty());

        let san = SubjectAlternativeName::new()
            .dns("leaf.example")
            .build(&X509Req::builder().unwrap().x509v3_context(None))
            .unwrap();
        let req = request([
            BasicConstraints::new().critical().build().unwrap(),
            KeyUsage::new()
                .critical()
                .digital_signature()
                .non_repudiation()
                .key_encipherment()
                .build()
                .unwrap(),
            ExtendedKeyUsage::new()
                .critical()
                .client_auth()
                .server_auth()
                .build()
                .unwrap(),
            san,
        ]);
        let accepted = extensions(&req, Profile::Leaf).unwrap();
        assert_eq!(accepted.len(), 4);
        for (accepted, requested) in accepted.iter().zip(req.extensions().unwrap().iter()) {
            assert_eq!(accepted.to_der().unwrap(), requested.to_der().unwrap());
        }
    }

    #[test]
    fn rejects_out_of_profile_and_duplicate_extensions() {
        fn raw(oid: &str, der: &[u8]) -> X509Extension {
            let oid = openssl::asn1::Asn1Object::from_str(oid).unwrap();
            let der = openssl::asn1::Asn1OctetString::new_from_bytes(der).unwrap();
            X509Extension::new_from_der(&oid, false, &der).unwrap()
        }

        for ext in [
            BasicConstraints::new()
                .ca()
                .critical()
                .pathlen(0)
                .build()
                .unwrap(),
            KeyUsage::new().key_cert_sign().build().unwrap(),
            KeyUsage::new().crl_sign().build().unwrap(),
            ExtendedKeyUsage::new().code_signing().build().unwrap(),
            raw("2.5.29.30", &[0x30, 0]),
            raw("2.5.29.32", &[0x30, 0]),
            raw("2.5.29.14", &[0x04, 1, 42]),
            raw("1.2.3.4", &[0x05, 0]),
        ] {
            assert!(matches!(
                extensions(&request([ext]), Profile::Leaf),
                Err(Error::InvalidParameter("csr", _))
            ));
        }
        let eku = || ExtendedKeyUsage::new().client_auth().build().unwrap();
        assert!(extensions(&request([eku(), eku()]), Profile::Leaf).is_err());
    }

    #[test]
    fn ca_profile_requires_configured_issuance_without_an_explicit_issuer() {
        use aziot_certd_config::CertIssuanceOptions;

        let issuance = CertIssuance {
            ca_cert_ids: vec!["custom-ca".into()],
            certs: [
                ("aziot-edged-ca", CertIssuanceMethod::SelfSigned),
                ("aziot-edged-ca-temp", CertIssuanceMethod::LocalCa),
                ("custom-ca", CertIssuanceMethod::LocalCa),
                ("device-id", CertIssuanceMethod::LocalCa),
                (
                    "remote",
                    CertIssuanceMethod::Est {
                        url: None,
                        auth: None,
                    },
                ),
            ]
            .into_iter()
            .map(|(id, method)| {
                (
                    id.to_owned(),
                    CertIssuanceOptions {
                        method,
                        expiry_days: None,
                        subject: None,
                    },
                )
            })
            .collect(),
            ..CertIssuance::default()
        };
        let req = request([
            BasicConstraints::new()
                .ca()
                .critical()
                .pathlen(0)
                .build()
                .unwrap(),
            KeyUsage::new()
                .critical()
                .digital_signature()
                .key_cert_sign()
                .build()
                .unwrap(),
        ]);

        for id in ["aziot-edged-ca", "aziot-edged-ca-temp", "custom-ca"] {
            let configured = profile(&issuance, id, false).unwrap();
            assert_eq!(configured, Profile::Ca);
            assert_eq!(extensions(&req, configured).unwrap().len(), 2);
            assert!(extensions(&req, profile(&issuance, id, true).unwrap()).is_err());
        }
        assert_eq!(profile(&issuance, "device-id", false), Some(Profile::Leaf));
        assert_eq!(
            profile(&issuance, "aziot-edged-ca-other", true),
            Some(Profile::Leaf)
        );
        assert_eq!(
            profile(&CertIssuance::default(), "aziot-edged-ca", false),
            None
        );
        assert_eq!(profile(&issuance, "remote", false), None);
    }
}
