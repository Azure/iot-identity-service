// Copyright (c) Microsoft. All rights reserved.

mod error;
mod http;

use aziot_tpmd_config::{Config, TpmAuthConfig};
use tss_minimal::types::{fill_tpm2b_buffer, sys as types_sys};
use tss_minimal::{EsysContext, Marshal, Persistent, Transient, Unmarshal};

use error::{Error, InternalError};

pub async fn main(
    config: Config,
    _: std::path::PathBuf,
    _: std::path::PathBuf,
) -> Result<(http_common::Incoming, http::Authorized<http::Service>), Box<dyn std::error::Error>> {
    let incoming = config
        .endpoints
        .aziot_tpmd
        .clone()
        .incoming(
            http_common::SOCKET_DEFAULT_PERMISSION,
            config.max_requests,
            None,
        )
        .await?;

    // Check the actual listener: an inherited TCP listener would otherwise supply a synthetic UID 0.
    if !matches!(incoming, http_common::Incoming::Unix { .. }) {
        return Err(
            std::io::Error::other("tpmd requires a Unix socket for peer authentication").into(),
        );
    }

    let identityd_uid =
        nix::unistd::User::from_name(env!("USER_AZIOTID"))?.map(|user| user.uid.as_raw());
    let api = Api::new(&config).map_err(|e| Error::Internal(InternalError::InitTpm(e)))?;
    let api = std::sync::Arc::new(tokio::sync::Mutex::new(api));
    let service = http::Authorized {
        inner: http::Service { api },
        identityd_uid,
    };

    Ok((incoming, service))
}

pub struct Api {
    context: EsysContext,
    endorsement_key: Persistent,
    storage_root_key: Persistent,
    auth_key: Option<Persistent>,
    auth_key_index: u32,
}

impl Api {
    pub fn new(config: &Config) -> tss_minimal::Result<Self> {
        let TpmAuthConfig { endorsement, owner } = &config.shared.hierarchy_authorization;

        let endorsement = endorsement.to_bytes_with_nul();
        let owner = owner.to_bytes_with_nul();
        let context = EsysContext::new(&config.shared.tcti)?;

        context.set_auth(
            &Persistent::ENDORSEMENT_HIERARCHY,
            #[allow(clippy::cast_possible_truncation)]
            &types_sys::TPM2B_AUTH {
                // TODO: restrict length in configuration
                size: endorsement.len() as _,
                buffer: fill_tpm2b_buffer(endorsement),
            },
        )?;
        context.set_auth(
            &Persistent::OWNER_HIERARCHY,
            #[allow(clippy::cast_possible_truncation)]
            &types_sys::TPM2B_AUTH {
                // TODO: restrict length in configuration
                size: owner.len() as _,
                buffer: fill_tpm2b_buffer(owner),
            },
        )?;

        let endorsement_key =
            match context.from_tpm_public(tss_minimal::handle::ENDORSEMENT_KEY, None) {
                Ok(handle) => handle,
                Err(e) => {
                    log::error!(
                        "could not read endorsement key from {:#x}: {}",
                        tss_minimal::handle::ENDORSEMENT_KEY,
                        e
                    );
                    let sensitive = unsafe { std::mem::zeroed() };
                    let handle = context.create_primary(
                        &Persistent::PASSWORD_SESSION,
                        Persistent::ENDORSEMENT_HIERARCHY,
                        &sensitive,
                        &tss_minimal::types::EK_RSA_TEMPLATE,
                        None,
                    )?;
                    context
                        .evict(
                            Persistent::OWNER_HIERARCHY,
                            &handle,
                            &Persistent::PASSWORD_SESSION,
                            tss_minimal::handle::ENDORSEMENT_KEY,
                        )?
                        .expect("existing endorsement key was evicted, but could not be read!")
                }
            };
        let storage_root_key =
            match context.from_tpm_public(tss_minimal::handle::STORAGE_ROOT_KEY, None) {
                Ok(handle) => handle,
                Err(e) => {
                    log::error!(
                        "could not read storage root key from {:#x}: {}",
                        tss_minimal::handle::STORAGE_ROOT_KEY,
                        e
                    );
                    let sensitive = unsafe { std::mem::zeroed() };
                    let handle = context.create_primary(
                        &Persistent::PASSWORD_SESSION,
                        Persistent::OWNER_HIERARCHY,
                        &sensitive,
                        &tss_minimal::types::SRK_RSA_TEMPLATE,
                        None,
                    )?;
                    context
                        .evict(
                            Persistent::OWNER_HIERARCHY,
                            &handle,
                            &Persistent::PASSWORD_SESSION,
                            tss_minimal::handle::STORAGE_ROOT_KEY,
                        )?
                        .expect("existing storage root key was evicted, but could not be read!")
                }
            };
        let auth_key_index =
            tss_minimal::handle::PERSISTENT_OBJECT_BASE + config.shared.auth_key_index;
        let auth_key = context.from_tpm_public(auth_key_index, None).ok();

        Ok(Self {
            context,
            endorsement_key,
            storage_root_key,
            auth_key,
            auth_key_index,
        })
    }

    pub fn get_tpm_keys(&mut self) -> tss_minimal::Result<(Vec<u8>, Vec<u8>)> {
        let endorsement_public = self.context.read_public(&self.endorsement_key)?;
        let storage_public = self.context.read_public(&self.storage_root_key)?;

        let mut size = 0;
        size.marshal(&*endorsement_public)?;
        let mut endorsement_out = vec![0; size];
        endorsement_out
            .as_mut_slice()
            .marshal(&*endorsement_public)?;

        size.marshal(&*storage_public)?;
        let mut storage_out = vec![0; size];
        storage_out.as_mut_slice().marshal(&*storage_public)?;

        Ok((endorsement_out, storage_out))
    }

    pub fn sign_with_auth_key(&mut self, data: &[u8]) -> tss_minimal::Result<Vec<u8>> {
        let hmac = self.context.hmac(
            self.auth_key.as_ref().unwrap_or(&Persistent::NONE),
            &Persistent::PASSWORD_SESSION,
            types_sys::DEF_TPM2_ALG_SHA256,
            data,
        )?;

        Ok(hmac.buffer[..usize::from(hmac.size)].to_vec())
    }

    pub fn import_auth_key(&mut self, mut key: &[u8]) -> tss_minimal::Result<()> {
        let credential_blob = key.unmarshal()?;
        let secret = key.unmarshal()?;
        let id_key_dup_blob = key.unmarshal()?;
        let key_seed = key.unmarshal()?;
        let id_key_public = key.unmarshal()?;

        let mut ek_auth = self.context.start_auth_session(
            tss_minimal::types::sys::DEF_TPM2_SE_POLICY,
            &types_sys::TPMT_SYM_DEF {
                algorithm: types_sys::DEF_TPM2_ALG_AES,
                keyBits: types_sys::TPMU_SYM_KEY_BITS { aes: 128 },
                mode: types_sys::TPMU_SYM_MODE {
                    aes: types_sys::DEF_TPM2_ALG_CFB,
                },
            },
            types_sys::DEF_TPM2_ALG_SHA256,
        )?;
        tss_minimal::Policy::new(
            tss_minimal::PolicyKind::Secret {
                handle: &Persistent::ENDORSEMENT_HIERARCHY,
                auth: &Persistent::PASSWORD_SESSION,
            },
            &self.context,
        )
        .apply(&mut ek_auth)?;

        let inner = self.context.activate_credential(
            &self.storage_root_key,
            Some(&Persistent::PASSWORD_SESSION),
            &self.endorsement_key,
            Some(&ek_auth),
            &credential_blob,
            &secret,
        )?;

        let id_key_private = self.context.import(
            &self.storage_root_key,
            &Persistent::PASSWORD_SESSION,
            Some(&types_sys::TPM2B_DATA {
                size: inner.size,
                buffer: fill_tpm2b_buffer(&inner.buffer),
            }),
            &id_key_public,
            &id_key_dup_blob,
            &key_seed,
            &types_sys::TPMT_SYM_DEF_OBJECT {
                algorithm: types_sys::DEF_TPM2_ALG_AES,
                keyBits: types_sys::TPMU_SYM_KEY_BITS { aes: 128 },
                mode: types_sys::TPMU_SYM_MODE {
                    aes: types_sys::DEF_TPM2_ALG_CFB,
                },
            },
        )?;

        let auth_key_handle = self.context.load(
            &self.storage_root_key,
            &Persistent::PASSWORD_SESSION,
            &id_key_private,
            &id_key_public,
        )?;

        // Check that the candidate can perform the operation it will be used for before evicting anything.
        self.context.hmac(
            &auth_key_handle,
            &Persistent::PASSWORD_SESSION,
            types_sys::DEF_TPM2_ALG_SHA256,
            b"auth key validation",
        )?;

        persist_auth_key(
            &self.context,
            &mut self.auth_key,
            self.auth_key_index,
            &auth_key_handle,
        )
    }
}

fn persist_auth_key(
    context: &EsysContext,
    auth_key: &mut Option<Persistent>,
    index: u32,
    candidate: &Transient<'_>,
) -> tss_minimal::Result<()> {
    if let Some(handle) = auth_key {
        match context.evict(
            Persistent::OWNER_HIERARCHY,
            handle,
            &Persistent::PASSWORD_SESSION,
            0,
        ) {
            Ok(_) => *auth_key = None,
            // Another process may already have removed the key. Persistence cannot
            // overwrite an occupied TPM index, so it is safe to try with the validated candidate.
            Err(err) => log::warn!("could not evict previous auth key: {err}"),
        }
    }

    let handle = context
        .evict(
            Persistent::OWNER_HIERARCHY,
            candidate,
            &Persistent::PASSWORD_SESSION,
            index,
        )
        .inspect_err(|err| log::error!("could not persist replacement auth key: {err}"))?
        .expect("Esys_EvictControl with a transient handle returns a persistent handle");
    *auth_key = Some(handle);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The shared connector already rejects TCP descriptors in release builds.
    #[cfg(debug_assertions)]
    #[tokio::test]
    async fn rejects_an_inherited_tcp_listener() {
        use std::os::fd::IntoRawFd;

        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let config = Config {
            endpoints: aziot_tpmd_config::Endpoints {
                aziot_tpmd: http_common::Connector::Fd {
                    fd: listener.into_raw_fd(),
                },
            },
            ..test_config("not-a-tcti")
        };

        let Err(err) = main(config, Default::default(), Default::default()).await else {
            panic!("a TCP listener must not be accepted");
        };
        assert!(err.to_string().contains("requires a Unix socket"));
    }

    #[test]
    fn auth_key_lifecycle_on_swtpm() {
        // CI opts in with an isolated TPM. Never run this test against the default TPM.
        let Some(tcti) = std::env::var_os("AZIOT_TPMD_TEST_TCTI") else {
            return;
        };
        let tcti = tcti.to_str().unwrap();
        assert!(tcti.starts_with("swtpm:"), "use a disposable software TPM");
        let config = test_config(tcti);
        let mut api = Api::new(&config).unwrap();
        assert!(api.auth_key.is_none(), "use a fresh software TPM");

        // Seed the software TPM with a test-only signing key.
        let public = types_sys::TPM2B_PUBLIC {
            size: 0,
            publicArea: types_sys::TPMT_PUBLIC {
                type_: types_sys::DEF_TPM2_ALG_KEYEDHASH,
                nameAlg: types_sys::DEF_TPM2_ALG_SHA256,
                objectAttributes: types_sys::DEF_TPMA_OBJECT_FIXEDTPM
                    | types_sys::DEF_TPMA_OBJECT_FIXEDPARENT
                    | types_sys::DEF_TPMA_OBJECT_SENSITIVEDATAORIGIN
                    | types_sys::DEF_TPMA_OBJECT_USERWITHAUTH
                    | types_sys::DEF_TPMA_OBJECT_SIGN_ENCRYPT,
                authPolicy: types_sys::TPM2B_DIGEST {
                    size: 0,
                    buffer: fill_tpm2b_buffer(&[]),
                },
                parameters: types_sys::TPMU_PUBLIC_PARMS {
                    keyedHashDetail: types_sys::TPMS_KEYEDHASH_PARMS {
                        scheme: types_sys::TPMT_KEYEDHASH_SCHEME {
                            scheme: types_sys::DEF_TPM2_ALG_HMAC,
                            details: types_sys::TPMU_SCHEME_KEYEDHASH {
                                hmac: types_sys::TPMS_SCHEME_HMAC {
                                    hashAlg: types_sys::DEF_TPM2_ALG_SHA256,
                                },
                            },
                        },
                    },
                },
                unique: types_sys::TPMU_PUBLIC_ID {
                    keyedHash: types_sys::TPM2B_DIGEST {
                        size: 0,
                        buffer: fill_tpm2b_buffer(&[]),
                    },
                },
            },
        };
        let key = create_test_key(&api.context, &public);
        persist_auth_key(&api.context, &mut api.auth_key, api.auth_key_index, &key).unwrap();
        drop(key);

        // The TPM must reject the credential, not just the parser: the four
        // length-prefixed fields are empty and the public area is well-formed.
        let mut size = 0;
        size.marshal(&public).unwrap();
        let mut invalid_credential = vec![0; 8 + size];
        (&mut invalid_credential[8..]).marshal(&public).unwrap();
        let mut fields = invalid_credential.as_slice();
        let _: types_sys::TPM2B_ID_OBJECT = fields.unmarshal().unwrap();
        let _: types_sys::TPM2B_ENCRYPTED_SECRET = fields.unmarshal().unwrap();
        let _: types_sys::TPM2B_PRIVATE = fields.unmarshal().unwrap();
        let _: types_sys::TPM2B_ENCRYPTED_SECRET = fields.unmarshal().unwrap();
        let _: types_sys::TPM2B_PUBLIC = fields.unmarshal().unwrap();
        assert_eq!(fields, b"");

        let data = b"test message";
        let digest = api.sign_with_auth_key(data).unwrap();
        for blob in [&[][..], invalid_credential.as_slice()] {
            assert!(api.import_auth_key(blob).is_err());
            assert_eq!(api.sign_with_auth_key(data).unwrap(), digest);
        }
        drop(api);

        let mut api = Api::new(&config).unwrap();
        assert_eq!(api.sign_with_auth_key(data).unwrap(), digest);

        // A separate ESYS context removes the fixture key, leaving tpmd's cached handle stale.
        let other = EsysContext::new(&config.shared.tcti).unwrap();
        let old = other.from_tpm_public(api.auth_key_index, None).unwrap();
        other
            .evict(
                Persistent::OWNER_HIERARCHY,
                &old,
                &Persistent::PASSWORD_SESSION,
                0,
            )
            .unwrap();
        assert!(other.from_tpm_public(api.auth_key_index, None).is_err());

        let key = create_test_key(&api.context, &public);
        persist_auth_key(&api.context, &mut api.auth_key, api.auth_key_index, &key).unwrap();
        drop(key);
        assert_eq!(api.sign_with_auth_key(data).unwrap(), digest);
    }

    fn create_test_key<'a>(
        context: &'a EsysContext,
        public: &types_sys::TPM2B_PUBLIC,
    ) -> Transient<'a> {
        context
            .create_primary(
                &Persistent::PASSWORD_SESSION,
                Persistent::OWNER_HIERARCHY,
                &unsafe { std::mem::zeroed() },
                public,
                None,
            )
            .unwrap()
    }

    fn test_config(tcti: &str) -> Config {
        Config {
            max_requests: http_common::Incoming::default_max_requests(),
            shared: aziot_tpmd_config::SharedConfig {
                tcti: std::ffi::CString::new(tcti).unwrap(),
                ..Default::default()
            },
            endpoints: Default::default(),
        }
    }
}
