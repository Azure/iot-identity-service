// Copyright (c) Microsoft. All rights reserved.

use std::ffi::{CStr, CString};

use async_trait::async_trait;

mod error;
pub use error::{Error, InternalError};

mod keys;

mod http;

use aziot_keyd_config::{Config, Endpoints, Principal};

use config_common::watcher::UpdateConfig;

#[allow(clippy::unused_async)]
pub async fn main(
    config: Config,
    config_path: std::path::PathBuf,
    config_directory_path: std::path::PathBuf,
) -> Result<(http_common::Incoming, http::Service), Box<dyn std::error::Error>> {
    let Config {
        max_requests,
        aziot_keys,
        preloaded_keys,
        endpoints: Endpoints {
            aziot_keyd: connector,
        },
        principal,
    } = config;

    let api = {
        let mut keys = keys::Keys::new()?;

        for (name, value) in aziot_keys {
            let name = CString::new(name.clone()).map_err(|err| {
                Error::Internal(InternalError::ReadConfig(
                    format!(
                        "key {name:?} in [aziot_keys] section of the configuration could not be converted to a C string: {err}"
                    )
                    .into(),
                ))
            })?;

            let value =
                CString::new(value).map_err(|err| Error::Internal(InternalError::ReadConfig(format!(
                    "value of key {name:?} in [aziot_keys] section of the configuration could not be converted to a C string: {err}"
                ).into())))?;

            keys.set_parameter(&name, &value)?;
        }

        for (key_id, value) in preloaded_keys {
            let name = format!("preloaded_key:{key_id}");
            let name =
                CString::new(name).map_err(|err| Error::Internal(InternalError::ReadConfig(format!(
                    "key ID {key_id:?} in [preloaded_keys] section of the configuration could not be converted to a C string: {err}"
                ).into())))?;

            let value =
                CString::new(value).map_err(|err| Error::Internal(InternalError::ReadConfig(format!(
                    "location of key ID {key_id:?} in [preloaded_keys] section of the configuration could not be converted to a C string: {err}"
                ).into())))?;

            keys.set_parameter(&name, &value)?;
        }

        Api {
            keys,
            principals: principal_to_map(principal),
        }
    };
    let api = std::sync::Arc::new(tokio::sync::Mutex::new(api));

    config_common::watcher::start_watcher(config_path, config_directory_path, api.clone());

    let service = http::Service { api };

    let incoming = connector
        .incoming(http_common::SOCKET_DEFAULT_PERMISSION, max_requests, None)
        .await?;

    Ok((incoming, service))
}

struct Api {
    keys: keys::Keys,
    principals: std::collections::BTreeMap<libc::uid_t, Vec<wildmatch::WildMatch>>,
}

impl Api {
    pub fn create_key_pair_if_not_exists(
        &mut self,
        id: &str,
        preferred_algorithms: Option<&str>,
        user: libc::uid_t,
    ) -> Result<aziot_key_common::KeyHandle, Error> {
        if !self.authorize(user, id) {
            return Err(Error::Unauthorized(user, id.to_owned()));
        }

        let id_cstr =
            CString::new(id.to_owned()).map_err(|err| Error::invalid_parameter("id", err))?;
        let preferred_algorithms = preferred_algorithms
            .map(|preferred_algorithms| CString::new(preferred_algorithms.to_owned()))
            .transpose()
            .map_err(|err| Error::invalid_parameter("preferred_algorithms", err))?;
        self.keys
            .create_key_pair_if_not_exists(&id_cstr, preferred_algorithms.as_deref())?;

        let handle = key_id_to_handle(&IssuedKeyId::KeyPair(id), &mut self.keys)?;
        Ok(handle)
    }

    pub fn move_key_pair(&mut self, from: &str, to: &str, user: libc::uid_t) -> Result<(), Error> {
        // Require the caller to be authorized to modify both keys.
        if !self.authorize(user, from) {
            return Err(Error::Unauthorized(user, from.to_owned()));
        }

        if !self.authorize(user, to) {
            return Err(Error::Unauthorized(user, to.to_owned()));
        }

        let from_cstr =
            CString::new(from.to_owned()).map_err(|err| Error::invalid_parameter("from", err))?;
        let to_cstr =
            CString::new(to.to_owned()).map_err(|err| Error::invalid_parameter("to", err))?;

        self.keys.move_key_pair(&from_cstr, &to_cstr)?;

        Ok(())
    }

    pub fn load_key_pair(
        &mut self,
        id: &str,
        user: libc::uid_t,
    ) -> Result<aziot_key_common::KeyHandle, Error> {
        if !self.authorize(user, id) {
            return Err(Error::Unauthorized(user, id.to_owned()));
        }

        let id_cstr =
            CString::new(id.to_owned()).map_err(|err| Error::invalid_parameter("id", err))?;
        self.keys.load_key_pair(&id_cstr)?;

        let handle = key_id_to_handle(&IssuedKeyId::KeyPair(id), &mut self.keys)?;
        Ok(handle)
    }

    pub fn get_key_pair_public_parameter(
        &mut self,
        handle: &aziot_key_common::KeyHandle,
        parameter_name: &str,
    ) -> Result<String, Error> {
        let (id, id_cstr) = key_handle_to_id(handle, &mut self.keys)?;
        if !matches!(id, KeyId::KeyPair(_)) {
            return Err(Error::invalid_parameter(
                "handle",
                "handle is not for a key pair",
            ));
        }

        let parameter_value = self
            .keys
            .get_key_pair_public_parameter(&id_cstr, parameter_name)?;
        Ok(parameter_value)
    }

    pub fn delete_key_pair(&mut self, handle: &aziot_key_common::KeyHandle) -> Result<(), Error> {
        let (id, id_cstr) = key_handle_to_id(handle, &mut self.keys)?;

        match id {
            KeyId::KeyPair(_) => self.keys.delete_key_pair(&id_cstr)?,

            _ => {
                return Err(Error::invalid_parameter(
                    "handle",
                    "handle is not for a key pair",
                ));
            }
        }

        Ok(())
    }

    pub fn create_key_if_not_exists(
        &mut self,
        id: &str,
        value: aziot_key_common::CreateKeyValue,
        usage: &[aziot_key_common::KeyUsage],
        user: libc::uid_t,
    ) -> Result<aziot_key_common::KeyHandle, Error> {
        if !self.authorize(user, id) {
            return Err(Error::Unauthorized(user, id.to_owned()));
        }

        let id_cstr =
            CString::new(id.to_owned()).map_err(|err| Error::invalid_parameter("id", err))?;

        let mut usage_raw = 0;
        for &usage in usage {
            match usage {
                aziot_key_common::KeyUsage::Derive => {
                    usage_raw |= keys::sys::AZIOT_KEYS_KEY_USAGE_DERIVE;
                }
                aziot_key_common::KeyUsage::Encrypt => {
                    usage_raw |= keys::sys::AZIOT_KEYS_KEY_USAGE_ENCRYPT;
                }
                aziot_key_common::KeyUsage::Sign => {
                    usage_raw |= keys::sys::AZIOT_KEYS_KEY_USAGE_SIGN;
                }
            }
        }

        match value {
            aziot_key_common::CreateKeyValue::Generate => {
                self.keys.create_key_if_not_exists(&id_cstr, usage_raw)?;
            }

            aziot_key_common::CreateKeyValue::Import { bytes } => {
                self.keys.import_key(&id_cstr, &bytes, usage_raw)?;
            }
        }

        let handle = key_id_to_handle(&IssuedKeyId::Key(id), &mut self.keys)?;
        Ok(handle)
    }

    pub fn load_key(
        &mut self,
        id: &str,
        user: libc::uid_t,
    ) -> Result<aziot_key_common::KeyHandle, Error> {
        if !self.authorize(user, id) {
            return Err(Error::Unauthorized(user, id.to_owned()));
        }

        let id_cstr =
            CString::new(id.to_owned()).map_err(|err| Error::invalid_parameter("id", err))?;
        self.keys.load_key(&id_cstr)?;

        let handle = key_id_to_handle(&IssuedKeyId::Key(id), &mut self.keys)?;
        Ok(handle)
    }

    pub fn delete_key(&mut self, handle: &aziot_key_common::KeyHandle) -> Result<(), Error> {
        let (id, id_cstr) = key_handle_to_id(handle, &mut self.keys)?;

        match id {
            KeyId::Key(_) => self.keys.delete_key(&id_cstr)?,

            _ => {
                return Err(Error::invalid_parameter(
                    "handle",
                    "handle is not for a key",
                ));
            }
        }

        Ok(())
    }

    pub fn create_derived_key(
        &mut self,
        base_handle: &aziot_key_common::KeyHandle,
        derivation_data: &[u8],
    ) -> Result<aziot_key_common::KeyHandle, Error> {
        let base_id = match key_handle_to_id(base_handle, &mut self.keys)?.0 {
            KeyId::KeyPair(id) | KeyId::Key(id) => id,
            KeyId::Derived(_) => {
                return Err(Error::invalid_parameter(
                    "handle",
                    "nested derived keys are not supported, import the outer derived key first",
                ));
            }
        };

        // Store only the base key ID so the signed derived handle cannot disclose
        // the parent's reusable bearer handle.
        let handle = key_id_to_handle(
            &IssuedKeyId::Derived(&base_id, derivation_data),
            &mut self.keys,
        )?;
        Ok(handle)
    }

    pub fn export_derived_key(
        &mut self,
        handle: &aziot_key_common::KeyHandle,
    ) -> Result<Vec<u8>, Error> {
        let (id, id_cstr) = key_handle_to_id(handle, &mut self.keys)?;

        let derived_key = if let KeyId::Derived(derivation_data) = id {
            self.keys.derive_key(&id_cstr, &derivation_data)?
        } else {
            return Err(Error::invalid_parameter(
                "handle",
                "handle is not for a derived key",
            ));
        };
        Ok(derived_key)
    }

    pub fn sign(
        &mut self,
        handle: &aziot_key_common::KeyHandle,
        mechanism: aziot_key_common::SignMechanism,
        digest: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let (id, id_cstr) = key_handle_to_id(handle, &mut self.keys)?;
        let signature = match (id, mechanism) {
            (KeyId::KeyPair(_), aziot_key_common::SignMechanism::Ecdsa) => self.keys.sign(
                &id_cstr,
                keys::sys::AZIOT_KEYS_SIGN_MECHANISM_ECDSA,
                std::ptr::null(),
                digest,
            )?,

            (KeyId::Key(_), aziot_key_common::SignMechanism::HmacSha256) => self.keys.sign(
                &id_cstr,
                keys::sys::AZIOT_KEYS_SIGN_MECHANISM_HMAC_SHA256,
                std::ptr::null(),
                digest,
            )?,

            (KeyId::Derived(derivation_data), aziot_key_common::SignMechanism::HmacSha256) => {
                let parameters = keys::sys::AZIOT_KEYS_SIGN_DERIVED_PARAMETERS {
                    derivation_data: derivation_data.as_ptr(),
                    derivation_data_len: derivation_data.len(),
                    mechanism: keys::sys::AZIOT_KEYS_SIGN_MECHANISM_HMAC_SHA256,
                    parameters: std::ptr::null(),
                };

                self.keys.sign(
                    &id_cstr,
                    keys::sys::AZIOT_KEYS_SIGN_MECHANISM_DERIVED,
                    std::ptr::addr_of!(parameters).cast(),
                    digest,
                )?
            }

            _ => {
                return Err(Error::invalid_parameter(
                    "mechanism",
                    "mechanism cannot be used with this key type",
                ));
            }
        };

        Ok(signature)
    }

    pub fn encrypt(
        &mut self,
        handle: &aziot_key_common::KeyHandle,
        mechanism: aziot_key_common::EncryptMechanism,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let (id, id_cstr) = key_handle_to_id(handle, &mut self.keys)?;

        let ciphertext = match (id, mechanism) {
            (KeyId::Key(_), aziot_key_common::EncryptMechanism::Aead { iv, aad }) => {
                let parameters = keys::sys::AZIOT_KEYS_ENCRYPT_AEAD_PARAMETERS {
                    iv: iv.as_ptr(),
                    iv_len: iv.len(),
                    aad: aad.as_ptr(),
                    aad_len: aad.len(),
                };

                self.keys.encrypt(
                    &id_cstr,
                    keys::sys::AZIOT_KEYS_ENCRYPT_MECHANISM_AEAD,
                    std::ptr::addr_of!(parameters).cast(),
                    plaintext,
                )?
            }

            (KeyId::KeyPair(_), aziot_key_common::EncryptMechanism::RsaPkcs1) => {
                self.keys.encrypt(
                    &id_cstr,
                    keys::sys::AZIOT_KEYS_ENCRYPT_MECHANISM_RSA_PKCS1,
                    std::ptr::null_mut(),
                    plaintext,
                )?
            }

            (KeyId::KeyPair(_), aziot_key_common::EncryptMechanism::RsaNoPadding) => {
                self.keys.encrypt(
                    &id_cstr,
                    keys::sys::AZIOT_KEYS_ENCRYPT_MECHANISM_RSA_NO_PADDING,
                    std::ptr::null_mut(),
                    plaintext,
                )?
            }

            (
                KeyId::Derived(derivation_data),
                aziot_key_common::EncryptMechanism::Aead { iv, aad },
            ) => {
                let parameters = keys::sys::AZIOT_KEYS_ENCRYPT_AEAD_PARAMETERS {
                    iv: iv.as_ptr(),
                    iv_len: iv.len(),
                    aad: aad.as_ptr(),
                    aad_len: aad.len(),
                };

                let parameters = keys::sys::AZIOT_KEYS_ENCRYPT_DERIVED_PARAMETERS {
                    derivation_data: derivation_data.as_ptr(),
                    derivation_data_len: derivation_data.len(),
                    mechanism: keys::sys::AZIOT_KEYS_ENCRYPT_MECHANISM_AEAD,
                    parameters: std::ptr::addr_of!(parameters).cast(),
                };

                self.keys.encrypt(
                    &id_cstr,
                    keys::sys::AZIOT_KEYS_ENCRYPT_MECHANISM_DERIVED,
                    std::ptr::addr_of!(parameters).cast(),
                    plaintext,
                )?
            }

            _ => {
                return Err(Error::invalid_parameter(
                    "mechanism",
                    "mechanism cannot be used with this key type",
                ));
            }
        };

        Ok(ciphertext)
    }

    pub fn decrypt(
        &mut self,
        handle: &aziot_key_common::KeyHandle,
        mechanism: aziot_key_common::EncryptMechanism,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let (id, id_cstr) = key_handle_to_id(handle, &mut self.keys)?;

        let plaintext = match (id, mechanism) {
            (KeyId::Key(_), aziot_key_common::EncryptMechanism::Aead { iv, aad }) => {
                let parameters = keys::sys::AZIOT_KEYS_ENCRYPT_AEAD_PARAMETERS {
                    iv: iv.as_ptr(),
                    iv_len: iv.len(),
                    aad: aad.as_ptr(),
                    aad_len: aad.len(),
                };

                self.keys.decrypt(
                    &id_cstr,
                    keys::sys::AZIOT_KEYS_ENCRYPT_MECHANISM_AEAD,
                    std::ptr::addr_of!(parameters).cast(),
                    ciphertext,
                )?
            }

            (
                KeyId::Derived(derivation_data),
                aziot_key_common::EncryptMechanism::Aead { iv, aad },
            ) => {
                let parameters = keys::sys::AZIOT_KEYS_ENCRYPT_AEAD_PARAMETERS {
                    iv: iv.as_ptr(),
                    iv_len: iv.len(),
                    aad: aad.as_ptr(),
                    aad_len: aad.len(),
                };

                let parameters = keys::sys::AZIOT_KEYS_ENCRYPT_DERIVED_PARAMETERS {
                    derivation_data: derivation_data.as_ptr(),
                    derivation_data_len: derivation_data.len(),
                    mechanism: keys::sys::AZIOT_KEYS_ENCRYPT_MECHANISM_AEAD,
                    parameters: std::ptr::addr_of!(parameters).cast(),
                };

                self.keys.decrypt(
                    &id_cstr,
                    keys::sys::AZIOT_KEYS_ENCRYPT_MECHANISM_DERIVED,
                    std::ptr::addr_of!(parameters).cast(),
                    ciphertext,
                )?
            }

            _ => {
                return Err(Error::invalid_parameter(
                    "mechanism",
                    "mechanism cannot be used with this key type",
                ));
            }
        };

        Ok(plaintext)
    }

    fn authorize(&self, user: libc::uid_t, id: &str) -> bool {
        // Root user is always authorized.
        if user == 0 {
            return true;
        }

        // Authorize user based on stored principals config.
        if let Some(keys) = self.principals.get(&user) {
            return keys.iter().any(|key| key.matches(id));
        }

        false
    }
}

#[async_trait]
impl UpdateConfig for Api {
    type Config = Config;
    type Error = Error;

    #[allow(clippy::unused_async)]
    async fn update_config(&mut self, new_config: Self::Config) -> Result<(), Self::Error> {
        log::info!("Detected change in config files. Updating config.");

        // Only allow runtime updates to principals.
        let Config {
            max_requests: _,
            aziot_keys: _,
            preloaded_keys: _,
            endpoints: _,
            principal,
        } = new_config;
        self.principals = principal_to_map(principal);

        log::info!("Config update finished.");
        Ok(())
    }
}

/// Validated handle kind resolved from a [`aziot_key_common::KeyHandle`].
#[derive(Debug)]
enum KeyId {
    KeyPair(String),
    Key(String),
    Derived(Vec<u8>),
}

/// Wire payload emitted when signing new key handles.
///
/// Production code only emits attenuated `DerivedV2` handles so a derived
/// handle never embeds its parent bearer credential.
#[derive(Debug, serde::Serialize)]
enum IssuedKeyId<'a> {
    KeyPair(&'a str),
    Key(&'a str),
    #[serde(rename = "DerivedV2")]
    Derived(&'a str, &'a [u8]),
}

/// Wire payload accepted when verifying existing key handles.
#[derive(Debug, serde::Deserialize)]
#[cfg_attr(test, derive(serde::Serialize))]
enum StoredKeyId {
    KeyPair(String),
    Key(String),
    #[serde(rename = "DerivedV2")]
    Derived(String, Vec<u8>),
    #[serde(rename = "Derived")]
    LegacyDerived(aziot_key_common::KeyHandle, Vec<u8>),
}

fn handle_validation_key_id(keys: &mut keys::Keys) -> Result<&'static CStr, Error> {
    const HANDLE_VALIDATION_KEY_ID: &CStr = c"handle-validation-key";
    keys.create_key_if_not_exists(
        HANDLE_VALIDATION_KEY_ID,
        keys::sys::AZIOT_KEYS_KEY_USAGE_SIGN,
    )
    .map_err(|err| Error::Internal(InternalError::CreateKeyIfNotExistsGenerate(err)))?;
    Ok(HANDLE_VALIDATION_KEY_ID)
}

#[derive(Debug, serde::Deserialize, serde::Serialize)]
struct Sr<T> {
    key_id: T,
    nonce: String,
}

fn key_handle_to_id(
    handle: &aziot_key_common::KeyHandle,
    keys: &mut keys::Keys,
) -> Result<(KeyId, CString), Error> {
    fn key_handle_to_id_inner(
        handle: &aziot_key_common::KeyHandle,
        keys: &mut keys::Keys,
    ) -> Result<StoredKeyId, Error> {
        // DEVNOTE:
        //
        // Map errors from using the handle validation key to Error::Internal instead of relying on `?`,
        // because all errors from using the handle validation key are internal errors.

        let params = handle.0.split('&');

        let mut sr = None;
        let mut sig = None;

        let engine = base64::engine::general_purpose::STANDARD;

        for param in params {
            if let Some(value) = param.strip_prefix("sr=") {
                let value = base64::Engine::decode(&engine, value.as_bytes())
                    .map_err(|_e| Error::invalid_parameter("handle", "invalid handle"))?;
                let value = String::from_utf8(value)
                    .map_err(|_e| Error::invalid_parameter("handle", "invalid handle"))?;
                sr = Some(value);
            } else if let Some(value) = param.strip_prefix("sig=") {
                let value = base64::Engine::decode(&engine, value.as_bytes())
                    .map_err(|_e| Error::invalid_parameter("handle", "invalid handle"))?;
                sig = Some(value);
            }
        }

        let sr = sr.ok_or_else(|| Error::invalid_parameter("handle", "invalid handle"))?;
        let sig = sig.ok_or_else(|| Error::invalid_parameter("handle", "invalid handle"))?;

        let handle_validation_key = handle_validation_key_id(keys)?;
        let ok = keys
            .verify(
                handle_validation_key,
                keys::sys::AZIOT_KEYS_SIGN_MECHANISM_HMAC_SHA256,
                std::ptr::null(),
                sr.as_bytes(),
                &sig,
            )
            .map_err(|err| Error::Internal(InternalError::Verify(err)))?;
        if !ok {
            return Err(Error::invalid_parameter("handle", "invalid handle"));
        }

        let sr: Sr<StoredKeyId> = serde_json::from_str(&sr)
            .map_err(|_e| Error::invalid_parameter("handle", "invalid handle"))?;

        Ok(sr.key_id)
    }

    Ok(match key_handle_to_id_inner(handle, keys)? {
        StoredKeyId::KeyPair(id) => {
            let id_cstr =
                CString::new(id.as_str()).map_err(|err| Error::invalid_parameter("handle", err))?;
            (KeyId::KeyPair(id), id_cstr)
        }
        StoredKeyId::Key(id) => {
            let id_cstr =
                CString::new(id.as_str()).map_err(|err| Error::invalid_parameter("handle", err))?;
            (KeyId::Key(id), id_cstr)
        }
        StoredKeyId::Derived(base_id, derivation_data) => {
            let base_id_cstr =
                CString::new(base_id).map_err(|err| Error::invalid_parameter("handle", err))?;
            (KeyId::Derived(derivation_data), base_id_cstr)
        }
        // Keep accepting single-level legacy derived handles across upgrades.
        // This preserves compatibility and does not revoke already-issued handles.
        StoredKeyId::LegacyDerived(base_handle, derivation_data) => {
            let base_id = match key_handle_to_id_inner(&base_handle, keys)? {
                StoredKeyId::KeyPair(id) | StoredKeyId::Key(id) => id,
                StoredKeyId::Derived(..) | StoredKeyId::LegacyDerived(..) => {
                    return Err(Error::invalid_parameter(
                        "handle",
                        "nested derived keys are not supported, import the outer derived key first",
                    ));
                }
            };
            let base_id_cstr =
                CString::new(base_id).map_err(|err| Error::invalid_parameter("handle", err))?;
            (KeyId::Derived(derivation_data), base_id_cstr)
        }
    })
}

fn key_id_to_handle(
    id: &IssuedKeyId<'_>,
    keys: &mut keys::Keys,
) -> Result<aziot_key_common::KeyHandle, Error> {
    sign_key_id(id, keys)
}

fn sign_key_id<T: serde::Serialize>(
    id: &T,
    keys: &mut keys::Keys,
) -> Result<aziot_key_common::KeyHandle, Error> {
    let engine = base64::engine::general_purpose::STANDARD;

    let sr = {
        let mut nonce = [0_u8; 64];
        openssl::rand::rand_bytes(&mut nonce)
            .map_err(|err| Error::Internal(InternalError::GenerateNonce(err)))?;
        let nonce = base64::Engine::encode(&engine, &nonce[..]);

        let sr = Sr { key_id: id, nonce };
        serde_json::to_string(&sr)
            .map_err(|err| Error::Internal(InternalError::SerializeHandle(err)))?
    };

    let handle_validation_key = handle_validation_key_id(keys)?;
    let sig = keys
        .sign(
            handle_validation_key,
            keys::sys::AZIOT_KEYS_SIGN_MECHANISM_HMAC_SHA256,
            std::ptr::null(),
            sr.as_bytes(),
        )
        .map_err(|err| Error::Internal(InternalError::Sign(err)))?;

    // TODO: se for expiry

    // This *could* use percent-encoding instead of string concat. However, the only potential problem with base64-encoded values can arise from a trailing =,
    // since = is also used between a key and its value. But that usage of = is not ambiguous, so it isn't a problem.
    let token = format!(
        "sr={}&sig={}",
        base64::Engine::encode(&engine, sr.as_bytes()),
        base64::Engine::encode(&engine, sig)
    );

    let handle = aziot_key_common::KeyHandle(token);
    Ok(handle)
}

fn principal_to_map(
    principal: Vec<Principal>,
) -> std::collections::BTreeMap<libc::uid_t, Vec<wildmatch::WildMatch>> {
    let mut result: std::collections::BTreeMap<_, Vec<_>> = Default::default();

    for Principal { uid, keys } in principal {
        result
            .entry(uid)
            .or_default()
            .extend(keys.into_iter().map(|key| wildmatch::WildMatch::new(&key)));
    }

    result
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;

    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    use aziot_key_common::{CreateKeyValue, EncryptMechanism, KeyHandle, KeyUsage, SignMechanism};
    use aziot_keyd_config::Principal;

    use super::{Api, Error, StoredKeyId, keys, principal_to_map, sign_key_id};

    struct TestHome(PathBuf);

    impl Drop for TestHome {
        fn drop(&mut self) {
            if let Err(err) = std::fs::remove_dir_all(&self.0) {
                eprintln!("could not clean up keyd test directory: {err}");
            }
        }
    }

    fn decode_handle(handle: &KeyHandle) -> (String, String) {
        let (sr_b64, sig_b64) = handle
            .0
            .strip_prefix("sr=")
            .expect("handle must start with sr=")
            .split_once("&sig=")
            .expect("handle must include &sig=");
        let payload = String::from_utf8(STANDARD.decode(sr_b64).expect("valid base64 sr"))
            .expect("valid utf8 sr");
        (payload, sig_b64.to_owned())
    }

    #[test]
    fn derived_handles_attenuate_bearer_capability_and_preserve_compatibility() {
        const OWNER: libc::uid_t = 1201;
        const RECIPIENT: libc::uid_t = 1202;
        const BASE_ID: &str = "aziot_identityd_master_id";
        const PAIR_ID: &str = "test-pair";
        const MODULE_A_CONTEXT: &[u8] = b"moduleA:gen1:primary";
        const MODULE_B_CONTEXT: &[u8] = b"moduleB:gen2:primary";

        // The software libaziot-keys backend stores homedir_path in process-wide state,
        // so these real-backend checks run sequentially in one isolated directory
        // placed beside the test binary (never in /tmp).
        // `home` is declared before `api` so normal scope cleanup drops `api` before
        // removing the directory on return, error, and panic unwinding.
        let mut suffix = [0_u8; 8];
        openssl::rand::rand_bytes(&mut suffix).expect("rand_bytes");
        let path = std::env::current_exe()
            .expect("current_exe")
            .with_file_name(format!(
                "keyd-handle-test-{:016x}",
                u64::from_ne_bytes(suffix)
            ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create test home");
        let home = TestHome(path);

        let mut keys = keys::Keys::new().expect("load libaziot-keys");
        let home_path = CString::new(home.0.as_os_str().as_encoded_bytes()).expect("home CString");
        keys.set_parameter(c"homedir_path", &home_path)
            .expect("set homedir_path");

        let mut api = Api {
            keys,
            principals: principal_to_map(vec![Principal {
                uid: OWNER,
                keys: vec![BASE_ID.into(), PAIR_ID.into()],
            }]),
        };

        // 1. Direct acquisition remains UID-authorized.
        let base = api
            .create_key_if_not_exists(
                BASE_ID,
                CreateKeyValue::Generate,
                &[KeyUsage::Derive, KeyUsage::Sign],
                OWNER,
            )
            .expect("owner creates master key");
        assert!(matches!(
            api.load_key(BASE_ID, RECIPIENT),
            Err(Error::Unauthorized(RECIPIENT, _))
        ));

        // 2. Newly issued derived handle uses DerivedV2 and does not carry the parent handle.
        let module_a = api
            .create_derived_key(&base, MODULE_A_CONTEXT)
            .expect("create moduleA derived handle");
        let module_b = api
            .create_derived_key(&base, MODULE_B_CONTEXT)
            .expect("create moduleB derived handle");

        let (payload, signature) = decode_handle(&module_a);
        assert!(
            !payload.contains(&base.0),
            "derived handle must not contain parent bearer handle"
        );
        assert!(
            !payload.contains("sr=") && !payload.contains("sig="),
            "derived handle payload must not embed any signed handle"
        );
        let parsed: serde_json::Value = serde_json::from_str(&payload).expect("valid JSON sr");
        assert!(
            parsed["key_id"].get("DerivedV2").is_some(),
            "new derived handle must use DerivedV2 discriminator"
        );
        assert!(
            parsed["key_id"].get("Derived").is_none(),
            "new derived handle must not use legacy Derived discriminator"
        );

        // Bare base key ID is not a bearer handle.
        let bare_base = KeyHandle(BASE_ID.to_owned());
        assert!(matches!(
            api.create_derived_key(&bare_base, MODULE_B_CONTEXT),
            Err(Error::InvalidParameter(Some(("handle", _))))
        ));
        assert!(matches!(
            api.sign(&bare_base, SignMechanism::HmacSha256, b"digest"),
            Err(Error::InvalidParameter(Some(("handle", _))))
        ));

        // 3. Bearer operations on the attenuated handle remain supported without UID checks.
        let module_a_key = api
            .export_derived_key(&module_a)
            .expect("export moduleA derived key");
        let module_b_key = api
            .export_derived_key(&module_b)
            .expect("export moduleB derived key");
        assert_ne!(
            module_a_key, module_b_key,
            "distinct derivation contexts must yield distinct keys"
        );

        let module_a_sig = api
            .sign(&module_a, SignMechanism::HmacSha256, b"sas-payload")
            .expect("sign with moduleA derived handle");
        let module_b_sig = api
            .sign(&module_b, SignMechanism::HmacSha256, b"sas-payload")
            .expect("sign with moduleB derived handle");
        assert_ne!(module_a_sig, module_b_sig);

        let aead = EncryptMechanism::Aead {
            iv: vec![0_u8; 12],
            aad: b"aad".to_vec(),
        };
        let ciphertext = api
            .encrypt(&module_a, aead.clone(), b"plaintext")
            .expect("AEAD encrypt with DerivedV2");
        assert_eq!(
            api.decrypt(&module_a, aead.clone(), &ciphertext)
                .expect("AEAD decrypt with DerivedV2"),
            b"plaintext"
        );

        // 4. Nested derivation, deletion, and incompatible mechanisms remain blocked.
        assert!(matches!(
            api.create_derived_key(&module_a, MODULE_B_CONTEXT),
            Err(Error::InvalidParameter(Some(("handle", _))))
        ));
        assert!(matches!(
            api.delete_key(&module_a),
            Err(Error::InvalidParameter(Some(("handle", _))))
        ));
        assert!(matches!(
            api.delete_key_pair(&module_a),
            Err(Error::InvalidParameter(Some(("handle", _))))
        ));
        assert!(matches!(
            api.sign(&module_a, SignMechanism::Ecdsa, b"digest"),
            Err(Error::InvalidParameter(Some(("mechanism", _))))
        ));
        assert!(matches!(
            api.encrypt(&module_a, EncryptMechanism::RsaPkcs1, b"plaintext"),
            Err(Error::InvalidParameter(Some(("mechanism", _))))
        ));

        // 5. Tampering with DerivedV2 payload (nonce, base_id, derivation_data, or type) fails.
        let tampered_payloads = [
            {
                let mut v = parsed.clone();
                v["nonce"] = "tampered".into();
                v
            },
            {
                let mut v = parsed.clone();
                v["key_id"]["DerivedV2"][0] = "other-key".into();
                v
            },
            {
                let mut v = parsed.clone();
                v["key_id"]["DerivedV2"][1] = serde_json::json!(MODULE_B_CONTEXT);
                v
            },
            {
                let mut v = parsed.clone();
                v["key_id"] = serde_json::json!({ "Key": BASE_ID });
                v
            },
        ];
        for tampered in tampered_payloads {
            let handle = KeyHandle(format!(
                "sr={}&sig={signature}",
                STANDARD.encode(tampered.to_string())
            ));
            assert!(matches!(
                api.export_derived_key(&handle),
                Err(Error::InvalidParameter(Some(("handle", _))))
            ));
        }

        // 6. Legacy single-level Derived handles remain readable with identical crypto output.
        let legacy_a = sign_key_id(
            &StoredKeyId::LegacyDerived(base.clone(), MODULE_A_CONTEXT.to_vec()),
            &mut api.keys,
        )
        .expect("sign legacy single-level derived handle");
        assert_eq!(
            api.export_derived_key(&legacy_a)
                .expect("export legacy derived key"),
            module_a_key
        );
        assert_eq!(
            api.sign(&legacy_a, SignMechanism::HmacSha256, b"sas-payload")
                .expect("sign with legacy derived handle"),
            module_a_sig
        );
        assert_eq!(
            api.decrypt(&legacy_a, aead, &ciphertext)
                .expect("decrypt DerivedV2 ciphertext with legacy handle"),
            b"plaintext"
        );
        assert!(matches!(
            api.create_derived_key(&legacy_a, MODULE_B_CONTEXT),
            Err(Error::InvalidParameter(Some(("handle", _))))
        ));
        assert!(matches!(
            api.delete_key(&legacy_a),
            Err(Error::InvalidParameter(Some(("handle", _))))
        ));

        // 7. Legacy negative cases: tampered inner handle, legacy-in-legacy, and DerivedV2-in-legacy.
        let (base_payload, base_sig) = decode_handle(&base);
        let mut tampered_base: serde_json::Value =
            serde_json::from_str(&base_payload).expect("valid base JSON");
        tampered_base["nonce"] = "tampered".into();
        let tampered_base_handle = KeyHandle(format!(
            "sr={}&sig={base_sig}",
            STANDARD.encode(tampered_base.to_string())
        ));
        let legacy_bad_inner = sign_key_id(
            &StoredKeyId::LegacyDerived(tampered_base_handle, MODULE_A_CONTEXT.to_vec()),
            &mut api.keys,
        )
        .expect("sign legacy handle with tampered inner");
        assert!(matches!(
            api.export_derived_key(&legacy_bad_inner),
            Err(Error::InvalidParameter(Some(("handle", _))))
        ));

        let legacy_nested = sign_key_id(
            &StoredKeyId::LegacyDerived(legacy_a, MODULE_B_CONTEXT.to_vec()),
            &mut api.keys,
        )
        .expect("sign nested legacy handle");
        assert!(matches!(
            api.export_derived_key(&legacy_nested),
            Err(Error::InvalidParameter(Some(("handle", _))))
        ));

        let mixed_nested = sign_key_id(
            &StoredKeyId::LegacyDerived(module_a, MODULE_B_CONTEXT.to_vec()),
            &mut api.keys,
        )
        .expect("sign mixed nested handle");
        assert!(matches!(
            api.export_derived_key(&mixed_nested),
            Err(Error::InvalidParameter(Some(("handle", _))))
        ));

        // 8. Key-pair public parameter lookup rejects derived and symmetric handles.
        let pair = api
            .create_key_pair_if_not_exists(PAIR_ID, Some("ec-p256"), OWNER)
            .expect("create ec-p256 key pair");
        let pair_child = api
            .create_derived_key(&pair, MODULE_A_CONTEXT)
            .expect("create derived handle from key pair");
        let legacy_pair_child = sign_key_id(
            &StoredKeyId::LegacyDerived(pair.clone(), MODULE_A_CONTEXT.to_vec()),
            &mut api.keys,
        )
        .expect("sign legacy derived handle from key pair");
        assert!(
            api.get_key_pair_public_parameter(&pair, "algorithm")
                .is_ok()
        );
        assert!(matches!(
            api.get_key_pair_public_parameter(&pair_child, "algorithm"),
            Err(Error::InvalidParameter(Some(("handle", _))))
        ));
        assert!(matches!(
            api.get_key_pair_public_parameter(&legacy_pair_child, "algorithm"),
            Err(Error::InvalidParameter(Some(("handle", _))))
        ));
        assert!(matches!(
            api.get_key_pair_public_parameter(&base, "algorithm"),
            Err(Error::InvalidParameter(Some(("handle", _))))
        ));
    }
}
