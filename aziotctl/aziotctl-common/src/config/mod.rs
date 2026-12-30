// Copyright (c) Microsoft. All rights reserved.

use std::fs;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use anyhow::Context;
use nix::errno::Errno;
use nix::fcntl::{self, OFlag};
use nix::sys::stat::{self as nix_stat, Mode};
use nix::unistd::{self, User};

pub mod apply;
pub mod super_config;

const AZIOT_KEYD_HOMEDIR_PATH: &str = "/var/lib/aziot/keyd";
const AZIOT_CERTD_HOMEDIR_PATH: &str = "/var/lib/aziot/certd";
const AZIOT_IDENTITYD_HOMEDIR_PATH: &str = "/var/lib/aziot/identityd";

/// The ID used for the device ID key (symmetric or X.509 private) and the device ID cert.
const DEVICE_ID_ID: &str = "device-id";

/// The ID used for the private key and cert that is used as the local CA.
const LOCAL_CA: &str = "local-ca";

/// The ID used for the private key and cert that is used as the client cert to authenticate with the EST server.
const EST_ID_ID: &str = "est-id";

/// The ID used for the private key and cert that is used as the client cert to authenticate with the EST server for the initial bootstrap.
const EST_BOOTSTRAP_ID: &str = "est-bootstrap-id";

const OPEN_DIRECTORY: OFlag = OFlag::O_RDONLY
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);

fn open_directory(path: &Path, create_for: Option<&User>) -> anyhow::Result<OwnedFd> {
    let start = if path.is_absolute() { "/" } else { "." };
    let mut directory = fcntl::open(start, OPEN_DIRECTORY, Mode::empty())
        .with_context(|| format!("could not open {start} directory"))?;
    let mut prefix = PathBuf::from(start);
    let mut ancestors = Vec::new();

    let mut components = path.components().peekable();
    while let Some(component) = components.next() {
        let name = match component {
            Component::Normal(name) => name,
            Component::RootDir | Component::CurDir => continue,
            _ => anyhow::bail!("unsupported directory component in {}", path.display()),
        };
        let parent = prefix.clone();
        prefix.push(name);
        let open_child = || fcntl::openat(&directory, name, OPEN_DIRECTORY, Mode::empty());
        let child = match open_child() {
            Err(Errno::ENOENT) if create_for.is_some() => {
                let mode = if components.peek().is_none() {
                    Mode::S_IRWXU
                } else {
                    Mode::from_bits_truncate(0o777)
                };
                match nix_stat::mkdirat(&directory, name, mode) {
                    Ok(()) | Err(Errno::EEXIST) => (),
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!("could not create {} directory", prefix.display())
                        });
                    }
                }
                open_child()
            }
            result => result,
        }
        .with_context(|| format!("could not open {} directory", prefix.display()))?;
        if create_for.is_some() {
            ancestors.push((directory, parent));
        }
        directory = child;
    }

    if let Some(user) = create_for {
        for (ancestor, path) in ancestors.into_iter().rev() {
            let stat = nix_stat::fstat(&ancestor)
                .with_context(|| format!("could not stat {}", path.display()))?;
            let readable_bits = 0o5;
            if !has_readable_bits(&stat, user, readable_bits) {
                nix_stat::fchmod(
                    &ancestor,
                    Mode::from_bits_truncate(stat.st_mode | readable_bits),
                )
                .with_context(|| format!("could not set permissions on {}", path.display()))?;
            }
        }
    }

    Ok(directory)
}

pub fn create_dir_all(path: impl AsRef<Path>, user: &User, mode: u32) -> anyhow::Result<()> {
    let path = path.as_ref();
    anyhow::ensure!(!path.as_os_str().is_empty(), "missing directory path");
    let path_displayable = path.display();
    let directory = open_directory(path, Some(user))?;
    unistd::fchown(&directory, Some(user.uid), Some(user.gid))
        .with_context(|| format!("could not set ownership on {path_displayable} directory"))?;
    nix_stat::fchmod(&directory, Mode::from_bits_truncate(mode))
        .with_context(|| format!("could not set permissions on {path_displayable} directory"))?;

    Ok(())
}

pub fn write_file(
    path: impl AsRef<Path>,
    content: &[u8],
    user: &User,
    mode: u32,
) -> anyhow::Result<()> {
    let path = path.as_ref();
    let path_displayable = path.display();
    let name = path
        .file_name()
        .with_context(|| format!("missing file name in {path_displayable}"))?;
    let parent = open_directory(path.parent().context("missing parent directory")?, None)?;

    // The destination directory may be writable by another user. Stage the file
    // in a private directory so that user can't replace the source of the rename.
    let staging_name = format!(".aziotctl-{:032x}", rand::random::<u128>());
    let staging_name = staging_name.as_str();
    nix_stat::mkdirat(&parent, staging_name, Mode::S_IRWXU)
        .with_context(|| format!("could not create staging directory for {path_displayable}"))?;

    let result = (|| -> anyhow::Result<()> {
        let staging = fcntl::openat(&parent, staging_name, OPEN_DIRECTORY, Mode::empty())
            .context("could not open staging directory")?;
        let stat = nix_stat::fstat(&staging).context("could not stat staging directory")?;
        let public_permissions = Mode::S_IRWXG | Mode::S_IRWXO;
        anyhow::ensure!(
            stat.st_uid == unistd::geteuid().as_raw()
                && !Mode::from_bits_truncate(stat.st_mode).intersects(public_permissions),
            "staging directory must be private and owned by the caller"
        );

        let temp_name = "config";
        let file = fcntl::openat(
            &staging,
            temp_name,
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )
        .context("could not create temporary file")?;
        let mut file = fs::File::from(file);
        let result = (|| -> anyhow::Result<()> {
            file.write_all(content)
                .context("could not write temporary file")?;
            // Set the mode while we still own the file.
            nix_stat::fchmod(&file, Mode::from_bits_truncate(mode))
                .context("could not set permissions on temporary file")?;
            unistd::fchown(&file, Some(user.uid), Some(user.gid))
                .context("could not set ownership on temporary file")?;
            file.sync_all().context("could not sync temporary file")?;
            fcntl::renameat(&staging, temp_name, &parent, name)
                .context("could not rename temporary file")?;
            Ok(())
        })();
        if result.is_err()
            && let Err(err) =
                unistd::unlinkat(&staging, temp_name, unistd::UnlinkatFlags::NoRemoveDir)
        {
            log::warn!("could not remove temporary file for {path_displayable}: {err}");
        }
        result
    })();

    let cleanup = unistd::unlinkat(&parent, staging_name, unistd::UnlinkatFlags::RemoveDir);
    if let Err(err) = &cleanup
        && result.is_err()
    {
        log::warn!("could not remove staging directory for {path_displayable}: {err}");
    }
    result.with_context(|| format!("could not replace {path_displayable}"))?;
    cleanup.with_context(|| format!("could not remove staging directory for {path_displayable}"))
}

fn has_readable_bits(stat: &nix_stat::FileStat, user: &User, bits: nix_stat::mode_t) -> bool {
    stat.st_mode & bits == bits
        || (stat.st_mode & (bits << 3) == (bits << 3) && stat.st_gid == user.gid.as_raw())
        || (stat.st_mode & (bits << 6) == (bits << 6) && stat.st_uid == user.uid.as_raw())
}

/// Enforce `path` and its parent directories all the way to the root are readable by `user`,
/// by checking that at least one of these is true:
///
/// - The segment is world-readable.
/// - The segment is group-readable and `user.gid` is the group.
/// - The segment is owner-readable and `user.uid` is the owner.
///
/// Note that for directories, "readable" means r+x, not just r.
///
/// This is basically reimplementing `access(path, R_OK)` and `access(path, R_OK | X_OK)` but for the `user` user
/// instead of this process's user (which is root). The alternative would to spawn a child process as `user`
/// that does the `access` call. If we end up needing this pattern for more places in the codebase,
/// we can consider that option.
///
/// If a non-readable segment is found, the behavior of the function depends on the value of `fix`.
/// If `fix` is `false`, the function returns an error indicating which segment is not readable.
/// If `fix` is `true`, the function changes the mode of the segment to make it readable.
/// For files, the function makes the file owner-readable by the user.
/// For directories, the function makes the directory world-readable.
pub fn check_readable(mut path: &Path, user: &User, fix: bool) -> anyhow::Result<()> {
    loop {
        let stat =
            nix_stat::stat(path).with_context(|| format!("could not stat {}", path.display()))?;
        let st_mode = stat.st_mode;

        let is_directory =
            st_mode & nix_stat::SFlag::S_IFMT.bits() == nix_stat::SFlag::S_IFDIR.bits();
        let readable_bits: nix_stat::mode_t = if is_directory { 0o4 | 0o1 } else { 0o4 };

        if !has_readable_bits(&stat, user, readable_bits) {
            if fix {
                if is_directory {
                    // Make it world-readable
                    () = fs::set_permissions(
                        path,
                        fs::Permissions::from_mode(st_mode | readable_bits),
                    )
                    .with_context(|| format!("could not set permissions on {}", path.display()))?;
                } else {
                    // Make it owner-readable by `user.uid`
                    () =
                        unistd::chown(path, Some(user.uid), Some(user.gid)).with_context(|| {
                            format!("could not set ownership on {}", path.display())
                        })?;
                    () = fs::set_permissions(
                        path,
                        fs::Permissions::from_mode(st_mode | (readable_bits << 6)),
                    )
                    .with_context(|| format!("could not set permissions on {}", path.display()))?;
                }
            } else {
                return Err(anyhow::anyhow!(
                    "{} is not readable by user {} (uid {}, gid {}), see https://aka.ms/iotedge/cert-permissions",
                    path.display(),
                    user.name,
                    user.uid,
                    user.gid
                ));
            }
        }

        if let Some(parent) = path.parent() {
            path = parent;
        } else {
            break;
        }
    }

    Ok(())
}

/// Decode base64 without considering padding.
/// Previous version of i-i-s did not require padding for symmetric keys.
/// Maintain compatibility with these versions by allowing unpadded base64.
fn base64_decode_ignore_pad(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let engine = base64::engine::general_purpose::STANDARD;
    match base64::Engine::decode(&engine, s) {
        Ok(b) => Ok(b),
        Err(base64::DecodeError::InvalidPadding) => {
            let engine = base64::engine::general_purpose::STANDARD_NO_PAD;
            base64::Engine::decode(&engine, s)
        }
        Err(e) => Err(e),
    }
}

fn parse_manual_connection_string(
    connection_string: &str,
) -> Result<(String, String, Vec<u8>), String> {
    const HOSTNAME_KEY: &str = "HostName";
    const DEVICEID_KEY: &str = "DeviceId";
    const SHAREDACCESSKEY_KEY: &str = "SharedAccessKey";

    let mut iothub_hostname = None;
    let mut device_id = None;
    let mut symmetric_key = None;

    for sections in connection_string.split(';') {
        let parts = sections.split_once('=');
        match parts {
            Some((HOSTNAME_KEY, value)) => iothub_hostname = Some(value),
            Some((DEVICEID_KEY, value)) => device_id = Some(value),
            Some((SHAREDACCESSKEY_KEY, value)) => symmetric_key = Some(value),
            _ => (), // Ignore extraneous component in the connection string
        }
    }

    let iothub_hostname = iothub_hostname.ok_or(r#"required parameter "HostName" is missing"#)?;

    let device_id = device_id.ok_or(r#"required parameter "DeviceId" is missing"#)?;

    let symmetric_key =
        symmetric_key.ok_or(r#"required parameter "SharedAccessKey" is missing"#)?;
    let symmetric_key = base64_decode_ignore_pad(symmetric_key)
        .map_err(|err| format!(r#"connection string's "SharedAccessKey" parameter could not be decoded from base64: {err}"#))?;

    Ok((
        iothub_hostname.to_owned(),
        device_id.to_owned(),
        symmetric_key,
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, symlink};
    use std::path::PathBuf;

    use nix::unistd::{self, User};

    use super::{create_dir_all, write_file};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let name = format!("aziotctl-config-test-{:032x}", rand::random::<u128>());
            let path = std::env::temp_dir().canonicalize().unwrap().join(name);
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn current_user() -> User {
        let mut user = User::from_uid(unistd::geteuid()).unwrap().unwrap();
        user.gid = unistd::getegid();
        user
    }

    #[test]
    fn write_file_replaces_symlink_without_changing_its_target() {
        let directory = TestDirectory::new();
        let target = directory.0.join("original");
        fs::write(&target, b"original").unwrap();
        let original = fs::metadata(&target).unwrap();
        let path = directory.0.join("config");
        symlink(&target, &path).unwrap();

        let user = current_user();
        write_file(&path, b"new config", &user, 0o600).unwrap();

        assert!(fs::symlink_metadata(&path).unwrap().is_file());
        assert_eq!(fs::read(&path).unwrap(), b"new config");
        let installed = fs::metadata(&path).unwrap();
        assert_eq!(installed.mode() & 0o777, 0o600);
        assert_eq!(installed.uid(), user.uid.as_raw());
        assert_eq!(installed.gid(), user.gid.as_raw());
        assert_eq!(fs::read(&target).unwrap(), b"original");
        let untouched = fs::metadata(&target).unwrap();
        assert_eq!(untouched.mode(), original.mode());
        assert_eq!(untouched.uid(), original.uid());
        assert_eq!(untouched.gid(), original.gid());
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);
    }

    #[test]
    fn config_helpers_reject_symlinked_ancestor() {
        let directory = TestDirectory::new();
        let target = directory.0.join("real");
        fs::create_dir_all(target.join("nested")).unwrap();
        let link = directory.0.join("link");
        symlink(&target, &link).unwrap();

        let user = current_user();
        assert!(write_file(link.join("nested/config"), b"config", &user, 0o600).is_err());
        assert!(create_dir_all(link.join("nested/new"), &user, 0o700).is_err());
        assert_eq!(fs::read_dir(target.join("nested")).unwrap().count(), 0);
    }

    #[test]
    fn create_dir_all_creates_missing_parents_and_sets_final_mode() {
        let directory = TestDirectory::new();
        let path = directory.0.join("parent/keyd");
        let user = current_user();

        create_dir_all(&path, &user, 0o700).unwrap();
        create_dir_all(&path, &user, 0o750).unwrap();

        let installed = fs::metadata(&path).unwrap();
        assert!(installed.is_dir());
        assert_eq!(installed.mode() & 0o777, 0o750);
        assert_eq!(installed.uid(), user.uid.as_raw());
        assert_eq!(installed.gid(), user.gid.as_raw());
    }

    #[test]
    fn failed_replacement_removes_staging_entries() {
        let directory = TestDirectory::new();
        let path = directory.0.join("config");
        fs::create_dir(&path).unwrap();

        assert!(write_file(&path, b"config", &current_user(), 0o600).is_err());
        assert!(path.is_dir());
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
    }
}
