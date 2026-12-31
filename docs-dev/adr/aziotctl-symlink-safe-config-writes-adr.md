# ADR: Symlink-safe file writes in `config apply`

## Status

Proposed

- Proposed: 2026-12-31.
- Target release: `main` (IoT Edge 1.7).
- Review: in the pull request that adds this ADR.

## Context

`aziotctl config apply` and `aziotctl config mp` run as root. They write the
generated service configs (`/etc/aziot/*/config.d/00-super.toml`) and, for manual
symmetric-key provisioning, `/var/secrets/aziot/keyd/device-id`. IoT Edge's
`iotedge config apply` uses the same `aziotctl-common` helpers.

The old helpers used path-based operations that follow symbolic links:

- `create_dir_all` called `fs::create_dir_all`, then `chown` and `chmod` by path.
- `write_file` removed the destination, then called `fs::write`, `chmod`, and
  `chown` by path.

Some output directories are owned by a less-privileged service account. For
example, `create_dir_all` gives `/var/secrets/aziot/keyd` to `aziotks`. That account
can replace the destination, or a directory in its path, with a symlink between the
remove and the write. Root then writes attacker-chosen content through the link and
changes the target's owner and mode, for example to make a system file owned by the
service account.

## Goals & Non-Goals

- Never follow a symlink in an output directory path or at the destination while
  writing as root.
- Replace each destination atomically, so a reader sees either the old or the new
  file, with the correct owner and mode from the start.
- Keep existing paths, owners, and modes, and keep directory auto-creation.
- Do not change the `check_readable` path used for reading input files.

## Decision

- **Open directories without following links.** Walk the path one component at a
  time from `/` with `openat(O_DIRECTORY | O_NOFOLLOW)`. When creating directories,
  use `mkdirat` on the open parent. Apply ownership and permissions with
  `fchown`/`fchmod` on the open descriptor, never by path. Fix ancestors'
  read and search bits through their descriptors as well.
- **Stage the file privately.** In the destination's parent, create a randomly named
  `0700` staging directory and verify it is owned by the caller and not accessible
  to others. Create the file inside it with `O_CREAT | O_EXCL | O_NOFOLLOW`. Then
  write, `fchmod`, `fchown`, and `fsync` it.
- **Replace atomically.** `renameat` the staged file over the destination. If the
  destination is a symlink, the rename replaces the link itself and leaves the link's
  target untouched.
- **Clean up** the staged file and directory on failure. Report a cleanup failure
  only when the write itself succeeded.
- A symlink anywhere in the output directory path is an error.

`rand` becomes a dependency of `aziotctl-common` for the staging name. The crate is
already in the workspace, so `Cargo.lock` gains one dependency edge and no new
package.

## Alternatives considered

- **Write a temporary file directly in the destination directory.** Rejected. If
  another account can write to that directory, it can swap the temporary name before
  the rename. The private staging directory prevents this.
- **`O_NOFOLLOW` on the final open only.** Rejected. It does not protect directories
  in the path or the window between remove and create, and it does not give an
  atomic replacement.
- **Refuse to run if any output directory is writable by a non-root account.**
  Rejected. The packaging deliberately gives service accounts their own directories.
- **Use `openat2(RESOLVE_NO_SYMLINKS)`.** Rejected. It needs Linux 5.6, which is not
  available on every supported distribution, such as RHEL 8. A component-wise
  `O_NOFOLLOW` walk gives the same guarantee portably.

## Compatibility

- Generated files keep the same paths, owners, and modes.
- A destination that is a symlink is now replaced by a regular file instead of
  having its target written. A symlink in a directory along the output path now
  makes the command fail. This is documented in `docs/aziotctl.md`.
- The destination directory briefly contains a `.aziotctl-<random>` staging
  directory, which is removed afterward.
- IoT Edge picks up the fix only after Azure/iotedge bumps its `aziotctl-common`
  dependency to include this change. Until then, `iotedge config apply` keeps the old
  behavior.

## Residual risk

- Root can still be pointed at a symlinked output directory by whoever controls the
  configured paths. Those paths are fixed in code, so this needs root-level
  misconfiguration.
- If the process is killed, a staging directory can be left behind. It is private
  to root and harmless, but it is not cleaned up automatically.
- `iotedge config apply` stays exposed until the Azure/iotedge dependency bump ships.
- Not tested end to end on a provisioned device. Coverage comes from unit tests and
  CI.

## Validation status

Regression tests cover replacing a destination symlink without changing its
target, rejecting a symlinked ancestor directory, creating missing directories with
the correct owner and mode, and cleaning up after a failed replacement. The workspace
tests, Clippy with warnings denied, and rustfmt pass in CI on Debian 12, RHEL 8,
RHEL 9, and Ubuntu 22.04, 24.04, and 26.04.
