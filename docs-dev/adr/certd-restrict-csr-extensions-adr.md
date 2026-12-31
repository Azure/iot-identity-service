# ADR: Restrict CSR extensions for locally issued certificates

## Status

Proposed

- Proposed: 2026-12-31.
- Target release: `main` (IoT Edge 1.7).
- Review: in the pull request that adds this ADR.

## Context

`aziot-certd` creates certificates locally in two ways: self-signed or Local CA
issuance configured under `[cert_issuance]`, and requests that name an explicit
issuer, such as IoT Edge workload certificates signed by the Edge CA. In both cases
certd copied every extension from the caller's CSR into the certificate before
signing.

A client allowed to create a certificate ID could therefore request
`BasicConstraints CA:TRUE`, `keyCertSign`, name constraints, certificate policies, or
arbitrary Extended Key Usage. It would receive a certificate that chains to the
issuer, for example an intermediate CA under the Edge CA that can mint further
trusted certificates.

Legitimate callers rely on a small set of extensions:

| Caller | Issuance | Extensions in the CSR |
|---|---|---|
| aziot-edged workload identity and server certificates | Explicit issuer (Edge CA) | SAN, clientAuth or serverAuth EKU |
| aziot-edged Edge CA (quickstart and Local CA), including renewal | Configured `self_signed` or `local_ca`, no explicit issuer, IDs `aziot-edged-ca` and `aziot-edged-ca-temp` | CA BasicConstraints, CA Key Usage |
| aziot-identityd local module identities | Configured local issuance | `CA:FALSE`, digitalSignature, nonRepudiation, keyEncipherment, clientAuth and serverAuth EKU |
| aziot-identityd device identity enrollment and renewal | Configured local issuance or EST | None |
| EST enrollment | Remote EST server | Forwarded unchanged; the EST server applies its own policy |

## Goals & Non-Goals

- Stop locally issued leaf certificates from carrying CA or other privilege-granting
  extensions.
- Preserve Edge CA creation and renewal, identityd local identities, workload
  certificates, and EST.
- Do not change EST: certd forwards the CSR and the remote CA decides.
- Do not change who may write a certificate ID. Authorization stays in the existing
  principal configuration.

## Decision

Before local issuance, certd selects a profile and validates the CSR's requested
extensions against it.

- **Profile selection.** A request with an explicit issuer is always a leaf. A
  request using configured `self_signed` or `local_ca` issuance is a leaf unless its
  certificate ID is listed in the new `cert_issuance.ca_cert_ids` setting. For
  compatibility with existing IoT Edge 1.7 configurations, which do not set
  `ca_cert_ids`, the exact IDs `aziot-edged-ca` and `aziot-edged-ca-temp` also use
  the CA profile, but only when they use configured local issuance. EST requests skip
  local validation.
- **Leaf allowlist.** SubjectAltName; BasicConstraints only as `CA:FALSE` without a
  path length; Key Usage without `keyCertSign` or `cRLSign`; Extended Key Usage
  limited to TLS `serverAuth` and/or `clientAuth`.
- **CA profile.** The same allowlist, plus any BasicConstraints value and Key Usage
  including `keyCertSign` and `cRLSign`.
- **Everything else** is rejected, including NameConstraints, certificate policies,
  policy constraints, key identifiers, and unknown OIDs. A requested extension that
  appears more than once is also rejected. certd always derives its own Subject and
  Authority Key Identifiers.
- **Fail closed.** A violation returns HTTP 400 (`parameter "csr" has an invalid
  value`) instead of silently dropping the extension. A dropped extension would yield
  a certificate whose semantics differ from what the caller asked for, which is hard
  to diagnose. No known caller sends out-of-profile extensions, so rejecting them
  does not break existing flows.
- A CSR without an `extensionRequest` attribute is treated as having no extensions.
  OpenSSL 1.1 reports this case as an error, so certd checks for the attribute
  directly. An attribute that is present but cannot be decoded is rejected.

## Alternatives considered

- **Silently drop disallowed extensions.** Rejected. It hides misuse and produces
  certificates the caller did not request. Fail-closed gives a clear error, and no
  legitimate caller is affected.
- **Ignore CSR extensions and let certd build its own from a profile.** This is
  safer in principle, but certd does not know each caller's SAN or EKU, so it would
  need new API parameters and coordinated changes in aziot-edged and identityd.
  Deferred.
- **Decide the CA profile from the issuance method alone, for example treating every
  `self_signed` certificate as a CA.** Rejected. identityd uses the same methods for
  leaf identities, so this would re-open the vulnerability for those IDs.
- **Require `ca_cert_ids` for the Edge CA.** Rejected for 1.7. Existing IoT Edge
  configuration generators do not emit it, so Edge CA renewal would break after an
  upgrade. The two exact IDs are hard-coded instead, limited to configured local
  issuance.

## Compatibility

- A leaf CSR with out-of-profile extensions now fails with HTTP 400 instead of
  producing a certificate. This affects any custom client that requests CA, policy,
  name-constraint, or non-TLS EKU extensions on a leaf.
- Edge CA creation and renewal (quickstart and Local CA), workload certificates,
  identityd local identities, and device identity enrollment are unchanged.
- EST enrollment is unchanged.
- Custom locally managed CA IDs must be listed in `cert_issuance.ca_cert_ids`.
  `aziotctl config apply` emits an empty list, so the behavior of generated configs
  is unchanged.
- CSR-supplied Subject and Authority Key Identifiers are no longer honored; certd
  always computes them.

## Residual risk

- A principal with write access to `aziot-edged-ca`, `aziot-edged-ca-temp`, or an ID
  in `ca_cert_ids` can still obtain a CA certificate through configured local
  issuance. Restricting this relies on the existing principal configuration.
- Leaf certificates may still carry any SAN and both TLS EKUs. Limiting SAN values
  per caller needs caller-aware policy and is out of scope.
- End-to-end IoT Edge workload issuance and Edge CA creation and renewal against a
  real `aziot-edged` have not been run. This is covered only by unit tests and the
  repository's mock IoT provisioning tests.

## Validation status

Unit tests cover the accepted identityd and workload leaf extensions, rejection of
CA BasicConstraints, `keyCertSign`, `cRLSign`, code-signing EKU, NameConstraints,
certificate policies, Subject Key Identifier, unknown OIDs, and duplicates, CSRs
without extensions, CA profile selection, and `ca_cert_ids` parsing. The CI test
workflow, Clippy with warnings denied, and rustfmt pass on Debian 12, RHEL 8
(OpenSSL 1.1.1), RHEL 9, and Ubuntu 22.04, 24.04, and 26.04.
