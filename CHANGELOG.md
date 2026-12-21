# Changelog

## Unreleased

- Configure the subscriber with `--max-https-connections` from 1 to 256.
  Existing configurations retain 64. The SNI router's shared limit is separate.
- Choose `--site-dir` for a static document tree updated without a build or
  restart. Directory mode requires Linux 5.8+ with `openat` and `statx`
  mount IDs. The original `--page-file` mode remains available.
  No script execution, directory listings or uploads are enabled.
- Build against Bigfoot CA `75ec9b23455688fffd433292f70b2d0675afe067`.
  Correct the IPC v1 reference without changing the wire format.

## Initial experimental implementation

The Linux/amd64 server supports HTTP-01, local credential installation,
standalone and landmark-relative MTC delivery over TLS 1.3, recovery,
optional CRL refresh and an optional four-host SNI router. Production
operation, automatic policy rotation and log migration are unsupported.
See [installation](INSTALL.md) and [residual risks](THREAT_MODEL.md).
