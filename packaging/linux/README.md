# mtc-https system packages

Experimental subscriber for Linux x86-64 with systemd 235 or newer. The
server is a static Go executable. Distribution tools still use the target
system's own libraries. See INSTALL.md for the protocol, limits, SNI mode
and recovery procedures. Do not repeat the manual installation steps.

## Install and activate

Verify the signed SHA256SUMS with the independently approved Boreal public
key, compare the package digest and check the embedded signature before
installation. Use the appropriate local package command.

```sh
sudo apt install ./mtc-https_0.1.0-1_amd64.deb
# or
sudo dnf install ./mtc-https-0.1.0-1.x86_64.rpm
```

Installation creates the locked mtc-https user and four private state
directories in /var/lib/mtc-https. It does not start or enable a listener.
Edit /etc/mtc-https/mtc-https.conf as root. Set DOMAIN to the subscriber
DNS name and TRUST_IDENTITY to the separately authenticated CA/log identity.
Use literal systemd environment values, never secrets or shell commands.
The default HTTP-01 and HTTPS sockets bind to loopback on ports 8080
and 8443. Arrange forwarding from public TCP 80 and 443 or change
HTTP_LISTEN and HTTPS_LISTEN to suitable addresses. The default limit
is 64 concurrent HTTPS connections, configurable from 1 through 256.

For a mutable site set SITE_DIR to a dedicated root-owned directory
such as /srv/mtc-site (0755, public files 0644). Publish using atomic
rename as described in INSTALL.md. The packaged example directory is
replaced on upgrades. Directory mode requires Linux 5.8 or newer and
statx mount IDs. To use a single HTML file instead, clear SITE_DIR and
set PAGE_FILE to an absolute path to a service-owned 0600 file, at most
1 MiB. Restart after changing configuration or a single-page file.

On first installation, obtain the policy, identity, decimal version and
lowercase SHA-256 from authenticated sources. Set TRUST_IDENTITY,
POLICY_VERSION and POLICY_SHA256 in your shell. Use the same identity as
in the configuration. Do not replace existing anchors or bootstrap twice.

```sh
set -eu
sudo install -o mtc-https -g mtc-https -m 0600 public-policy.json /var/lib/mtc-https/trust/bootstrap.json
sudo -u mtc-https /usr/bin/mtc-web-server bootstrap-trust \
  --trust-config /var/lib/mtc-https/trust/policy.db \
  --trust-anchor /var/lib/mtc-https/trust-anchor/highwater.db \
  --trust-identity "${TRUST_IDENTITY:?}" \
  --policy-file /var/lib/mtc-https/trust/bootstrap.json \
  --policy-version "${POLICY_VERSION:?}" --policy-digest "${POLICY_SHA256:?}" \
  --max-policy-bytes 1048576
sudo systemctl enable --now mtc-https.service
sudo systemctl status mtc-https.service
```

Use the separate MTC ACME client under the same Unix UID with independent
client trust state and /run/mtc-https/control.sock. HTTPS needs a valid
credential. Inspect journalctl -u mtc-https.service on failure.

## Upgrade and removal

Back up configuration, site and all state together securely. Use apt or
dnf with the verified replacement. Review local configuration changes
and any .rpmnew or .dpkg-dist file. Restart explicitly with
`sudo systemctl restart mtc-https.service` after upgrades to run new code.
Remove with `sudo apt remove mtc-https` or `sudo dnf remove mtc-https`.
Debian purge also removes the packaged configuration. The service account,
identity record, trust state, credentials and anchors are deliberately
retained even on purge. Investigate a conflicting account, missing identity
record or unsafe directory before retrying. Never reset an anchor to fix
installation. Operator-managed content stays outside the package.

## Build

Use the Go workspace in INSTALL.md. From the project root, with the
verified executable named mtc-web-server, run
`TMPDIR=/absolute/private/tmp bash packaging/linux/build.sh /empty/output "$EXPECTED_SHA256"`.
Use private directories with no spaces and an independently established
digest. Requires Bash, GNU coreutils, binutils, dpkg-deb and rpmbuild.
The two gzip packages target amd64 and x86_64 respectively. The RPM
uses format 4. Building does not sign or publish either archive.
