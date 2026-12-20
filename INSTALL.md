# Installing and operating mtc-https

> **Experimental software.** Use this guide only for a controlled test
> environment. Read the [threat model](THREAT_MODEL.md) and the
> [interface contract](INTERFACE_CONTRACT.md) before handling credentials.

The server executable is named `mtc-web-server`. For a dedicated HTTPS
listener, follow the subscriber instructions below. If several services
share one address, also read the [SNI router section](#sharing-tcp-443-with-acme-and-distribution-services)
before choosing listener addresses.

## Development build

Use Go 1.27.5 or later on Linux/amd64. The server uses Bigfoot CA's Go workspace,
including its local module replacements. Start in an empty directory with
read access to the server repository. The following commands use a dedicated
Bigfoot CA checkout because `go work edit` changes its `go.work` file.

```sh
git clone https://github.com/BorealCryptosystems/mtc-https.git server
git clone https://github.com/BorealCryptosystems/bigfoot-ca.git bigfoot-ca
git -C bigfoot-ca checkout --detach e6e1a3e6870c484dfe8c4fa56391e8111d297be2
cd server
export GOWORK="$(cd ../bigfoot-ca && pwd)/go.work"
export CGO_ENABLED=0 GOTOOLCHAIN=local
export GOPRIVATE='github.com/BorealCryptosystems/bigfoot-ca/*'
go work edit -use=../server
go test -mod=readonly -count=1 ./...
go vet -mod=readonly ./...
go build -mod=readonly -trimpath -o mtc-web-server ./cmd/mtc-web-server
```

The resulting `mtc-web-server` binary supports both the subscriber and SNI
router modes. The build does not install or start a service.

## Additional checks

The Linux/amd64 tests exercise a local Unix socket, signed MTCs, HTTPS
distribution on loopback and a TLS client that pins the expected certificate
bytes. They install both representations, reopen the stores and check that
revocation blocks selection. The CA and mirror files use independent signing
keys on one local HTTPS origin. These tests require no external CA.

Persistence tests use Linux `O_PATH` directory descriptors to make `fsync`
fail after each rename. They check recovery of the visible files on reopen.
They do not simulate physical power loss or storage hardware behavior.

Run the following in the same workspace as the development build. The race
detector needs a C compiler. CI runs each fuzz target for ten seconds with
two workers. These short runs complement the seed cases in `go test`. Use
longer runs for more coverage. Never add real keys to the seed corpus.

```sh
CGO_ENABLED=1 go test -mod=readonly -count=1 -race ./...
go test -mod=readonly -run='^$' -fuzz='^FuzzReadFrame$' -fuzztime=10s -parallel=2 ./internal/control
go test -mod=readonly -run='^$' -fuzz='^FuzzDecodeRequest$' -fuzztime=10s -parallel=2 ./internal/control
go test -mod=readonly -run='^$' -fuzz='^FuzzParseBundle$' -fuzztime=10s -parallel=2 ./internal/identity
go test -mod=readonly -run='^$' -fuzz='^FuzzKeyPair$' -fuzztime=10s -parallel=2 ./internal/identity
```

## Subscriber process

Run as a dedicated unprivileged Linux UID. Create separate owner-only 0700
directories for the trust configuration, trust anchor, credential state and
credential anchor. Keep the static page and out-of-band trust policy as
owner-only 0600 regular files. The same UID must run the ACME CLI.

All configured paths must be absolute and canonical, with no symlink in any
directory component. Each ancestor must belong to root or the service UID
and prevent replacement by another UID; a root-owned sticky directory such
as `/tmp` is accepted for development. Credential generation holds directory
descriptors across reads, writes, renames and syncs. The Unix socket bind and
Bigfoot trust-state calls still use pathnames; a malicious process sharing
the service UID can replace its own directories between validation and use.
Run no unrelated process under that UID. This residual risk is not admitted
for a public deployment.

Initialize trust once using a policy version, SHA-256 digest and trust-state
identity authenticated through the operator's separate channel:

```text
mtc-web-server bootstrap-trust \
  --trust-config /var/lib/mtc/trust-config/policy.db \
  --trust-anchor /var/lib/mtc/trust-anchor/highwater.db \
  --trust-identity CA-LOG-IDENTITY \
  --policy-file /var/lib/mtc/input/public-policy.json \
  --policy-version VERSION --policy-digest SHA256-LOWERCASE-HEX \
  --max-policy-bytes POLICY-BOUND
```

Then start the server with all network and resource bounds explicit:

```text
mtc-web-server --domain subscriber.example.net \
  --http-listen :80 --https-listen :443 \
  --control-socket /run/mtc-web-server/control.sock --control-timeout 5s \
  --page-file /var/lib/mtc/input/page.html \
  --credential-state /var/lib/mtc/credential-state \
  --credential-anchor /var/lib/mtc/credential-anchor/highwater \
  --trust-config /var/lib/mtc/trust-config/policy.db \
  --trust-anchor /var/lib/mtc/trust-anchor/highwater.db \
  --trust-identity CA-LOG-IDENTITY \
  --max-policy-bytes POLICY-BOUND \
  --max-checkpoint-bytes CHECKPOINT-BOUND \
  --max-landmark-bytes LANDMARK-BOUND \
  --max-active-landmarks LANDMARK-COUNT \
  --max-tile-requests TILE-COUNT \
  --max-entry-bundle-bytes ENTRY-BOUND \
  --distribution-timeout FETCH-TIMEOUT \
  --max-checkpoint-age CHECKPOINT-AGE --max-future-skew CLOCK-SKEW \
  --recovery-timeout RECOVERY-TIMEOUT \
  --recovery-interval RECOVERY-INTERVAL
```

## CRL refresh

By default the server checks the certificate revocation list (CRL) during
live credential verification and recovery. It does not poll. To enable
periodic checks, add `--crl-refresh-interval 5m` to the server command.
The flag accepts a Go duration. Zero disables polling. Positive values
must be at least one second to limit request frequency.

Choose a delay that leaves time for retries before the issuer's
`NextUpdate`. Include the distribution timeout and time spent waiting for
other installations. The first check waits one interval after recovery.
Each subsequent interval starts after the previous attempt finishes.
With a credential in memory, each attempt uses the pinned HTTPS CRL URL
and transport roots under `--distribution-timeout`. No subscriber key or
certificate is sent. Checks do not overlap, reload policy or fetch landmarks.
Shutdown cancels the loop.

A failed fetch never extends validity. Check the service log and local
`status` if refresh fails. New handshakes stop at the earliest of certificate
expiry, policy expiry and CRL `NextUpdate`. A newer authenticated CRL applies
even if the installation that fetched it fails. A revoked certificate or
an advance without usable evidence suspends both representations and makes
`status` unavailable. Existing TLS sessions are not terminated.

After restoring distribution, a successful refresh can resume service if
the credential is still valid. With polling disabled, arrange live
reverification before expiry, for example by a supervised restart while
distribution is available. An exact retry of an active operation does not
fetch a CRL. Replace a revoked certificate with a newer valid issuance.

## Activation and recovery

The process needs the ability to bind ports 80 and 443 when those addresses
are used. The values above are placeholders, not performance or security
defaults; the operator must select bounds from the issued public policy and
the deployment. The public trust policy must be installed out of band and
must identify the CA, mirror, CRL and transport roots. The generic policy's
empty DNS name never disables leaf hostname validation: the server checks its
configured subscriber domain independently. `status` reports `unconfigured`
before installation, and recovery refuses HTTPS after a failed public
reverification. An exact repeated install or relative-attachment request
returns `unavailable` after the locally known credential or landmark expiry,
even when its durable operation ID and payload still match. `status` reports
the persisted generation stage; after landmark expiry, a stored `relative`
generation can still serve standalone if that form remains locally valid.
The durable store also refuses an idempotent commit if its generation file
no longer matches the exact record addressed by the anchor digest; a damaged
version must be investigated rather than acknowledged as a successful write.
An active repeated installation also checks that durable anchor and version
before returning `ok`; `status` describes the currently served in-memory
generation and is not a disk-integrity probe.
If the local clock moves before the certificate's `NotBefore`, new TLS
handshakes and the active `status` response are refused until time is valid
again; the persisted generation is not rewritten.
The control timeout covers socket I/O, waiting for the activation lock
and admission to the durable update. Blocking filesystem calls may finish
later. After the anchor rename, the server completes or reconciles the
update even if the client has timed out. Check status and retry the exact
operation before assuming that an acknowledgement was lost.

After the new generation, anchor and current pointer are durable, the server
removes the superseded generation file. Recovery also checks older files in
`versions/`. A cleanup warning requires inspection of that directory and its
permissions. Do not delete the anchored version. File removal cannot erase
backups, snapshots, hard links or residual storage blocks.

Credential generation and trust anchors require separate
backup domains; restoring all domains coherently to older copies is a
remaining operator risk.
If the HTTPS listener fails unexpectedly or activation becomes uncertain
after a durable commit, the process exits with an error for supervisor
restart and anchored reverification.

The challenge response is served only at the RFC 8555 HTTP-01 path for the
configured Host; there is no public control route. SIGTERM drains the HTTP
listener. At most 64 HTTP-01 connections are accepted concurrently;
header, read, write and idle deadlines also apply. This is a resource bound,
not a measured availability target: a saturated listener may delay a valid
ACME challenge. The process neither serves `/acme` nor validates ACME orders.

## Service supervision

The [systemd unit](packaging/systemd/mtc-web-server.service) is an install
template for a dedicated `mtc` UID on Linux/amd64. Replace its domain,
identity and resource bounds before installation. Install an owner-only
static page at `/etc/mtc-web-server/page.html`. The unit grants only
`CAP_NET_BIND_SERVICE` for ports 80 and 443, creates owner-only runtime and
state directories, and sends connection traces to journald. It is not
installed or enabled by this repository. Start it before requesting a
certificate: HTTP-01 and the local socket work without an HTTPS identity.

## Connection traces

Each closed HTTPS connection emits one JSON trace with a local correlation
ID, UTC open/close time, peer, SNI, selected standalone or relative form,
handshake outcome, negotiated TLS version/suite/group, resumption flag,
handshake duration, socket bytes through the handshake, total socket bytes,
selected leaf DER bytes, total chain DER bytes, and last HTTP request/status.
The decoded SNI field contains the configured name for an accepted SNI or
`<rejected>` for a rejected or absent SNI on a DNS identity. JSON escaping
renders this marker as `\u003crejected\u003e` in raw journald output. The field
is omitted for an IP identity without SNI and when a handshake fails before
the ClientHello callback. The submitted SNI is never copied verbatim into
the trace.

Peer addresses are operational personal data, so journald access and
retention need a deployment policy.

### Comparing handshake sizes

Group traces with `handshakeSuccess` set to `true` by `representation`.
For each connection, add `handshakeBytesRead` and
`handshakeBytesWritten` to get the bidirectional byte count. The server
counts bytes on the TCP socket below the TLS layer and samples both counters
when `Handshake()` returns. The counts include TLS record headers, encrypted
payloads, authentication tags and any bytes the TLS library read ahead.
They exclude TCP and IP headers and TCP retransmissions.

`certificateDERBytes` measures the leaf certificate in DER.
`chainDERBytes` includes the leaf and the rest of the chain. Neither field
measures the exact size of the TLS `Certificate` message. The connection
totals (`totalBytesRead` and `totalBytesWritten`) also include subsequent
traffic, such as the HTTP exchange.

Use a fresh TCP connection for each comparison. Session tickets and HTTP/3
are disabled.

## Sharing TCP 443 with ACME and distribution services

Run a second instance in `sni-router` mode if the subscriber, ACME, LDP
and the mirror share a public IP address. Each needs its own DNS name
and its own TLS endpoint. Point all four names at the public listener.
The router starts before the subscriber has a certificate. It does not
open a trust store or control socket, load keys or terminate TLS.

```sh
mtc-web-server sni-router \
  --listen=0.0.0.0:443 \
  --site=site.example.test,127.0.0.1:9447 \
  --acme=acme.example.test,127.0.0.1:8443 \
  --ldp=ldp.example.test,127.0.0.1:8444 \
  --mirror=mirror.example.test,127.0.0.1:8445 \
  --max-connections=128 --hello-timeout=10s \
  --dial-timeout=3s --connection-timeout=2m
```

Replace the example names and local ports. Run this process with a separate
unprivileged UID and only the privilege needed to bind 443. The subscriber
process described above still owns HTTP-01 on port 80. In that process and
its service unit, replace `--https-listen=:443` with
`--https-listen=127.0.0.1:9447` for this example. Bind all other backends
only to their configured loopback addresses. Configure the public ACME
origin, C2SP prefixes, LDP URI and CRL URL using the external names and
default HTTPS port. Each backend must present a certificate for its own
external name. Direct operation without the subcommand is unchanged.

All flags above are required exactly once. The numeric IPv4 or IPv6 listener
must use port 443. Each route contains one lowercase ASCII DNS name and a
numeric loopback address with an unprivileged port (1024–65535), separated
by a comma. IPv6 addresses use brackets. All names and destinations must
be distinct. Wildcards, trailing dots, scopes and mapped IPv4 addresses
are rejected. There is no DNS lookup or default backend.

The connection budget is 1–256 active TCP sessions across all four hosts.
Pending connections may wait in the kernel backlog while the budget is full.
Go durations must be positive. ClientHello inspection allows at most 30s
and 128 KiB of wire data, including record framing and read-ahead, subject
to Go TLS parsing limits. The local dial timeout is at most 10s. The
absolute session lifetime includes both steps, must be at least their sum
and cannot exceed 1h. Even an active connection closes at its deadline.
The example limits are operator choices, not measured capacity.

Only the visible SNI selects the route. The router forwards the original
TLS bytes, including TAI and any buffered data, without a PROXY header.
Missing or unrecognized SNI, malformed input, timeout and backend failure
close that connection without a router-generated alert or retry. Other
backends remain reachable within the shared budget. The backend sees
the relay as its peer. It must never grant access based on that address.
Enforce HTTP authority, authentication and certificate policy at each
backend. Reserve the configured local ports against other users. The
relay cannot inspect an encrypted inner ClientHello or prevent a client
from requesting a different HTTP authority after TLS is established.
Configuration and listener failures terminate the router with a nonzero
exit status. It writes no per-connection logs. SIGINT or SIGTERM closes
the listener and active relays, including incomplete handshakes.
