# MTC web server and ACME client interface

Status: experimental interface. This is a contract for two independently
distributed Linux/amd64 programs. The server does not contain a CA, an ACME
responder or a mirror. The subscriber, ACME authority, distribution service
and independent mirror have distinct DNS names and terminate TLS separately.
No public endpoint or security policy is activated by this
document.

## Normative basis and existing implementation

Read on 16 December 2026: [MTC draft-09](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09),
published 2 December 2026, especially §§6.3–6.4, 7.4, 8.1–8.2, 9.1–9.2;
[Trust Anchor IDs draft-08](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08),
published 2 December 2026, especially §§4–5 and 7;
[RFC 8555](https://www.rfc-editor.org/rfc/rfc8555.html), especially §§7–8.3;
[C2SP mtc-tlog v0.2.0](https://c2sp.org/mtc-tlog@v0.2.0),
[tlog-tiles v1.0.0](https://c2sp.org/tlog-tiles@v1.0.0) and
[tlog-mirror v0.1.0](https://c2sp.org/tlog-mirror@v0.1.0).
These drafts are evolving; the implementation pins exact versions and rejects
unknown formats rather than silently reinterpret them. C2SP mtc-tlog v0.2.0
predates Trust Anchor IDs -08 and cites -06. Its log URL, origin and landmark
publication rules govern distribution; -08 governs TLS extension type 51764,
group matching and `CERTIFICATE PROPERTIES`. Interoperability vectors must
confirm their combination before claiming compatibility; a discrepancy is
reported, not repaired with a private wire extension.

The client and server use Bigfoot CA's MTC certificate, distribution,
trust-state and TLS APIs. They must be built against compatible module
versions. The server can accept an authenticated standalone credential and
attach its landmark-relative representation while serving HTTP-01 separately.
These capabilities do not establish that a public CA has been deployed.

## Optional TCP routing boundary

The [SNI router](README.md#sharing-tcp-443-with-acme-and-distribution-services)
is an independent mode of the same executable. It accepts only TCP port 443
and four fixed local destinations. The untrusted outer SNI (RFC 6066 §3)
selects one destination for the entire connection, including a possible
second ClientHello. The first handshake is inspected with Go TLS and then
relayed, including any read-ahead, exactly once. The router does not issue
TLS messages, negotiate Trust Anchor IDs, authenticate the caller or
interpret HTTP. Backend TLS, authorization and name checks remain mandatory.
A failure after partial delivery has an unknown application outcome. The
router never replays it. This mode neither serves nor forwards HTTP-01.

## External flow and ownership

1. The operator supplies an independently authenticated canonical
   `PublicTrustPolicyV2` JSON, its version and SHA-256 digest through a
   protected configuration channel. The server's owner-only configuration
   and the CLI's configuration pin that digest independently. Each program
   runs an explicit first-boot `bootstrap-trust` action using
   `truststate.Open().Bootstrap(version,digest,policy,validator)` with its own
   two owner-only state files in separate recovery domains. A downloaded
   network policy cannot bootstrap itself. This CA policy has `DNSName:""`
   and `Purpose:serverAuth`; it pins the issuer and distribution, while each
   CLI and server independently calls `leaf.VerifyHostname(requestedDomain)`
   after proof validation. Bigfoot supports an empty `Trust.DNSName`, but a
   generic public policy must be published. The operator also configures the public ACME
   directory `https://acme.example.test/acme/{provisioner}/directory`.
   The provisioner is explicit configuration. ACME HTTPS identity is
   conventional; ACME reachability does not imply public C2SP reachability.
2. The subscriber starts the web process on TCP 80 with no certificate. Its
   only HTTP endpoint is RFC 8555 §8.3
   `/.well-known/acme-challenge/{token}`. The CLI creates an ACME order for
   the subscriber's configured DNS name, sends the key authorization to the
   local control socket, triggers validation, polls with a deadline and removes
   the token. The CA, not this server, validates the HTTP response over port 80.
3. The CLI submits a CSR signed by the subscriber key and obtains standalone.
   Once it passes pinned-policy, signature, CRL, identity and key checks, the
   CLI installs a standalone-only generation so HTTPS can start promptly.
   It then follows the `acme-optional-alternate` link from the *same order*.
   A pending alternative uses HTTP 202 and `Retry-After` (§9.1 of MTC-09).
   A supervised `watch-relative` process runs bounded attempts, releases its
   local state lock between them and respects a bounded `Retry-After`. The
   standalone receipt retains the alternate URL. No hidden manual
   copy or restart is required. Lack of an alternate is reported, not treated
   as invalid standalone issuance.
4. The CLI verifies the relative form against the authenticated CA/mirror
   subtree, same TBS/serial/entry, active landmark and policy. It then
   attaches the relative form to the *same* active emission. The server
   independently revalidates the request, durably installs one new generation,
   switches its in-memory TLS identity and acknowledges it. A failed install
   leaves the previous generation active. Once relative exists, the two
   demonstration handshakes do not involve new issuance or server restart;
   the relative attachment durably changes the credential generation between
   the two connections.
   The landmark number and exclusive expiry come from the CA `/landmarks`
   document over the pinned HTTPS distribution channel. The cosigned
   checkpoint authenticates the subtree hash; it does not cosign those
   listing metadata. Both are required for admission.
5. A client announcing only `caID` in `trust_anchors` receives standalone.
   After it authenticates and persists the relevant landmark, a *new TCP
   connection with a full TLS 1.3 handshake* announces
   `caID.1.N.L` or applicable `caID.2.N.Llatest` with `Llatest >= L` and
   receives landmark-relative.
   Merely possessing a landmark does not cause selection. The server favors
   the relative form when both match, as MTC-09 §8.2 recommends. The browser
   owns its validation and automatic trust synchronization; this repository
   supplies no Chromium implementation.

## Local control protocol, version 1

The server alone creates a Unix stream socket at a configured absolute path
under a 0700 runtime directory. The socket is 0600. The CLI runs as the same
dedicated service UID. On each connection the server checks Linux `SO_PEERCRED`
against that UID; a pathname or file mode alone is insufficient. There is no
TCP control port and no HTTP administration route. Each direction carries one four-byte unsigned
big-endian length (1–3,145,728 payload bytes) and one UTF-8 JSON object.
The client must write the complete request, call `CloseWrite()` (Linux
`shutdown(SHUT_WR)`) and only then read the framed reply. Keep the read
half open. The server waits for EOF to reject trailing bytes. It handles
at most eight connections at once. Excess clients, a failed peer check,
invalid framing, trailing bytes or missing EOF can receive a close without
a response. The initial deadline is five seconds including EOF, independent
of `--control-timeout`. After decoding a valid request, a fresh control
deadline covers operation admission and reply I/O.

Keys are case sensitive. Every request has the JSON number `version` equal
to 1, a string `operationID` encoding 16 random bytes and a string
`operation` from the table. Other fields are strings. Send only the listed
fields, with no duplicates. All base64url strings use canonical unpadded
encoding. All digests, including generation IDs, are 64 lowercase SHA-256
hex digits. Serial numbers are positive decimal strings with no leading
zero, never JSON numbers. TBS hashes cover the DER TBSCertificate.
Landmark IDs encode binary Trust Anchor IDs as base64url.

| `operation` | Additional request keys | Successful response fields beyond the envelope |
| --- | --- | --- |
| `putChallenge` | `domain`, `token`, `thumbprint`, `authorization`, `expires` | None |
| `deleteChallenge` | `domain`, `token` | None, deletion is idempotent |
| `installStandalone` | `privateKey`, `standalone`, `policyDigest`, `expectedSerial`, `expectedTBSDigest` | Active generation |
| `attachRelative` | `relative`, `expectedGeneration`, `expectedSerial`, `expectedTBSDigest`, `expectedLandmarkID` | Active generation including `landmarkID` |
| `status` | None | Active generation when available |

The reply envelope contains `version` (1), `operationID` and `code`.
A malformed JSON request or unknown, duplicate or inappropriate field can
return `invalid` with an empty operation ID. Otherwise match the echoed ID.
Codes are `ok`, `invalid` (including invalid challenge data or capacity),
`rejected` (credential refusal), `unconfigured` (no generation) and
`unavailable` (including recovery or uncertain completion). An active
generation contains `generation`, `serial`, `tbsDigest`, `activatedAt`
(UTC RFC 3339), `stage` (`standalone` or `relative`) and, only for the
relative stage, `landmarkID`. Activation time can change after recovery.
Neither challenge reply echoes the token or expiry.

`privateKey`, `standalone` and `relative` encode PEM bytes as base64url,
limited after decoding to 64 KiB for the key and 1 MiB per bundle. Never log
these frames. A token is base64url of at least 16 bytes and at most 128
encoded characters. The SHA-256 JWK `thumbprint` encodes 32 bytes.
`authorization` is the exact token, a dot and the thumbprint (≤1,024 bytes).
Send `expires` in RFC 3339 UTC, strictly in the future and at most ten
minutes ahead. Up to 16 tokens for the configured domain reside in memory.
After restart republish pending challenges before notifying ACME. After
an ambiguous credential operation, check `status` or retry the identical
request with its original ID. A timeout cannot establish success or failure.

`installStandalone` requires a pinned policy digest equal to the server's
independently bootstrapped state; proof, signature, CRL, DNS, EKU, key and
freshness verification must pass. `attachRelative` requires the active
standalone generation and matching serial, TBS, subject key, DNS and log entry;
it fetches and verifies CA and independent mirror views, Merkle consistency
and the active landmark. The caller-supplied digest is only an assertion to
compare, never an authority to set trust. The server maintains its own policy
and antirollback state files. Landmark acquisition uses
`PublicDistributionClient.FetchTrustedSubtree`; it advances this state only
after complete verification. The executable exposes subscriber mode,
`bootstrap-trust` for initial trust and `sni-router`. The Bigfoot library
provides `truststate.Store.ApplyAuthenticated`. This executable has no
rotation or log-migration command and no IPC policy update. Bootstrap is
not a rotation procedure. Do not remove anchors to force a migration.
Losing either or both state files blocks trust use
pending authenticated recovery; a fresh empty pair is never silently treated
as a new trust domain. The documented backup procedure restores both files
and a separately retained high-water digest; restoration of all domains to an
older coherent state remains a disclosed deployment risk.

Installation and periodic CRL checks share a cancellable lock.
The server checks the IPC deadline after acquiring it and before committing
the anchor. Expiry before the anchor rename cancels admission. Once the
rename succeeds, publication or reconciliation continues regardless of
client cancellation. Socket timeouts do not determine the durable result.

Under an owner-only state directory the server
writes candidate files with 0600, fsyncs files and directory, and renames the
complete candidate to a content-addressed generation. An independent
credential anchor in a separate owner-only file and backup domain records a
monotonically increasing `(log number,index,stage)`
where `stage` is standalone or relative. A new emission must advance the log
index; for the same emission only standalone → relative is allowed. Changing
log number requires an explicit, authenticated policy migration. The server
first durably advances the anchor with the candidate digest and operation ID,
then atomically replaces `current`, fsyncs the parent, swaps the immutable
in-memory TLS configuration and acknowledges. On restart an anchor ahead of
`current` causes recovery of the exact complete generation by digest; a
missing candidate blocks HTTPS. A `current` behind its anchor is never served.
Only after durable publication may the store retire the prior version.
Recovery checks older content-addressed records against the active anchor
before removing them. Cleanup failures are logged separately and do not
reverse an acknowledged commit.
The last operation ID and request digest are retained in the anchor until
superseded. While healthy, an exact retry returns the active result. A changed
payload with the same ID or an older emission returns `rejected`; a certain
pre-commit refusal preserves the anchored generation and HTTP-01. The
generation remains eligible for TLS only while current trust permits it.
`rejected` also covers unverified credentials and does not, by itself, prove
that an earlier attempt with the same ID made no durable commit. Disk or
activation uncertainty and listener unavailability return `unavailable`.
During restart reverification or after local credential expiry, `status`
reports the stable code `unavailable`. While closed, `attachRelative` returns
`unavailable`. An exact `installStandalone` retry for the anchored operation
may complete reverification and then receive a truthful active ACK. If live
verification still fails, it receives `unavailable`; a changed payload with
the same ID receives `rejected`. If the anchored record was read intact but
is inadmissible, a newly verified standalone emission may replace it only at
a strictly greater log index under the same log identity. A damaged or
unreadable anchor permits no replacement through IPC. The CLI retains an
unacknowledged intent after any non-`ok` response or ambiguous failure and
retries the same operation ID; no error code alone establishes absence of an
earlier durable commit.
An ambiguous earlier install is resolved by a healthy `status`, a successful
exact retry, or a newer verified emission. No closed state reports a falsely
activated generation.
If both the pointer and independent anchor are restored together to an old
coherent state, operator backup controls must detect it; the software does
not claim impossible local rollback protection.

The CLI stores its ACME account key and subject key in separate 0600 files.
It keeps the active subject key and previous standalone PEM in its protected
state after installation, so renewal/rekey never depends on reading server
state or exporting a key over IPC. The server has its own active copy. The
CLI does not delete either prior copy before a replacement is acknowledged.
Renewal must reuse the key; rekey creates a new one. Bigfoot's experimental
`mtcLifecycle` operation, not RFC 8555 or MTC-09, requires a JWS proof signed
by the old key and tied to the prior issuance, new CSR and operation; the CLI
uses the existing Bigfoot ACME client method and refuses a request when the
required old key or proof is unavailable; the operator must recover the
protected old key or create a new authorized order. The durable order receipt stores
the alternative URL and stage, not key material. A supervised systemd
watcher resumes pending relative fetches and logs distinct failures. The
current CLI has `renew` and `rekey` commands that bind the proof to the
previous verified standalone certificate, active subject key, new CSR and
durable order. They have not yet passed real CA/mirror qualification.
The CLI `export-trust` command is a diagnostic comparison of its verified
CA/landmark IDs and expiry, not a browser trust bootstrap or a transfer of
the authenticated subtree. Chromium must independently authenticate the
subtree before updating its persisted trust and ClientHello IDs.

## Public static content

Choose exactly one startup option. `--page-file` loads one private HTML file
(up to 1 MiB) and serves only `/`. `--site-dir` pins a dedicated absolute
directory and serves GET and HEAD for arbitrary static files. A trailing
slash selects `index.html`. File types follow Go's extension lookup and
the host MIME database. Unknown types download as `application/octet-stream`.
The server never interprets templates or runs CGI. The browser policy allows
same-origin stylesheets, fonts, images and media. Scripts, inline styles,
forms and embedding remain blocked. A MIME type describes the response,
independently of what the browser may execute.

A wrong authority returns 421, disallowed methods on resources return 405,
missing or unsafe paths return 404. Single byte ranges can return 206 or
416. Files are opened beneath the pinned directory on every request.
See [publication and isolation](INSTALL.md#publishing-static-content).
HTTP-01, the IPC socket and trust state have no routes in the document tree.

## TLS, logging and operation

`--max-https-connections` accepts 1–256, default 64. Each accepted TCP
connection occupies a slot until close, including TLS negotiation and idle
keep-alive. The kernel may queue additional connections. HTTP-01 has a
separate cap of 64. The SNI router has a distinct shared budget.
The subscriber requires a lowercase ASCII DNS name of 3–253 bytes with
at least two labels of 1–63 bytes, alphanumeric ends and only letters,
digits and interior hyphens. No trailing dot or IP literal is accepted.
The IP comparison rules below concern the internal HTTPS component only.

The HTTPS listener starts only after a valid generation is active, on an
explicit TCP address. TLS 1.3 only, HTTP/1.1, no QUIC/HTTP/3 and session
tickets disabled for the demonstration. The server does not silently send a
certificate for an unannounced anchor. SNI, HTTP Host and the certificate DNS
name must agree. HTTP Host must match the configured ASCII DNS name or IP
address. A DNS name or IPv4 address can carry an optional numeric port from
1 to 65535; an IPv6 literal must be bracketed and can carry such a port.
Unbracketed IPv6, bracketed DNS and ambiguous ports are rejected. IP literals
are compared as parsed addresses, so equivalent IPv6 spellings
match. Certificate validity, CRL `NextUpdate`, pinned policy expiry and the
selected landmark's active interval are checked from locally retained
pinned-channel listing metadata and authenticated subtree evidence at
selection time. No outbound fetch is made in a TLS handshake.
Installation refuses a serving cutoff beyond the leaf's `notAfter` or a
relative path whose authenticated landmark expires before that time.
The CLI's relative watcher fetches current public trust evidence while a
relative upgrade is pending and reports a failed attempt; after attachment
it checks server status without continuous network refresh.

The server verifies public proof and CRL evidence on installation and restart.
Optional `--crl-refresh-interval` checks only the pinned CRL and defaults
to zero (off). The server rechecks the active signed issuance independently
of candidate acceptance. Both representations share the CRL cutoff. A CRL
change cannot extend the certificate, policy or landmark lifetime. During
updates, TLS selection also checks the durable CRL number, digest and
policy binding. A superseded configuration cannot authorize a delayed
ClientHello. If an advance is durable but verification cannot finish,
new handshakes and successful installation retries are blocked until live
reverification or replacement. An outage without an advance leaves the
previous cutoff in force. On restart, if a required fetch or verification fails, HTTPS stays closed and HTTP-01
remains available. A standalone generation needs the current CA CRL;
a relative generation also needs the CA/mirror subtree and landmark data.
Each recovery attempt has a bounded deadline; supervised attempts continue
at a configured interval. A failed relative reverification does not silently
downgrade the persisted generation to standalone. T3 and T11 expect refusal
when crash and outage coincide. Client-side revocation validation remains
necessary for every connection under MTC-09 §7.5. While the process runs,
if relative is no longer admissible, a group ID can select standalone because
MTC-09 §8.2.1 includes `caID` in that group; an individual landmark ID
cannot. An expired standalone causes the handshake to fail. On restart, an
expired landmark makes a persisted relative generation fail reverification,
so HTTPS remains closed until a newer verified emission is installed;
restart does not rewrite that generation as standalone. HTTP port 80 and
HTTPS port 443 are separate listeners in one process. The server serves a
configured static HTML page at `/`. An unexpected HTTPS listener termination
or uncertain post-commit activation terminates the process with an error so
the service supervisor can restart and reverify the anchored generation.

The server uses Bigfoot `crypto/mtctls`, not standard `crypto/tls`, for MTC
handshakes. In addition to selection by ClientHello IDs, draft-08 §5.6
requires its available individual IDs in EncryptedExtensions when a candidate
path exists, and §5.5 requires the empty `trust_anchors` marker in the first
CertificateEntry when the selected path matched. An expired landmark-relative
path is excluded from the available IDs for new handshakes; standalone remains
advertised while it is valid. Group membership follows
draft-08 §5.3.1 range containment: `caID.2.N.Llatest` matches a relative
certificate at `L` when `Llatest >= L`, not only when equal. A same-CA group
from another log or with a smaller latest landmark does not match relative
but still contains `caID`, so it selects standalone. A foreign CA ID with no
compatible path fails without changing the installed generation.

One structured connection record contains UTC start/end, local connection
ID, remote address, configured SNI identity or decoded `<rejected>` for a
rejected or absent SNI on a DNS identity, selected representation on a
successful handshake, handshake outcome, TLS version/cipher/group if exposed
by the TLS stack. Raw JSON escapes the marker as `\u003crejected\u003e`;
the SNI field is omitted for an IP identity without SNI or if the handshake
fails before the ClientHello callback. Other record fields include
socket bytes through handshake, DER leaf and chain sizes separately,
request method and path category without query/body, HTTP status, close
class and duration. The exact TLS `Certificate` message size remains a
Bigfoot `mtctls` instrumentation dependency; no socket-byte estimate is
presented as that size. Logs go to journald;
address retention and access are deployment settings. A systemd unit runs
one unprivileged UID with `CAP_NET_BIND_SERVICE` for 80/443, owner-only state
and runtime directories, bounded connections, input sizes and timeouts, and
graceful SIGTERM handling. No secret appears in process arguments or logs.

## Choice and dependencies

The shared webroot alternative would let the CLI write token files, but it
introduces a second path validation and ownership protocol and does not solve
credential activation. A signal plus `current` symlink has no authenticated
ack and difficult partial failure semantics. A single bounded, peer-checked
Unix socket handles both challenge publication and installation, while the
server owns every credential write. It does require both programs to run
under the same restricted UID in this version; compromise of that UID can
replace the active key. A distinct UID protocol needs an explicit policy and
is outside this contract.

The [build instructions](INSTALL.md#development-build) and CI pin the
available Bigfoot CA revision `75ec9b23455688fffd433292f70b2d0675afe067`.
Use its workspace and replacements. Provision the CA, mirror, policy and
alternate endpoint separately. For example, `site.example.test/` is the
subscriber, while `acme.example.test/acme/{provisioner}/directory` belongs
to the ACME service. Routing selects a TLS backend by SNI, never by URL.
Automatic Chromium trust synchronization, global build trust roots and
ClientHello construction belong to the separate browser work. They must be
qualified together before the end-to-end public demonstration is claimed.

## Acceptance evidence

The Linux campaign must show HTTP-01 with the real CA, both forms from one
order, CA and independent mirror verification, atomic install and restart
recovery, negative trust and IPC cases, renewal/rekey, and two distinct TCP
handshakes with observed ClientHello IDs and transmitted forms. It must
report commands, component revisions, source hashes and results. Tests with
synthetic local certificates can check parsing and state transitions, but no
fake CA or fake mirror establishes application interoperability.
