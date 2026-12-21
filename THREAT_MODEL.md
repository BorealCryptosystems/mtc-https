# MTC subscriber server and ACME client threat model — revision 13

Status: experimental implementation, 21 December 2026. Applies to both independently
distributed Linux/amd64 components described in `INTERFACE_CONTRACT.md`.
Method: OWASP threat modeling (assets, entry points, trust boundaries,
controls and verification), with STRIDE applied to each data flow. Likelihood
and impact are qualitative for this experimental public service; they are not
accepted residual risk ratings. The model must be updated with implementation
and independently reviewed before deployment.

## Assets, actors and boundaries

Assets: ACME account key, subscriber subject key, authenticated public MTC
policy and antirollback high-water marks, CA and mirror checkpoint history,
accepted landmark subtree, canonical issuance identity, HTTP-01 token,
installed credential generation and connection evidence. Browser trust state
is a separate asset outside these repositories.

Actors: subscriber operator, CLI process, server process and its dedicated
Linux UID, Bigfoot CA, independent mirror, unauthenticated Internet client,
ACME validator, network intermediary and local process with or without the
server UID. An attacker may control Internet requests and public distribution
responses, replay stale signed material, race local files or IPC, interrupt
processes, and supply malformed ACME or C2SP data. The attacker is not assumed
to forge the configured CA/mirror signatures or gain root; compromise of the
shared service UID is treated as a material residual exposure, not silently
excluded.

Flows and boundaries:

| Flow | Boundary | Required invariant |
| --- | --- | --- |
| CLI ↔ ACME over HTTPS | Internet to account authority | Directory and linked URLs are constrained; JWS binds account/order; challenge and CSR relate to the authorized DNS name. |
| CA → subscriber HTTP-01 | Internet to unauthenticated port 80 | Only an active exact token is returned at the RFC 8555 path; Host and method are checked. |
| CLI/server → CA and mirror C2SP | Untrusted distribution to local trust | Policy is pinned; both views, signatures, consistency, freshness and revocation are checked before state promotion. |
| CLI → server Unix socket | Local caller to credential authority | Same UID peer credentials, bounded protocol, idempotent operation, no public administration route. |
| Server → disk and TLS memory | Untrusted files/restart to active identity | One verified generation, atomic durable pointer, no mixed key/cert, no serving unverified state. |
| Browser → server TLS | Remote ClientHello to certificate selector | SNI and Trust Anchor IDs select only a compatible form; no implicit trust or silent fallback. |
| Server → journald | Sensitive runtime to operator evidence | No private key, proof body, authorization or query string; errors remain diagnosable. |

Assumptions to verify in qualification: the public CA and independent mirror
are distinct real services; the subscriber controls DNS and TCP 80/443; the
initial policy and state anchor arrive over a separately authenticated
operator channel; Linux filesystem `rename`/`fsync` and peer credentials have
the expected semantics; Bigfoot exposes a fixed consumable module revision.
No HSM, browser implementation, public front end deployment or CA/mirror
qualification is claimed by these two components. Their absence blocks the
corresponding end-to-end evidence, not local source development.

The CLI persists an ES256 account key and a separate ML-DSA-87 subject key.
An owner-only configuration file fixes the HTTPS ACME directory, public
trust state, CA TLS root and all resource bounds. Account creation requires
an explicit terms agreement setting. A supervised relative watcher releases
its local state lock between attempts; an uncertain installation replays a
durable operation ID. Its retry diagnostics classify errors without echoing
untrusted CA responses. Server connection logs include peer addresses,
classify SNI as the configured name or a rejection marker without raw rejected
input, and reduce non-root HTTP paths to a category; deployment retention and
access controls remain an operator decision.

## Public routing and page publication

The optional router accepts hostile TCP traffic and relays the original TLS
stream to one of four local TLS services (site, ACME, LDP, mirror). The local
ports and the relay UID must be protected independently of the subscriber.
There is no PROXY header. Backend peer addresses identify the relay, so they
cannot authorize a user, support per-client quotas or attribute a request.
ECH can hide the inner name. Only visible outer SNI selects the backend.
Each service must authenticate its own TLS identity and check HTTP authority.

A trusted operator publishes arbitrary public assets under a separate web
root. The subscriber opens that directory once and resolves request paths
relative to one verified directory descriptor at a time. Each child must
be on the root mount and belong to root or the service UID without group or
other write access. Symlinks and parent traversal are forbidden. The trusted
publisher must not move an opened public subtree into private storage and
repopulate it while requests run. A publisher controls the material visitors receive,
including any active content allowed by the browser policy. Keep private
state outside this tree. A compromised service UID remains a separate risk.
Publish by atomic file replacement. Separate requests can span versions.

## STRIDE scenarios and traceability

`H`/`M`/`L` are preliminary likelihood and impact. Test IDs identify required
negative or interruption cases. Unit tests cover some of T3–T9. Verifying CA,
mirror and browser behavior requires separate integration tests.

| ID / STRIDE | Scenario and likelihood × impact | Control and invariant | Required evidence |
| --- | --- | --- | --- |
| S1 Spoofing | Attacker returns a C2SP view from another CA or mirror; M×H. | Pin CA ID, keys, origins and mirror policy out of band; verify both signatures and exact log identity. | T1 wrong CA/mirror key and origin rejected; real two-view integration. |
| S2 Tampering | Checkpoint, tile, entry or landmark differs or is incomplete; H×H. | Verify Merkle root, inclusion and consistency; enforce bounds; no partial promotion. | T2 corrupt/absent tile, entry, signature and mismatch, previous state unchanged. |
| S3 Repudiation | CLI times out after install commit and repeats, or server loses ack; M×M. | CLI persists a typed install intent and operation ID before IPC; server generation anchor persists operation ID and digest before `current`; `status` and idempotent retry. A certain pre-commit refusal leaves recovery active; a coherent but inadmissible anchor can be superseded only by a newer verified emission. | T3 cut before/after durable intent, anchor and pointer rename and after memory swap; one active generation. In the crash/outage case, T11 additionally requires closed HTTPS and `unavailable` status until reverification or verified replacement. |
| S4 Information disclosure | Logs leak private key, ACME authorization, full proof or sensitive query; M×H. | Structured allowlisted fields, path categories and no bodies; private state 0700/0600. | T4 scan logs and file modes under success and failures. |
| S5 Denial of service | Oversized JSON, PEM, token set, slow HTTP or many connections consume resources; H×M. | Frame, field, count, concurrency and deadline bounds; HTTP timeouts; the public HTTP-01 listener is limited to 64 accepted connections, HTTPS separately accepts 1–256 (default 64), including TLS negotiation and idle connections. This count is not a measured public capacity target. | T5 bounds ±1, slow/read cancellation, connection at cap remains pending until one slot closes, no exhaustion claim from one local trial. |
| S6 Elevation of privilege | Other local UID connects or swaps a checked parent directory before socket, trust-state or credential file operations; M×H. | 0600 socket and SO_PEERCRED. Reject noncanonical paths and symlink components; require protected ancestors and owner-only final directories. Credential generation uses pinned directory descriptors for reads, writes, rename and sync. The path-based Unix bind and Bigfoot trust-state interface still depend on parent stability; a process with the service UID can replace its own directories and remains a residual threat. | T6 foreign UID denied; symlink, writable ancestor and traversal rejected; race a parent swap during generation commit and recovery, confirming writes stay on pinned directories. Local tests cover permissions, traversal through unsafe ancestors and symlinks. Cross-UID and concurrent parent swaps remain unqualified. |
| S7 Spoofing | Wrong Host/token obtains or replaces HTTP-01 response; H×M. | Exact Host/path/method/token and expiry; authorization derived from correct account key. | T7 wrong Host, token, path, method, expired token, restart loss. |
| S8 Tampering | One MTC representation or key belongs to another issuance or a generic CA policy is mistaken for name authorization; M×H. | Verify same TBS/serial/entry and key, DNS/EKU with `VerifyHostname(requestedDomain)` in both programs, policy and public proof before install and relative attachment. | T8 swap key, chain, serial, TBS, landmark ID, requested DNS and stale CRL; old active retained only under current revocation evidence. |
| S9 Tampering/rollback | Signed but old checkpoint or previous generation is replayed; M×H. | Separate trust-state high water and credential anchor `(log,index,stage,digest)`; reject `current` behind anchor and older emission. | T9 old checkpoint/landmark, state rollback and restored old current pointer rejected; coherent restoration limit documented. |
| S10 Spoofing | Client announces CA ID only yet server sends relative, or group ID from another log; M×H. | Individual ID equality or group range containment from draft-08; relative only when corresponding active landmark matches; TLS extension markers verified. | T10 real full TLS ClientHello individual/group at equal and newer landmark/CA-only/foreign ID; EncryptedExtensions and CertificateEntry observed. |
| S11 Denial of service | C2SP/ACME unavailable during issuance, refresh or restart; H×M. | Bound each retry attempt and context; refuse unverified install. A running server preserves its verified generation within local expiry; a restarting server closes HTTPS until it can reverify the anchored generation or replace an intact but inadmissible record with a newer verified emission. Client revalidates revocation. | T11 outage/202 without valid Retry-After; combined crash/outage keeps HTTP-01 but no HTTPS; no false installed status; expiry fails closed. |
| S12 Tampering | Same shared UID malicious code issues IPC install or reads keys; L×H. | Dedicated UID, no unrelated process under it, peer check and protected state. | T12 deployment unit inspection; residual shared-UID risk for operator decision. |
| S13 Repudiation | TLS resumption or HTTP/3 hides second certificate, misleading evidence; M×M. | Disable tickets and QUIC; new TCP 4-tuple; log full handshakes and actual sent form. | T13 packet/trace and logs for two distinct full handshakes. |
| S14 Information disclosure | Trust Anchor ID list fingerprints browser trust state; M×M. | Browser owns disclosure policy; server does not log full ID vector. | T14 log review; browser qualification records policy separately. |
| S15 Tampering/rollback | A stale or forged CA `/landmarks` listing changes number, interval or expiry without changing the checkpoint; M×M. | Pin the CA HTTPS origin, parse and bound the listing, require an unexpired active interval covering the entry, and authenticate the subtree hash against the fresh CA/mirror cosigned checkpoint. The listing itself is not cosigned: a compromised pinned CA origin can alter admissible metadata without breaking that hash, and a still-active older listing need not be rejected solely for age. The relying party validates independently. | T15 reject expired, malformed or out-of-window listings and mismatched subtree; inspect behavior for a still-active older listing and an extended expiry without claiming cryptographic detection of a compromised CA origin. |
| S16 Repudiation/availability | A duplicate install or relative attachment receives an `ok` ACK after the credential or landmark's locally known validity ended, while TLS no longer serves that form; M×M. | An idempotent retry first checks the original operation ID and payload digest, then refuses an active ACK when its credential or requested relative form cannot currently be served. The durable record remains intact for diagnosis. | T16 exact retry at the validity boundary returns `unavailable`; a mismatched payload remains rejected; `status` and the handshake agree on certificate/policy/CRL expiry. The stored `relative` stage is historical after landmark expiry, while standalone may still be selected. Local tests cover exact retries over IPC, changed payloads, expired standalone admission and policy expiry. Simultaneous cutoff of relative selection, status and retry at a real landmark boundary remains unqualified. |
| S17 Tampering/repudiation | A version file becomes corrupt or is replaced after its anchor is written; an idempotent `Commit` or the in-memory active retry can return a false durable success without validating those bytes; M×H. | Compare the bounded version-file bytes to the exact serialized generation in `Commit`, and reconcile the anchor/version digest before an active retry ACK. Refuse mismatch without changing the active identity. These checks detect corruption in their branches but do not defeat an attacker who controls the service UID and all files. | T17 same operation ID and digest with corrupted version file must refuse through both store and IPC; intact exact retry remains idempotent. Local tests cover corruption on store commit and on active IPC retry, plus intact retry and restart. Whole-state adversarial restoration is outside those tests. |
| S18 Tampering / denial of service | An invalid candidate advances the CRL or a client delays its ClientHello across an update. A distribution outage can hide a newer revocation. M×H. | Bind both forms to the durable policy and exact CRL. During updates check that binding at selection. Suspend on newer unusable evidence. Only an authenticated CRL can extend service within certificate and policy limits. Optional polling uses the pinned HTTPS CRL endpoint only. | T18 Signed CRL rotation, revoked and valid active leaf, failed candidate, pending hello, partial state, expiry and outage. |
| S19 Information disclosure / rollback | A disk reader recovers obsolete keys. A crash interrupts pointer publication or cleanup. M×H. | Prune only checked files inside the held versions directory after durable publication or verified recovery. Preserve the anchored generation. Unlinking cannot erase backups, hard links or storage remnants. | T19 Rekey, interrupted publication, malformed files, links, anchored retry and rollback refusals. |
| S20 Denial of service / repudiation | An IPC caller waits past its deadline and changes a generation after a timeout. M×H. | Cancel queued work and check expiry before durable writes. Reconcile transactions already started. A client timeout leaves the outcome unknown. | T20 Cancelled waiters and precommit refusal, interrupted pointer repair and exact retry. |
| S21 Spoofing, tampering, elevation | Forged SNI, ECH, mismatched Host or a substituted loopback service redirects authority, H×H. | Fixed distinct routes, no fallback or replay, backend certificate and authority checks, protected ports. | T21 four-route TLS byte preservation, unknown SNI, backend failure and wrong Host tests. Inner ECH and other backends' HTTP enforcement require separate qualification. |
| S22 Denial, repudiation, disclosure | A slow peer monopolizes shared slots or obscures attribution, H×H. | Shared 1–256 sessions, bounded hello, dial and lifetime. No client-IP authorization or per-connection router log. | T22 router inspection, shutdown and connection-bound tests. No service isolation or public load guarantee. |
| S23 Tampering, disclosure, denial | Traversal, substituted links, special files, unexpected types or resource exhaustion expose private bytes or disrupt requests, M×H. | Dedicated root, descriptor-relative resolution without mounts or links, regular single-link files, no directory listings or hidden components, no sniffing, same-origin resources, bounded streaming and deadlines. | T23 protected ancestors and mount identity, systemd confinement, MIME, GET/HEAD, range, substitution, malformed paths, publication during TLS service and replacement between open and stat. One confined retry on an unlinked file rechecks all invariants. Local filesystem latency and publisher integrity remain deployment assumptions. |

Controls are owned by the receiving trust boundary. HTTPS transport alone
does not authenticate log contents. A valid client certificate or possession
of a challenge token does not authorize an installation. No unsigned or
unknown-version trust format is accepted. The old credential may continue
serving only while its own validity, policy and authenticated CRL allow it.
During a possible advance, selection reads local trust state and can incur
disk latency. Existing connections and selections already completed cannot
be recalled. Polling reduces the observation delay but cannot guarantee
immediate revocation detection. A distribution outage can still interrupt
service at expiry. A crash can leave temporary or unanchored files. Recovery
retains unknown files and future emissions for operator inspection.

## Security review and residual decisions

Before implementation review, inspect every new source file for secret
defaults, hostile delimiters, path confinement, sensitive buffer lifetime,
cryptographic binding and error oracles. Fuzz or bounded corpus tests must
cover frame/JSON/PEM/token parsing and state transitions; the corpus and
duration are recorded. Real CA/mirror integration is required for trust
claims. A synthetic fixture is only a unit test of local parsing.

This model grants no approval for public exposure or production. A controlled
public experiment needs a deployment-specific decision by its operator.
Production remains unsupported. Decisions include acceptance of
the shared service UID exposure, path-based Unix bind and trust-state races
under that UID, and coherent whole-state rollback exposure;
selection of the protected initial policy delivery and backup channel; IP log
retention/access; measured load limits and public
availability targets; approval of network exposure. These do not prevent
writing or locally testing the proposed components. No residual risk is
accepted by this document.

## Distribution packages and local activation

The build operator transfers the verified static executable, documentation
and recipes to a private staging directory. The signer authenticates the
inventory and both final archives. An administrator verifies them before
letting the package manager execute privileged scripts. The signing host,
its administrator, the target OS and root-controlled system paths must be
trusted. Local service processes and uploaded site content are untrusted.

| STRIDE scenario | Likelihood / impact | Control and verification |
| --- | --- | --- |
| Spoofed publisher, altered build or repudiated archive | possible / critical | Compare independently pinned input hashes, inspect ELF and both extracted payloads, check origin and RPM signatures plus the exact two-file signed manifest against the approved fingerprint. Reject missing, extra or changed files. |
| Privilege gain via account collision or substituted state path | possible / critical | Dedicated locked account, root-owned identity record and parent, refuse mismatched identities, links and unsafe directory modes. Exercise collision and substitution on install. |
| Disclosure through public defaults or a writable web root | possible / high | Ship only public example content, no keys or trust defaults. Test modes, empty identity and loopback listeners. Activation requires operator bootstrap. |
| Service loss, credential deletion or rollback during package changes | possible / high | Preserve local configuration, identity and state. Check reinstall and removal in isolation. Operators coordinate restarts and keep protected backups of both stores and anchors. |

Package signatures alone do not prevent installation of an older authentic
release. Verify the intended version separately. A compromised build or
signing host can defeat these checks. Testing packages does not approve
deployment or establish compatibility with every kernel or distribution.
