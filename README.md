# mtc-https

> **Experimental software for research and interoperability testing only.**
> Do not use this server in production. It implements evolving Internet-Drafts.
> Protocol details may change. Interoperability testing is still in progress.

`mtc-https` is a small HTTPS server for exploring how **Merkle Tree Certificates
(MTCs)** work in TLS 1.3. It serves a single HTML page or a [static site](INSTALL.md#publishing-static-content) that can be updated independently of the executable. Two clients visiting
the same page can receive different representations of the same issued
certificate, depending on the Trust Anchor IDs they advertise during the TLS
handshake.

## One issuance, two certificate representations

Both representations refer to the same entry in the CA's issuance log.
Each includes a Merkle proof that the entry belongs to a particular subtree.
The difference is how the client authenticates that subtree.

- **Standalone.** The client verifies the cosignatures included in the
  certificate to authenticate the subtree. A client that advertises only
  the issuing CA's Trust Anchor ID receives this representation.
- **Landmark-relative.** A client that already trusts the relevant landmark
  subtree can validate a more compact representation without receiving the
  subtree cosignatures during the handshake.

The server prefers the landmark-relative representation when the client
advertises a matching landmark ID or group and both representations are
usable. In this implementation, the handshake fails if the client advertises
no Trust Anchor IDs or none match an available, valid representation.

[Connection traces](INSTALL.md#connection-traces) let you compare the two
representations across fresh connections. They report certificate sizes
separately from the bytes exchanged during the handshake, which include
TLS record headers.

## How the components work together

[Bigfoot CA](https://github.com/BorealCryptosystems/bigfoot-ca) issues the
certificate. [Boreal ACME](https://github.com/BorealCryptosystems/boreal-acme)
manages the order, provides the HTTP-01 challenge response and installs the
issued certificate and TLS private key over a local Unix socket.

`mtc-https` can answer the challenge before it has a certificate. It starts
HTTPS only after validating the certificate against its pinned trust policy
and verifying that the TLS private key matches the certificate. It can then
add the landmark-relative representation without restarting.

The server applies newly authenticated revocation information even when it
rejects a replacement certificate. [Periodic CRL refresh](INSTALL.md#crl-refresh)
is optional and disabled by default. If the current CRL expires, new TLS
handshakes fail until the server validates fresh evidence.

[Boreal Chromium](https://github.com/BorealCryptosystems/boreal-chromium)
is an experimental browser that lets you inspect the Trust Anchor IDs it
advertised, the certificate it received and how it verified that certificate.
The browser maintains its own trust configuration.

## Sharing TCP 443 with ACME and distribution services

An optional SNI router lets the site, ACME service, landmark distribution
service and mirror share one public IP address. It routes each connection
according to the SNI hostname in the TLS ClientHello. Each service terminates
its own TLS connection and remains responsible for authentication and
authorization.

## Protocol references

The server targets Linux/amd64 and uses Bigfoot's `mtctls` library. The
experiment uses these revisions of the IETF Internet-Drafts.

- [Merkle Tree Certificates — draft-ietf-plants-merkle-tree-certs-09](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09)
- [TLS Trust Anchor Identifiers — draft-ietf-tls-trust-anchor-ids-08](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08)

## Documentation

- [Interface contract](INTERFACE_CONTRACT.md) covers certificate selection
  and the local protocol used by Boreal ACME.
- [Threat model](THREAT_MODEL.md) describes trust boundaries and known risks.
- [Installation and operation](INSTALL.md) covers the development build,
  subscriber configuration, optional router and connection traces.

- [Release notes](CHANGELOG.md), [contributing](CONTRIBUTING.md) and
  [private security reports](SECURITY.md).

## License and provenance

`mtc-https` is licensed under the [Apache License, Version 2.0](LICENSE).
[PROVENANCE.tsv](PROVENANCE.tsv) lists the files adapted or copied from
Bigfoot CA with verified source revisions and original SHA-256 hashes.
Distribute [third-party notices](THIRD_PARTY_NOTICES) with the binary.
