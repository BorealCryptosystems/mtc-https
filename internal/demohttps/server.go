// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// Package demohttps serves one static page over TLS with MTC certificates.
// Relying parties must validate MTC proofs under their own trust policies.
package demohttps

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	mtctls "github.com/BorealCryptosystems/bigfoot-ca/crypto/mtctls"
	"golang.org/x/net/netutil"
)

const maxPageBytes = 1 << 20

const rejectedSNI = "<rejected>"

// HandshakeMetric is one connection trace emitted when the socket closes.
// Handshake byte counts include all TLS records through handshake completion;
// CertificateDERBytes and ChainDERBytes are plaintext DER sizes, never an
// estimate of the encrypted TLS Certificate message size.
type HandshakeMetric struct {
	Connection          uint64        `json:"connection"`
	OpenedAt            time.Time     `json:"openedAt"`
	ClosedAt            time.Time     `json:"closedAt"`
	Peer                string        `json:"peer"`
	SNI                 string        `json:"sni,omitempty"`
	Representation      string        `json:"representation,omitempty"`
	Duration            time.Duration `json:"handshakeNanoseconds"`
	BytesRead           int64         `json:"handshakeBytesRead"`
	BytesWritten        int64         `json:"handshakeBytesWritten"`
	TotalBytesRead      int64         `json:"totalBytesRead"`
	TotalBytesWritten   int64         `json:"totalBytesWritten"`
	CertificateDERBytes int           `json:"certificateDERBytes"`
	ChainDERBytes       int           `json:"chainDERBytes"`
	TLSVersion          uint16        `json:"tlsVersion,omitempty"`
	CipherSuite         uint16        `json:"cipherSuite,omitempty"`
	CurveID             uint16        `json:"curveID,omitempty"`
	DidResume           bool          `json:"didResume"`
	Success             bool          `json:"handshakeSuccess"`
	CloseClass          string        `json:"closeClass"`
	RequestCount        uint32        `json:"requestCount"`
	RequestMethod       string        `json:"lastRequestMethod,omitempty"`
	RequestPath         string        `json:"lastRequestPath,omitempty"`
	ResponseStatus      int           `json:"lastResponseStatus,omitempty"`
}

// Server owns the static HTTP handler and TLS configuration. The caller owns
// the listener and must supervise Serve and Shutdown. The supplied private
// keys must not be mutated while the server is running.
type Server struct {
	httpServer *http.Server
	tlsConfig  atomic.Pointer[mtctls.Config]
	domain     string
	caID       []byte
	logNumber  uint16
	page       []byte
	onMetric   func(HandshakeMetric)
	nextID     atomic.Uint64
}

type helloPolicy struct {
	domain          string
	caID            []byte
	logNumber       uint16
	landmarkNumber  uint64
	relative        *mtctls.Certificate
	validFrom       time.Time
	validUntil      time.Time
	landmarkExpires time.Time
}

// NewStandalone serves one standalone MTC representation. The configured
// policy supplies the independently selected CA ID and expected DNS name.
// It validates startup inputs, copies the certificate, CA ID and page bytes, and
// returns an error on invalid configuration. onMetric is optional; when set,
// it is called concurrently once per closed connection and should finish promptly.
func NewStandalone(domain string, standalone mtctls.Certificate,
	trust certificate.Trust, validUntil time.Time, page []byte,
	onMetric func(HandshakeMetric),
) (*Server, error) {
	return newServer(domain, standalone, nil, 0, trust, validUntil,
		time.Time{}, page, onMetric)
}

// NewBoth preloads both representations of one issuance. The landmark number
// must come from an independently authenticated distribution state. The same
// startup, byte ownership and callback rules as NewStandalone apply.
func NewBoth(domain string, standalone, relative mtctls.Certificate,
	landmarkNumber uint64, trust certificate.Trust, validUntil,
	landmarkExpires time.Time, page []byte,
	onMetric func(HandshakeMetric),
) (*Server, error) {
	relativeID, err := certificate.LandmarkTrustAnchorID(trust.CAID,
		trust.LogNumber, landmarkNumber)
	if err != nil || !bytes.Equal(relative.TrustAnchorID, relativeID) {
		return nil, errors.New("invalid landmark trust anchor ID")
	}
	return newServer(domain, standalone, &relative, landmarkNumber,
		trust, validUntil, landmarkExpires, page, onMetric)
}

func newServer(domain string, standalone mtctls.Certificate,
	relative *mtctls.Certificate, landmarkNumber uint64,
	trust certificate.Trust, validUntil, landmarkExpires time.Time, page []byte,
	onMetric func(HandshakeMetric),
) (*Server, error) {
	trust.CAID = bytes.Clone(trust.CAID)
	if domain == "" || !isASCIIName(domain) ||
		len(page) == 0 || len(page) > maxPageBytes ||
		!validUntil.After(time.Now()) ||
		(relative != nil && !landmarkExpires.After(time.Now())) ||
		(trust.DNSName != "" && trust.DNSName != domain) ||
		trust.Purpose != x509.ExtKeyUsageServerAuth {
		return nil, errors.New("invalid MTC demo server configuration")
	}
	trust.Now = time.Now().UTC()
	if err := trust.Validate(); err != nil {
		return nil, fmt.Errorf("invalid MTC trust policy: %w", err)
	}
	standaloneCopy, err := checkIdentity(domain, standalone, trust,
		certificate.RepresentationStandalone)
	if err != nil {
		return nil, err
	}
	if validUntil.After(standaloneCopy.Leaf.NotAfter) {
		return nil, errors.New("MTC server cutoff exceeds certificate validity")
	}
	standalonePattern, err := transport.StandaloneGroupPattern(trust.CAID)
	if err != nil || !setGroupPattern(&standaloneCopy, standalonePattern) {
		return nil, errors.New("standalone MTC group pattern is invalid")
	}
	var relativeCopy *mtctls.Certificate
	if relative != nil {
		checked, checkErr := checkIdentity(domain, *relative, trust,
			certificate.RepresentationLandmarkRelative)
		if checkErr != nil {
			return nil, checkErr
		}
		if landmarkExpires.Before(checked.Leaf.NotAfter) {
			return nil, errors.New("MTC landmark expires before certificate")
		}
		if !bytes.Equal(standaloneCopy.Leaf.RawTBSCertificate,
			checked.Leaf.RawTBSCertificate) {
			return nil, errors.New("MTC representations differ in certificate body")
		}
		relativePattern, patternErr := transport.LandmarkGroupPattern(
			trust.CAID, trust.LogNumber, landmarkNumber)
		if patternErr != nil || !setGroupPattern(&checked, relativePattern) {
			return nil, errors.New("landmark MTC group pattern is invalid")
		}
		relativeCopy = &checked
	}

	available := []mtctls.Certificate{standaloneCopy}
	if relativeCopy != nil {
		// The relative path is preferred when the client trusts its landmark.
		available = []mtctls.Certificate{*relativeCopy, standaloneCopy}
	}
	hello := helloPolicy{
		domain:          domain,
		caID:            trust.CAID,
		logNumber:       trust.LogNumber,
		landmarkNumber:  landmarkNumber,
		relative:        relativeCopy,
		validFrom:       standaloneCopy.Leaf.NotBefore,
		validUntil:      validUntil,
		landmarkExpires: landmarkExpires,
	}
	server := &Server{
		domain:    domain,
		caID:      bytes.Clone(trust.CAID),
		logNumber: trust.LogNumber,
		page:      bytes.Clone(page),
		httpServer: &http.Server{
			// Failed handshakes are reported by the metric callback. The
			// default HTTP logger includes remote addresses and ClientHello data.
			ErrorLog:          log.New(io.Discard, "", 0),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    8 << 10,
			Handler:           tracedPage(pageHandler(domain, bytes.Clone(page))),
			ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
				if measured, ok := conn.(*measuredConn); ok {
					return context.WithValue(ctx, connectionContextKey{}, measured)
				}
				return ctx
			},
		},
		onMetric: onMetric,
	}
	var tlsConfig *mtctls.Config
	tlsConfig = &mtctls.Config{
		MinVersion:             mtctls.VersionTLS13,
		MaxVersion:             mtctls.VersionTLS13,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
		Certificates:           available,
		GetConfigForClient: func(clientHello *mtctls.ClientHelloInfo) (*mtctls.Config, error) {
			relativeActive, err := hello.check(clientHello)
			if err != nil {
				return nil, err
			}
			if relativeCopy == nil || relativeActive {
				return nil, nil
			}
			activeConfig := tlsConfig.Clone()
			activeConfig.Certificates = []mtctls.Certificate{standaloneCopy}
			return activeConfig, nil
		},
		GetCertificate: func(hello *mtctls.ClientHelloInfo) (*mtctls.Certificate, error) {
			now := time.Now()
			baseOK, relativeOK := selectionWindow(now, validUntil,
				landmarkExpires, relativeCopy != nil)
			if now.Before(standaloneCopy.Leaf.NotBefore) || !baseOK {
				return nil, errors.New("MTC server credential is not currently valid")
			}
			var selected *mtctls.Certificate
			representation := "standalone"
			if relativeOK && matchesRelative(
				hello.RequestedTrustAnchorIDs, trust.CAID, trust.LogNumber,
				landmarkNumber, relativeCopy.TrustAnchorID) {
				selected = relativeCopy
				representation = "landmark-relative"
			} else if matchesStandalone(hello.RequestedTrustAnchorIDs,
				trust.CAID) {
				selected = &standaloneCopy
			} else {
				return nil, errors.New("MTC demo client requested no available anchor")
			}
			if tracked, ok := hello.Conn.(*trackingConn); ok {
				tracked.setSelection(representation, selected.Certificate)
			}
			return selected, nil
		},
	}
	server.tlsConfig.Store(tlsConfig)
	return server, nil
}

func (policy helloPolicy) check(hello *mtctls.ClientHelloInfo) (bool, error) {
	if tracked, ok := hello.Conn.(*trackingConn); ok {
		tracked.setSNI(hello.ServerName, policy.domain)
	}
	now := time.Now()
	baseOK, relativeOK := selectionWindow(now, policy.validUntil,
		policy.landmarkExpires, policy.relative != nil)
	if now.Before(policy.validFrom) || !baseOK ||
		!matchesSNI(hello.ServerName, policy.domain) ||
		!matchesStandalone(hello.RequestedTrustAnchorIDs, policy.caID) &&
			(!relativeOK || !matchesRelative(
				hello.RequestedTrustAnchorIDs, policy.caID, policy.logNumber,
				policy.landmarkNumber, policy.relative.TrustAnchorID)) {
		return false, errors.New("MTC demo client requested no available identity")
	}
	return relativeOK, nil
}

func selectionWindow(now, validUntil, landmarkExpires time.Time,
	hasRelative bool,
) (bool, bool) {
	base := now.Before(validUntil)
	return base, base && hasRelative && now.Before(landmarkExpires)
}

// ReplaceStandalone installs a fully checked standalone identity for future
// connections. Already accepted connections keep their immutable TLS config.
func (s *Server) ReplaceStandalone(standalone mtctls.Certificate,
	trust certificate.Trust, validUntil time.Time,
) error {
	return s.replace(standalone, nil, 0, trust, validUntil, time.Time{})
}

// ReplaceBoth installs two checked representations of the same issuance.
// The caller must independently authenticate the landmark before invoking it.
func (s *Server) ReplaceBoth(standalone, relative mtctls.Certificate,
	landmarkNumber uint64, trust certificate.Trust, validUntil,
	landmarkExpires time.Time,
) error {
	return s.replace(standalone, &relative, landmarkNumber, trust,
		validUntil, landmarkExpires)
}

func (s *Server) replace(standalone mtctls.Certificate,
	relative *mtctls.Certificate, landmarkNumber uint64,
	trust certificate.Trust, validUntil, landmarkExpires time.Time,
) error {
	if s == nil || !bytes.Equal(s.caID, trust.CAID) ||
		s.logNumber != trust.LogNumber {
		return errors.New("MTC replacement changes the configured authority")
	}
	var candidate *Server
	var err error
	if relative == nil {
		candidate, err = NewStandalone(s.domain, standalone, trust,
			validUntil, s.page,
			s.onMetric)
	} else {
		candidate, err = NewBoth(s.domain, standalone, *relative,
			landmarkNumber, trust, validUntil, landmarkExpires,
			s.page, s.onMetric)
	}
	if err != nil {
		return err
	}
	s.tlsConfig.Store(candidate.tlsConfig.Load())
	return nil
}

func checkIdentity(domain string, cert mtctls.Certificate,
	trust certificate.Trust, expectedForm certificate.Representation,
) (mtctls.Certificate, error) {
	if len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return mtctls.Certificate{}, errors.New("MTC server identity is incomplete")
	}
	if expectedForm == certificate.RepresentationStandalone &&
		!bytes.Equal(cert.TrustAnchorID, trust.CAID) {
		return mtctls.Certificate{}, errors.New("standalone certificate has the wrong anchor")
	}
	form, err := certificate.ParseRepresentation(cert.Certificate[0], trust.Limits)
	if err != nil || expectedForm == certificate.RepresentationStandalone &&
		form != certificate.RepresentationStandalone {
		return mtctls.Certificate{}, errors.New("MTC certificate has the wrong representation")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || leaf.VerifyHostname(domain) != nil ||
		trust.Now.Before(leaf.NotBefore) || trust.Now.After(leaf.NotAfter) ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		!serverAuthUsage(leaf.ExtKeyUsage) {
		return mtctls.Certificate{}, errors.New("MTC certificate has the wrong name, usage or validity")
	}
	if err := checkChain(cert.Certificate[1:], trust); err != nil {
		return mtctls.Certificate{}, err
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return mtctls.Certificate{}, errors.New("MTC server key cannot sign")
	}
	publicDER, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(publicDER, leaf.RawSubjectPublicKeyInfo) {
		return mtctls.Certificate{}, errors.New("MTC server key does not match certificate")
	}
	chain := make([][]byte, len(cert.Certificate))
	for index := range cert.Certificate {
		chain[index] = bytes.Clone(cert.Certificate[index])
	}
	cert.Certificate = chain
	cert.TrustAnchorID = bytes.Clone(cert.TrustAnchorID)
	cert.Leaf = leaf
	return cert, nil
}

func serverAuthUsage(usages []x509.ExtKeyUsage) bool {
	for _, usage := range usages {
		if usage == x509.ExtKeyUsageServerAuth {
			return true
		}
	}
	return false
}

func checkChain(chain [][]byte, trust certificate.Trust) error {
	if trust.Mode == certificate.TrustDirectKey {
		if len(chain) == 0 {
			return nil
		}
		return errors.New("direct-key MTC identity contains an unexpected chain")
	}
	expected := append([][]byte{trust.CACertificateDER}, trust.IntermediateDER...)
	if len(chain) != len(expected) {
		return errors.New("MTC certificate chain is incomplete")
	}
	for index := range chain {
		if !bytes.Equal(chain[index], expected[index]) {
			return errors.New("MTC certificate chain differs from trust policy")
		}
	}
	return nil
}

func hasAnchor(requested [][]byte, expected []byte) bool {
	for _, id := range requested {
		if bytes.Equal(id, expected) {
			return true
		}
	}
	return false
}

func setGroupPattern(cert *mtctls.Certificate, expected []byte) bool {
	if len(expected) == 0 || len(cert.TrustAnchorGroupPatterns) > 1 ||
		len(cert.TrustAnchorGroupPatterns) == 1 &&
			!bytes.Equal(cert.TrustAnchorGroupPatterns[0], expected) {
		return false
	}
	cert.TrustAnchorGroupPatterns = [][]byte{bytes.Clone(expected)}
	return true
}

func matchesStandalone(requested [][]byte, caID []byte) bool {
	if hasAnchor(requested, caID) {
		return true
	}
	for _, id := range requested {
		if _, _, ok := certificate.ParseLandmarkGroupID(caID, id); ok {
			return true
		}
	}
	return false
}

func matchesRelative(requested [][]byte, caID []byte, logNumber uint16,
	landmarkNumber uint64, relativeID []byte,
) bool {
	if hasAnchor(requested, relativeID) {
		return true
	}
	for _, id := range requested {
		log, latest, ok := certificate.ParseLandmarkGroupID(caID, id)
		if ok && log == uint64(logNumber) && latest >= landmarkNumber {
			return true
		}
	}
	return false
}

func matchesSNI(requested, domain string) bool {
	if !isASCIIName(requested) || !isASCIIName(domain) {
		return false
	}
	if net.ParseIP(domain) != nil && requested == "" {
		// TLS clients do not send an IP literal in the SNI extension.
		return true
	}
	return strings.EqualFold(requested, domain)
}

func pageHandler(domain string, page []byte) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		host, valid := authorityHost(r.Host)
		if !valid || !sameDemoHost(host, domain) {
			http.Error(w, "incorrect host", http.StatusMisdirectedRequest)
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(page)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			if _, err := w.Write(page); err != nil {
				log.Print("MTC demo response write failed")
			}
		}
	})
}

// DNS names and HTTP authorities use ASCII case matching. Controls and Unicode
// are never valid inputs to this server's name comparison or connection trace.
func isASCIIName(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] < 0x21 || value[index] >= 0x7f {
			return false
		}
	}
	return true
}

// authorityHost accepts bracketed IPv6 and unbracketed DNS/IPv4 authorities.
// The server's actual listener port is not available to this HTTP handler.
func authorityHost(authority string) (string, bool) {
	if authority == "" || !isASCIIName(authority) {
		return "", false
	}
	if strings.HasPrefix(authority, "[") {
		closing := strings.IndexByte(authority, ']')
		if closing < 0 {
			return "", false
		}
		host := authority[1:closing]
		if !strings.Contains(host, ":") || net.ParseIP(host) == nil {
			return "", false
		}
		remainder := authority[closing+1:]
		if remainder != "" &&
			(!strings.HasPrefix(remainder, ":") || !validAuthorityPort(remainder[1:])) {
			return "", false
		}
		return host, true
	}
	if strings.ContainsAny(authority, "[]") {
		return "", false
	}
	host, port, hasPort := strings.Cut(authority, ":")
	if host == "" || hasPort && !validAuthorityPort(port) {
		return "", false
	}
	return host, true
}

func sameDemoHost(host, domain string) bool {
	if !isASCIIName(host) || !isASCIIName(domain) {
		return false
	}
	if expected := net.ParseIP(domain); expected != nil {
		actual := net.ParseIP(host)
		return actual != nil && actual.Equal(expected)
	}
	return strings.EqualFold(host, domain)
}

func validAuthorityPort(value string) bool {
	if value == "" {
		return false
	}
	port := 0
	for index := 0; index < len(value); index++ {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
		port = port*10 + int(value[index]-'0')
		if port > 65535 {
			return false
		}
	}
	return port > 0
}

type trackingConn struct {
	net.Conn
	readBytes    atomic.Int64
	writtenBytes atomic.Int64
	selectionMu  sync.Mutex
	selection    string
	certBytes    int
	chainBytes   int
	sni          string
}

func (c *trackingConn) Read(buffer []byte) (int, error) {
	count, err := c.Conn.Read(buffer)
	c.readBytes.Add(int64(count))
	return count, err
}

func (c *trackingConn) Write(buffer []byte) (int, error) {
	count, err := c.Conn.Write(buffer)
	c.writtenBytes.Add(int64(count))
	return count, err
}

func (c *trackingConn) setSelection(name string, chain [][]byte) {
	c.selectionMu.Lock()
	defer c.selectionMu.Unlock()
	c.selection = name
	c.certBytes = len(chain[0])
	c.chainBytes = 0
	for _, certificate := range chain {
		c.chainBytes += len(certificate)
	}
}

func (c *trackingConn) setSNI(requested, domain string) {
	c.selectionMu.Lock()
	defer c.selectionMu.Unlock()
	switch {
	case requested == "" && net.ParseIP(domain) != nil:
		c.sni = ""
	case matchesSNI(requested, domain):
		c.sni = domain
	default:
		c.sni = rejectedSNI
	}
}

func (c *trackingConn) selected() (string, int, int, string) {
	c.selectionMu.Lock()
	defer c.selectionMu.Unlock()
	return c.selection, c.certBytes, c.chainBytes, c.sni
}

type measuredConn struct {
	*mtctls.Conn
	tracked  *trackingConn
	id       uint64
	onMetric func(HandshakeMetric)
	once     sync.Once
	report   sync.Once
	metricMu sync.Mutex
	metric   HandshakeMetric
	err      error
}

func (c *measuredConn) handshake() error {
	c.once.Do(func() {
		start := time.Now()
		c.err = c.Conn.Handshake()
		name, certBytes, chainBytes, sni := c.tracked.selected()
		c.metricMu.Lock()
		c.metric.Representation = name
		c.metric.SNI = sni
		c.metric.Duration = time.Since(start)
		c.metric.BytesRead = c.tracked.readBytes.Load()
		c.metric.BytesWritten = c.tracked.writtenBytes.Load()
		c.metric.CertificateDERBytes = certBytes
		c.metric.ChainDERBytes = chainBytes
		c.metric.Success = c.err == nil
		if c.err == nil {
			state := c.Conn.ConnectionState()
			c.metric.TLSVersion = state.Version
			c.metric.CipherSuite = state.CipherSuite
			c.metric.CurveID = uint16(state.CurveID)
			c.metric.DidResume = state.DidResume
		} else {
			// Selection alone does not prove the Certificate message was sent.
			c.metric.Representation = ""
			c.metric.CertificateDERBytes = 0
			c.metric.ChainDERBytes = 0
		}
		c.metricMu.Unlock()
	})
	return c.err
}

func (c *measuredConn) recordRequest(method, path string, status int) {
	c.metricMu.Lock()
	defer c.metricMu.Unlock()
	c.metric.RequestCount++
	c.metric.RequestMethod = method
	if path == "/" {
		c.metric.RequestPath = "/"
	} else {
		c.metric.RequestPath = "<other>"
	}
	c.metric.ResponseStatus = status
}

func (c *measuredConn) Close() error {
	err := c.Conn.Close()
	c.report.Do(func() {
		if c.onMetric == nil {
			return
		}
		c.metricMu.Lock()
		value := c.metric
		value.ClosedAt = time.Now().UTC()
		value.TotalBytesRead = c.tracked.readBytes.Load()
		value.TotalBytesWritten = c.tracked.writtenBytes.Load()
		if value.Success {
			value.CloseClass = "closed"
		} else if value.Duration > 0 {
			value.CloseClass = "handshake-failed"
		} else {
			value.CloseClass = "no-handshake"
		}
		c.metricMu.Unlock()
		c.onMetric(value)
	})
	return err
}

type connectionContextKey struct{}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (writer *statusWriter) WriteHeader(status int) {
	if writer.status != 0 {
		return
	}
	writer.status = status
	writer.ResponseWriter.WriteHeader(status)
}

func (writer *statusWriter) Write(data []byte) (int, error) {
	if writer.status == 0 {
		writer.status = http.StatusOK
	}
	return writer.ResponseWriter.Write(data)
}

func tracedPage(page http.Handler) http.Handler {
	return http.HandlerFunc(func(output http.ResponseWriter,
		request *http.Request,
	) {
		writer := &statusWriter{ResponseWriter: output}
		page.ServeHTTP(writer, request)
		if connection, ok := request.Context().Value(
			connectionContextKey{}).(*measuredConn); ok {
			connection.recordRequest(request.Method, request.URL.Path,
				writer.status)
		}
	})
}

func (c *measuredConn) Read(buffer []byte) (int, error) {
	if err := c.handshake(); err != nil {
		return 0, err
	}
	return c.Conn.Read(buffer)
}

func (c *measuredConn) Write(buffer []byte) (int, error) {
	if err := c.handshake(); err != nil {
		return 0, err
	}
	return c.Conn.Write(buffer)
}

type tlsListener struct {
	net.Listener
	server *Server
}

func (l *tlsListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tracked := &trackingConn{Conn: raw}
	id := l.server.nextID.Add(1)
	return &measuredConn{
		Conn:     mtctls.Server(tracked, l.server.tlsConfig.Load()),
		tracked:  tracked,
		id:       id,
		onMetric: l.server.onMetric,
		metric: HandshakeMetric{
			Connection: id,
			OpenedAt:   time.Now().UTC(), Peer: raw.RemoteAddr().String(),
		},
	}, nil
}

// Serve handles at most 64 concurrent connections on the supplied listener.
// The caller must configure the listener address explicitly. It blocks until
// the listener fails or Shutdown is called; normal shutdown returns
// http.ErrServerClosed.
func (s *Server) Serve(listener net.Listener) error {
	if s == nil || listener == nil || s.tlsConfig.Load() == nil {
		return errors.New("MTC HTTPS server or listener is not configured")
	}
	limited := netutil.LimitListener(listener, 64)
	return s.httpServer.Serve(&tlsListener{Listener: limited, server: s})
}

// Shutdown stops accepting connections and drains active handlers until ctx
// expires. The caller must treat an expiration as an incomplete shutdown.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.httpServer.Shutdown(ctx)
}
