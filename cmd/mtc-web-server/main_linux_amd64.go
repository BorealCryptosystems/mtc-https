// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

// mtc-web-server serves a subscriber's ACME HTTP-01 challenge and MTC HTTPS
// identity. The HTTP-01 listener can start before an identity is installed.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
	"github.com/BorealCryptosystems/mtc-https/internal/activation"
	"github.com/BorealCryptosystems/mtc-https/internal/challenge"
	"github.com/BorealCryptosystems/mtc-https/internal/control"
	"github.com/BorealCryptosystems/mtc-https/internal/credential"
	"github.com/BorealCryptosystems/mtc-https/internal/demohttps"
	"github.com/BorealCryptosystems/mtc-https/internal/generation"
	"github.com/BorealCryptosystems/mtc-https/internal/pathguard"
	"github.com/BorealCryptosystems/mtc-https/internal/snirouter"
	"golang.org/x/net/netutil"
)

const (
	shutdownTimeout      = 10 * time.Second
	maxHTTP01Connections = 64
)

type options struct {
	domain              string
	httpListen          string
	controlSocket       string
	controlTimeout      time.Duration
	httpsListen         string
	pageFile            string
	siteDir             string
	maxHTTPSConnections int
	credentialState     string
	credentialAnchor    string
	trustConfig         string
	trustAnchor         string
	trustIdentity       string
	maxPolicyBytes      int
	maxCheckpointBytes  int64
	maxLandmarkBytes    int64
	maxActiveLandmarks  int
	maxTileRequests     int
	maxEntryBundleBytes int64
	distributionTimeout time.Duration
	crlRefreshInterval  time.Duration
	maxCheckpointAge    time.Duration
	maxFutureSkew       time.Duration
	recoveryTimeout     time.Duration
	recoveryInterval    time.Duration
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt,
		syscall.SIGTERM)
	defer stop()
	var err error
	if len(os.Args) > 1 && os.Args[1] == "sni-router" {
		err = snirouter.Run(ctx, os.Args[2:])
	} else if len(os.Args) > 1 && os.Args[1] == "bootstrap-trust" {
		err = runBootstrap(os.Args[2:])
	} else {
		err = run(ctx, os.Args[1:])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "mtc-web-server:", err)
		os.Exit(1)
	}
}

func parseOptions(args []string) (options, error) {
	flags := flag.NewFlagSet("mtc-web-server", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var config options
	flags.StringVar(&config.domain, "domain", "", "exact subscriber DNS name")
	flags.StringVar(&config.httpListen, "http-listen", "", "explicit HTTP-01 TCP address")
	flags.StringVar(&config.controlSocket, "control-socket", "", "absolute local Unix socket path")
	flags.DurationVar(&config.controlTimeout, "control-timeout", 0,
		"control deadline through admission to durable commit")
	flags.StringVar(&config.httpsListen, "https-listen", "", "explicit MTC HTTPS TCP address")
	flags.IntVar(&config.maxHTTPSConnections, "max-https-connections", 64,
		"maximum concurrent HTTPS connections (1–256)")
	flags.StringVar(&config.siteDir, "site-dir", "", "dedicated public document root")
	flags.StringVar(&config.pageFile, "page-file", "", "static HTML file")
	flags.StringVar(&config.credentialState, "credential-state", "", "owner-only credential state directory")
	flags.StringVar(&config.credentialAnchor, "credential-anchor", "", "independent credential anchor path")
	flags.StringVar(&config.trustConfig, "trust-config", "", "public trust config state path")
	flags.StringVar(&config.trustAnchor, "trust-anchor", "", "independent public trust anchor path")
	flags.StringVar(&config.trustIdentity, "trust-identity", "", "pinned CA/log state identity")
	flags.IntVar(&config.maxPolicyBytes, "max-policy-bytes", 0, "maximum pinned policy bytes")
	flags.Int64Var(&config.maxCheckpointBytes, "max-checkpoint-bytes", 0, "maximum checkpoint bytes")
	flags.Int64Var(&config.maxLandmarkBytes, "max-landmark-bytes", 0, "maximum landmark document bytes")
	flags.IntVar(&config.maxActiveLandmarks, "max-active-landmarks", 0, "maximum active landmarks")
	flags.IntVar(&config.maxTileRequests, "max-tile-requests", 0, "maximum tile requests")
	flags.Int64Var(&config.maxEntryBundleBytes, "max-entry-bundle-bytes", 0, "maximum public entry bundle bytes")
	flags.DurationVar(&config.crlRefreshInterval, "crl-refresh-interval", 0, "delay between pinned CRL checks (0 disables, minimum 1s)")
	flags.DurationVar(&config.distributionTimeout, "distribution-timeout", 0, "maximum public fetch duration")
	flags.DurationVar(&config.maxCheckpointAge, "max-checkpoint-age", 0, "maximum accepted checkpoint age")
	flags.DurationVar(&config.maxFutureSkew, "max-future-skew", -1, "maximum future checkpoint skew")
	flags.DurationVar(&config.recoveryTimeout, "recovery-timeout", 0, "maximum recovery attempt duration")
	flags.DurationVar(&config.recoveryInterval, "recovery-interval", 0, "retry interval after unavailable distribution")
	if err := flags.Parse(args); err != nil {
		return options{}, err
	}
	if config.maxHTTPSConnections < 1 || config.maxHTTPSConnections > demohttps.MaxConnections {
		return options{}, fmt.Errorf("--max-https-connections must be between 1 and %d", demohttps.MaxConnections)
	}
	if (config.pageFile == "") == (config.siteDir == "") {
		return options{}, errors.New("specify exactly one of --page-file and --site-dir")
	}
	if flags.NArg() != 0 || config.domain == "" || config.httpListen == "" ||
		config.controlSocket == "" || config.controlTimeout <= 0 ||
		config.httpsListen == "" ||
		config.credentialState == "" || config.credentialAnchor == "" ||
		config.trustConfig == "" || config.trustAnchor == "" ||
		config.trustIdentity == "" || config.maxPolicyBytes <= 0 ||
		config.maxPolicyBytes > 1<<20 ||
		config.maxCheckpointBytes <= 0 || config.maxCheckpointBytes > 1<<20 ||
		config.maxLandmarkBytes <= 0 || config.maxLandmarkBytes > 8<<20 ||
		config.maxActiveLandmarks <= 0 || config.maxActiveLandmarks > 1024 ||
		config.maxTileRequests <= 0 || config.maxTileRequests > 32768 ||
		config.maxEntryBundleBytes <= 0 || config.maxEntryBundleBytes > 64<<20 ||
		config.distributionTimeout <= 0 ||
		(config.crlRefreshInterval != 0 && config.crlRefreshInterval < time.Second) ||
		config.maxCheckpointAge <= 0 || config.maxFutureSkew < 0 ||
		config.recoveryTimeout <= 0 || config.recoveryInterval <= 0 {
		return options{}, errors.New("all MTC listener, trust, distribution, recovery and state parameters are required")
	}
	return config, nil
}

func run(ctx context.Context, args []string) error {
	config, err := parseOptions(args)
	if err != nil {
		return err
	}
	store, err := challenge.New(config.domain)
	if err != nil {
		return fmt.Errorf("invalid subscriber DNS name: %w", err)
	}
	site, closeSite, err := openSite(config)
	if err != nil {
		return err
	}
	defer closeSite()
	if err := checkTrustPaths(config.trustConfig, config.trustAnchor); err != nil {
		return err
	}
	trust, err := truststate.Open(config.trustConfig, config.trustAnchor,
		config.trustIdentity, config.maxPolicyBytes)
	if err != nil {
		return fmt.Errorf("open public trust state: %w", err)
	}
	defer trust.Close()
	credentials, err := generation.Open(config.credentialState,
		config.credentialAnchor)
	if err != nil {
		return fmt.Errorf("open credential generation: %w", err)
	}
	defer credentials.Close()
	verifier := credential.Verifier{
		Domain: config.domain, State: trust, MaxPolicy: config.maxPolicyBytes,
		Distribution: transport.PublicDistributionClient{
			State: trust, Timeout: config.distributionTimeout,
			MaxPolicyBytes:      config.maxPolicyBytes,
			MaxCheckpointBytes:  config.maxCheckpointBytes,
			MaxLandmarkBytes:    config.maxLandmarkBytes,
			MaxActiveLandmarks:  config.maxActiveLandmarks,
			MaxTileRequests:     config.maxTileRequests,
			MaxEntryBundleBytes: config.maxEntryBundleBytes,
			MaxCheckpointAge:    config.maxCheckpointAge,
			MaxFutureSkew:       config.maxFutureSkew,
		},
	}
	manager, err := activation.New(verifier, credentials,
		config.httpsListen, config.maxHTTPSConnections, site, func(metric demohttps.HandshakeMetric) {
			encoded, err := json.Marshal(metric)
			if err == nil {
				log.Printf("MTC HTTPS connection %s", encoded)
			}
		})
	if err != nil {
		return err
	}
	httpListener, err := net.Listen("tcp", config.httpListen)
	if err != nil {
		return fmt.Errorf("listen HTTP-01: %w", err)
	}
	defer httpListener.Close()
	controlListener, err := control.Listen(config.controlSocket)
	if err != nil {
		return fmt.Errorf("listen local control: %w", err)
	}
	defer controlListener.Close()
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	recovered := make(chan struct{})
	go func() {
		defer close(recovered)
		recoverCredentials(runCtx, manager, config.recoveryTimeout,
			config.recoveryInterval)
		refreshCRLs(runCtx, manager.Refresh, config.crlRefreshInterval, config.distributionTimeout)
	}()
	result := serve(runCtx, httpListener, controlListener, store,
		config.controlTimeout, manager, manager.Failures())
	cancel()
	<-recovered
	return result
}

func serve(ctx context.Context, httpListener net.Listener,
	controlListener *net.UnixListener, store *challenge.Store,
	controlTimeout time.Duration, manager *activation.Manager,
	httpsFailures <-chan error,
) error {
	if ctx == nil || httpListener == nil || controlListener == nil ||
		store == nil || controlTimeout <= 0 {
		return errors.New("HTTP-01 server is not configured")
	}
	serviceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	httpServer := &http.Server{
		Handler:           store,
		ErrorLog:          log.New(io.Discard, "", 0),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	httpResult := make(chan error, 1)
	controlResult := make(chan error, 1)
	go func() { httpResult <- httpServer.Serve(http01Listener(httpListener)) }()
	go func() {
		controlResult <- control.Serve(serviceCtx, controlListener,
			control.Handler{
				Challenges: store, Installer: manager,
				OperationTimeout: controlTimeout,
			})
	}()
	var result error
	select {
	case <-ctx.Done():
	case err := <-httpsFailures:
		result = fmt.Errorf("MTC HTTPS listener or activation: %w", err)
	case err := <-httpResult:
		if !errors.Is(err, http.ErrServerClosed) {
			result = fmt.Errorf("HTTP-01 listener: %w", err)
		}
	case err := <-controlResult:
		if err != nil {
			result = fmt.Errorf("local control listener: %w", err)
		}
	}
	cancel()
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(),
		shutdownTimeout)
	defer shutdownCancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		result = errors.Join(result, fmt.Errorf("HTTP-01 shutdown: %w", err))
	}
	if err := controlListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		result = errors.Join(result, err)
	}
	if manager != nil {
		if err := manager.Shutdown(shutdownCtx); err != nil {
			result = errors.Join(result, err)
		}
	}
	return result
}

func http01Listener(listener net.Listener) net.Listener {
	return netutil.LimitListener(listener, maxHTTP01Connections)
}

func recoverCredentials(ctx context.Context, manager *activation.Manager,
	attemptTimeout, retryInterval time.Duration,
) {
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, attemptTimeout)
		err := manager.Restore(attempt)
		cancel()
		if err == nil {
			return
		}
		log.Print("MTC credential recovery pending")
		timer := time.NewTimer(retryInterval)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return
		case <-timer.C:
		}
	}
}

// Use a fixed delay after each attempt. Slow requests cannot pile up or
// trigger a burst of catch-up requests when the distributor recovers.
func refreshCRLs(ctx context.Context, refresh func(context.Context) error, interval, timeout time.Duration) {
	if interval <= 0 {
		return
	}
	timer := time.NewTimer(interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			attempt, cancel := context.WithTimeout(ctx, timeout)
			err := refresh(attempt)
			cancel()
			if err != nil && ctx.Err() == nil {
				log.Print("MTC CRL refresh failed or active certificate unavailable")
			}
			timer.Reset(interval)
		}
	}
}

func readPage(path string) ([]byte, error) {
	return readSecureFile(path, 1<<20)
}

func ownedPage(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Getuid())
}

func checkTrustPaths(configPath, anchorPath string) error {
	if !filepath.IsAbs(configPath) || !filepath.IsAbs(anchorPath) ||
		filepath.Clean(configPath) != configPath ||
		filepath.Clean(anchorPath) != anchorPath ||
		!pathguard.SafeName(filepath.Base(configPath)) ||
		!pathguard.SafeName(filepath.Base(anchorPath)) ||
		configPath == anchorPath ||
		filepath.Dir(configPath) == filepath.Dir(anchorPath) {
		return errors.New("public trust paths must use separate absolute directories")
	}
	var existing []os.FileInfo
	for _, path := range []string{configPath, anchorPath} {
		directory := filepath.Dir(path)
		parent, err := pathguard.OpenPrivateDirectory(directory)
		if err != nil {
			return errors.New("public trust directory has an unsafe ancestor or permissions")
		}
		fd, err := syscall.Openat(int(parent.Fd()), filepath.Base(path),
			syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		_ = parent.Close()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return errors.New("public trust file is not owner-only regular data")
		}
		file := os.NewFile(uintptr(fd), path)
		info, statErr := file.Stat()
		_ = file.Close()
		if statErr != nil || !info.Mode().IsRegular() ||
			info.Mode().Perm()&0077 != 0 || !ownedPage(info) {
			return errors.New("public trust file is not owner-only regular data")
		}
		existing = append(existing, info)
	}
	if len(existing) == 2 && os.SameFile(existing[0], existing[1]) {
		return errors.New("public trust domains refer to one file")
	}
	return nil
}
