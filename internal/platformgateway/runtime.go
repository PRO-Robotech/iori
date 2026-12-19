// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	gatewayMount        = "/var/run/iori/gateway"
	gatewayPublicAddr   = ":8443"
	gatewayOpsAddr      = ":18081"
	gatewayTLSName      = "iori-gateway.prt-iori.svc.cluster.local"
	ioriKindHost        = "iori-api.prt-iori.svc.cluster.local"
	kanameKindHost      = "kaname.prt-kaname.svc.cluster.local"
	kanameInternalHost  = "kaname-internal.prt-kaname.svc.cluster.local"
	kanameKindIssuer    = "https://" + kanameKindHost + ":9096"
	ioriKindAudience    = "https://" + ioriKindHost
	kanameIntrospection = "https://" + kanameInternalHost + ":9097/internal/tokens/introspect"

	loginPeer = "spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway"
	iamPeer   = "spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-gateway"

	gatewayClientWait  = 90 * time.Second
	gatewayPolicyLimit = 3 * time.Second
	gatewayDrainLimit  = 10 * time.Second
)

var (
	gatewayGeneration     = regexp.MustCompile(`^\.\.[0-9]{4}(_[0-9]{2}){5}\.[0-9]+$`)
	gatewayOAuthID        = regexp.MustCompile(`^oic-[0-9a-hjkmnp-tv-z]{17}$`)
	gatewayMaterialError  = errors.New("invalid platform gateway projected material")
	gatewayClientsPending = errors.New("platform gateway OAuth client IDs are pending")
)

type gatewayTrust struct {
	backend, kaname, login, iam *x509.CertPool
}

type gatewayMaterial struct {
	directory                         string
	trust                             gatewayTrust
	primaryClient, registrationClient string
}

type gatewayIdentity uint8

const (
	serverIdentity gatewayIdentity = iota
	loginIdentity
	iamIdentity
)

type gatewayIdentityProfile struct {
	file, san string
	tag       int
	usage     x509.ExtKeyUsage
}

var gatewayIdentityProfiles = [...]gatewayIdentityProfile{
	serverIdentity: {file: "server", san: gatewayTLSName, tag: 2, usage: x509.ExtKeyUsageServerAuth},
	loginIdentity:  {file: "login", san: loginPeer, tag: 6, usage: x509.ExtKeyUsageClientAuth},
	iamIdentity:    {file: "iam", san: iamPeer, tag: 6, usage: x509.ExtKeyUsageClientAuth},
}

type gatewayIdentities [len(gatewayIdentityProfiles)]tls.Certificate

// Run starts the fixed Kind gateway and its private health listener.
func Run(ctx context.Context) error {
	startup, cancel := context.WithTimeout(ctx, gatewayClientWait)
	material, err := awaitGatewayMaterial(startup, gatewayMount)
	cancel()
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return err
	}
	return runGateway(ctx, material)
}

func runGateway(ctx context.Context, material gatewayMaterial) error {
	primary, catalog := material.kanameConfigs()
	primaryAuthority, err := access.NewKaname(primary)
	if err != nil {
		return errors.New("could not configure Iori gateway authorization")
	}
	defer primaryAuthority.Close()
	catalogAuthority, err := access.NewCatalogAuthority(catalog)
	if err != nil {
		return errors.New("could not configure Kaname catalog authorization")
	}
	defer catalogAuthority.Close()

	upstreams := material.upstreams()
	kaname := upstreams[Catalog]
	kaname.GrantAccounts = ioriclient.ProjectGrantAccounts{
		ReaderID: os.Getenv("IORI_GATEWAY_READER_ID"), ControllerID: os.Getenv("IORI_GATEWAY_CONTROLLER_ID"),
	}
	upstreams[Catalog] = kaname
	gateway, err := New(Hosts{
		Primary: ioriKindHost, Registration: "iori-registration-login.prt-iori.svc.cluster.local",
		Vault: "iori-vault-portal.prt-iori.svc.cluster.local", Kaname: kanameKindHost + ":9096",
	}, upstreams, &Policy{primary: primaryAuthority, catalog: catalogAuthority})
	if err != nil {
		return err
	}
	defer gateway.CloseIdleConnections()

	var ready atomic.Bool
	public := &http.Server{
		Addr: gatewayPublicAddr, Handler: gateway, TLSConfig: material.serverTLS(),
		ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 45 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 64 << 10, ErrorLog: log.New(io.Discard, "", 0),
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	public.Protocols = protocols
	probes := &http.Server{
		Addr: gatewayOpsAddr, Handler: gatewayHealth(&ready, material),
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second,
		IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4 << 10, ErrorLog: log.New(io.Discard, "", 0),
	}
	return serveGateway(ctx, public, probes, &ready)
}

func serveGateway(ctx context.Context, public, probes *http.Server, ready *atomic.Bool) error {
	lc := &net.ListenConfig{}
	publicListener, err := lc.Listen(ctx, "tcp", public.Addr)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("could not open platform gateway TLS listener")
	}
	defer publicListener.Close()
	probeListener, err := lc.Listen(ctx, "tcp", probes.Addr)
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return errors.New("could not open platform gateway health listener")
	}
	defer probeListener.Close()

	stopped := make(chan string, 2)
	ready.Store(true)
	go func() {
		_ = public.ServeTLS(publicListener, "", "")
		stopped <- "TLS"
	}()
	go func() {
		_ = probes.Serve(probeListener)
		stopped <- "health"
	}()

	var failure error
	select {
	case <-ctx.Done():
	case listener := <-stopped:
		failure = fmt.Errorf("platform gateway %s listener stopped unexpectedly", listener)
	}
	ready.Store(false)
	drain, cancel := context.WithTimeout(context.WithoutCancel(ctx), gatewayDrainLimit)
	defer cancel()
	drained := make(chan error, 2)
	for _, server := range []*http.Server{public, probes} {
		go func() { drained <- server.Shutdown(drain) }()
	}
	for range 2 {
		if err := <-drained; err != nil {
			_ = public.Close()
			_ = probes.Close()
			return errors.Join(failure, errors.New("platform gateway graceful shutdown did not complete"))
		}
	}
	return failure
}

func gatewayHealth(ready *atomic.Bool, material gatewayMaterial) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.RequestURI() {
		case "/livez":
			w.WriteHeader(http.StatusOK)
		case "/readyz":
			if !ready.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if _, err := material.identities(); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func (m gatewayMaterial) serverTLS() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12, SessionTicketsDisabled: true,
		GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
			identities, err := m.identities()
			if err != nil {
				return nil, err
			}
			return &identities[serverIdentity], nil
		},
	}
}

func (m gatewayMaterial) clientTLS(serverName string, roots *x509.CertPool, identity gatewayIdentity) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12, ServerName: serverName, RootCAs: roots,
		GetClientCertificate: func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			identities, err := m.identities()
			if err != nil {
				return nil, err
			}
			cert := &identities[identity]
			if request.SupportsCertificate(cert) != nil {
				return nil, errors.New("platform gateway client certificate does not match the TLS peer")
			}
			return cert, nil
		},
	}
}

func (m gatewayMaterial) kanameConfigs() (access.KanameConfig, access.KanameConfig) {
	var primary, catalog access.KanameConfig
	for _, profile := range []struct {
		audience, id string
		cfg          *access.KanameConfig
	}{
		{ioriKindAudience, m.primaryClient, &primary},
		{kanameKindIssuer, m.registrationClient, &catalog},
	} {
		*profile.cfg = access.KanameConfig{
			IntrospectionURL: kanameIntrospection, IAMAddress: kanameInternalHost + ":9091",
			Issuer: kanameKindIssuer, Audience: profile.audience, PortalClientID: profile.id,
			TLSConfig: m.clientTLS(kanameInternalHost, m.trust.kaname, iamIdentity),
			Timeout:   gatewayPolicyLimit, RequireDirectAudience: true,
		}
	}
	return primary, catalog
}

func (m gatewayMaterial) upstreams() map[Backend]Upstream {
	return map[Backend]Upstream{
		Iori: {Origin: ioriKindAudience, TLS: &tls.Config{RootCAs: m.trust.backend}},
		Login: {
			Origin: "https://" + kanameInternalHost + ":9100",
			TLS:    m.clientTLS(kanameInternalHost, m.trust.kaname, loginIdentity),
		},
		Issuer:  {Origin: kanameKindIssuer, TLS: &tls.Config{RootCAs: m.trust.kaname}},
		Catalog: {Origin: "https://" + kanameKindHost + ":9098", TLS: &tls.Config{RootCAs: m.trust.kaname}},
	}
}

func awaitGatewayMaterial(ctx context.Context, directory string) (gatewayMaterial, error) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return gatewayMaterial{}, errors.New("platform gateway OAuth client IDs did not become available")
		}
		material, err := loadGatewayMaterial(directory)
		if !errors.Is(err, gatewayClientsPending) {
			return material, err
		}
		select {
		case <-ctx.Done():
			return gatewayMaterial{}, errors.New("platform gateway OAuth client IDs did not become available")
		case <-ticker.C:
		}
	}
}

func loadGatewayMaterial(directory string) (gatewayMaterial, error) {
	material := gatewayMaterial{directory: directory}
	err := withGatewayGeneration(directory, func(projection, generation *os.Root) error {
		trust, err := loadGatewayTrust(projection, generation)
		if err != nil {
			return err
		}
		if _, err := loadGatewayIdentities(projection, generation, trust, time.Now()); err != nil {
			return err
		}
		primary, primaryErr := gatewayClientID(projection, generation, "primary.id")
		registration, registrationErr := gatewayClientID(projection, generation, "registration.id")
		for _, idErr := range []error{primaryErr, registrationErr} {
			if idErr != nil && !errors.Is(idErr, os.ErrNotExist) {
				return errors.New("invalid platform gateway OAuth client ID")
			}
		}
		if primaryErr != nil || registrationErr != nil {
			return gatewayClientsPending
		}
		if primary == registration {
			return errors.New("platform gateway OAuth client IDs must be distinct")
		}
		material.trust, material.primaryClient, material.registrationClient = trust, primary, registration
		return nil
	})
	return material, err
}

func (m gatewayMaterial) identities() (gatewayIdentities, error) {
	var identities gatewayIdentities
	err := withGatewayGeneration(m.directory, func(projection, generation *os.Root) error {
		var err error
		identities, err = loadGatewayIdentities(projection, generation, m.trust, time.Now())
		return err
	})
	return identities, err
}

// The kubelet points ..data at a new, immutable generation. Every validation
// reads all three key pairs through one pinned directory before accepting any.
func withGatewayGeneration(directory string, read func(*os.Root, *os.Root) error) error {
	projection, err := os.OpenRoot(directory)
	if err != nil {
		return gatewayMaterialError
	}
	defer projection.Close()
	for range 3 {
		name, err := projection.Readlink("..data")
		if err != nil || !gatewayGeneration.MatchString(name) {
			return gatewayMaterialError
		}
		info, err := projection.Lstat(name)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			if next, _ := projection.Readlink("..data"); next != name {
				continue
			}
			return gatewayMaterialError
		}
		generation, err := projection.OpenRoot(name)
		if err == nil {
			err = gatewayMaterialError
			if opened, statErr := generation.Stat("."); statErr == nil && os.SameFile(info, opened) {
				err = read(projection, generation)
			}
			generation.Close()
		} else {
			err = gatewayMaterialError
		}
		if next, _ := projection.Readlink("..data"); next == name {
			return err
		}
	}
	return gatewayMaterialError
}

func readGatewayFile(projection, generation *os.Root, name string, secret bool, limit int) ([]byte, error) {
	target, err := projection.Readlink(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, gatewayMaterialError
	}
	if target != "..data/"+name {
		return nil, gatewayMaterialError
	}
	info, err := generation.Lstat(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, gatewayMaterialError
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > int64(limit) || info.Mode().Perm()&0022 != 0 {
		return nil, gatewayMaterialError
	}
	if secret {
		switch info.Mode().Perm() {
		case 0400, 0440, 0600, 0640:
		default:
			return nil, gatewayMaterialError
		}
	}
	file, err := generation.Open(name)
	if err != nil {
		return nil, gatewayMaterialError
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || info.Mode() != opened.Mode() {
		return nil, gatewayMaterialError
	}
	raw, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(raw) == 0 || len(raw) > limit {
		clear(raw)
		return nil, gatewayMaterialError
	}
	return raw, nil
}

func gatewayClientID(projection, generation *os.Root, name string) (string, error) {
	raw, err := readGatewayFile(projection, generation, name, false, 64)
	if err != nil {
		return "", err
	}
	id := strings.TrimSuffix(string(raw), "\n")
	if !gatewayOAuthID.MatchString(id) {
		return "", gatewayMaterialError
	}
	return id, nil
}

func loadGatewayTrust(projection, generation *os.Root) (gatewayTrust, error) {
	var trust gatewayTrust
	for _, file := range []struct {
		name string
		pool **x509.CertPool
	}{
		{"backend-ca.crt", &trust.backend}, {"kaname-ca.crt", &trust.kaname},
		{"login-ca.crt", &trust.login}, {"iam-ca.crt", &trust.iam},
	} {
		raw, err := readGatewayFile(projection, generation, file.name, false, 128<<10)
		if err != nil {
			return gatewayTrust{}, errors.New("could not read platform gateway CA bundle")
		}
		*file.pool, err = parseGatewayCA(raw)
		if err != nil {
			return gatewayTrust{}, err
		}
	}
	return trust, nil
}

func parseGatewayCA(raw []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for raw = bytes.TrimSpace(raw); len(raw) != 0; raw = bytes.TrimSpace(raw) {
		if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, gatewayMaterialError
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, gatewayMaterialError
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.BasicConstraintsValid || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, gatewayMaterialError
		}
		pool.AddCert(cert)
		raw = rest
	}
	if pool.Equal(x509.NewCertPool()) {
		return nil, gatewayMaterialError
	}
	return pool, nil
}

func loadGatewayIdentities(projection, generation *os.Root, trust gatewayTrust, now time.Time) (gatewayIdentities, error) {
	roots := [...]*x509.CertPool{trust.backend, trust.login, trust.iam}
	var pairs gatewayIdentities
	for index, profile := range gatewayIdentityProfiles {
		pair, err := readGatewayIdentity(projection, generation, profile, roots[index], now)
		if err != nil {
			return gatewayIdentities{}, err
		}
		for _, other := range pairs[:index] {
			if bytes.Equal(pair.Leaf.RawSubjectPublicKeyInfo, other.Leaf.RawSubjectPublicKeyInfo) {
				return gatewayIdentities{}, errors.New("platform gateway TLS roles require separate keys")
			}
		}
		pairs[index] = pair
	}
	return pairs, nil
}

func readGatewayIdentity(projection, generation *os.Root, profile gatewayIdentityProfile, roots *x509.CertPool, now time.Time) (tls.Certificate, error) {
	raw, err := readGatewayFile(projection, generation, profile.file+".crt", false, 128<<10)
	if err != nil {
		return tls.Certificate{}, gatewayMaterialError
	}
	key, err := readGatewayFile(projection, generation, profile.file+".key", true, 64<<10)
	if err != nil {
		return tls.Certificate{}, gatewayMaterialError
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(raw, key)
	if err != nil || len(pair.Certificate) == 0 {
		return tls.Certificate{}, gatewayMaterialError
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.IsCA || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != profile.usage || len(leaf.UnknownExtKeyUsage) != 0 ||
		!matchesGatewaySAN(leaf, profile) || !now.Before(leaf.NotAfter) {
		return tls.Certificate{}, gatewayMaterialError
	}
	intermediates := x509.NewCertPool()
	last := leaf
	for _, der := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil || last.CheckSignatureFrom(cert) != nil {
			return tls.Certificate{}, gatewayMaterialError
		}
		intermediates.AddCert(cert)
		last = cert
	}
	options := x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{profile.usage},
	}
	if profile.usage == x509.ExtKeyUsageServerAuth {
		options.DNSName = profile.san
	}
	if roots == nil {
		return tls.Certificate{}, gatewayMaterialError
	}
	if _, err := leaf.Verify(options); err != nil {
		return tls.Certificate{}, gatewayMaterialError
	}
	pair.Leaf = leaf
	return pair, nil
}

func matchesGatewaySAN(leaf *x509.Certificate, profile gatewayIdentityProfile) bool {
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var names []asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &names)
		if err != nil || len(rest) != 0 || len(names) != 1 {
			return false
		}
		name := names[0]
		return name.Class == asn1.ClassContextSpecific && name.Tag == profile.tag &&
			!name.IsCompound && string(name.Bytes) == profile.san
	}
	return false
}
