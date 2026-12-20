// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type openBaoBindingLeaseOwnerConfiguration struct {
	Version               int                                  `json:"version"`
	InstallationID        string                               `json:"installationId"`
	Listen                ControllerListener                   `json:"listen"`
	Caller                openBaoLeaseCallerConfiguration      `json:"caller"`
	WorkloadBindingCaller *openBaoLeaseCallerConfiguration     `json:"workloadBindingCaller,omitempty"`
	DataCaller            *openBaoDataLeaseCallerConfiguration `json:"dataCaller,omitempty"`
	Timeout               Duration                             `json:"timeout"`
	Database              Database                             `json:"database"`
	WAL                   WALConfig                            `json:"wal"`
	SigningSeedFile       string                               `json:"signingSeedFile"`
	SigningPublicKeyFile  string                               `json:"signingPublicKeyFile"`
}

type openBaoLeaseCallerConfiguration struct {
	URI            string `json:"uri"`
	SPKISHA256     string `json:"spkiSha256,omitempty"`
	SPKISHA256File string `json:"spkiSha256File,omitempty"`
}

type openBaoDataLeaseCallerConfiguration struct {
	URI            string `json:"uri"`
	SPKISHA256     string `json:"spkiSha256,omitempty"`
	SPKISHA256File string `json:"spkiSha256File,omitempty"`
	ClientCAFile   string `json:"clientCAFile,omitempty"`
}

const (
	leasePinMount   = "/var/run/iori/openbao-binding-lease/"
	leaseReaderURI  = "spiffe://iori-kind.local/database-reference/lease"
	leaseProxyURI   = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-database-"
	leaseBindingPin = "iori-proxy-to-database-binding-lease-client.spki.sha256"
	leaseDataPin    = "iori-proxy-to-database-data-lease-client.spki.sha256"
)

func (c openBaoLeaseCallerConfiguration) peer(role referencemeta.DatabaseOwnerRole, uri, key string) (referencemeta.DatabaseOwnerPeer, error) {
	value := c.SPKISHA256
	if c.SPKISHA256File != "" {
		if c.URI != uri || value != "" || c.SPKISHA256File != leasePinMount+key {
			return referencemeta.DatabaseOwnerPeer{}, errors.New("invalid projected OpenBao binding lease caller")
		}
		var err error
		value, err = readProjectedLeasePin(c.SPKISHA256File)
		if err != nil {
			return referencemeta.DatabaseOwnerPeer{}, err
		}
	}
	pin, err := ownerFingerprint(value)
	if err != nil || pin == ([sha256.Size]byte{}) || !ownerhttp.ValidPeerURI(c.URI) {
		return referencemeta.DatabaseOwnerPeer{}, errors.New("invalid OpenBao binding lease caller")
	}
	return referencemeta.DatabaseOwnerPeer{Role: role, URI: c.URI, SPKISHA256: pin}, nil
}

func readProjectedLeasePin(path string) (string, error) {
	raw, err := readMaterial(path, sha256.Size*2, false)
	if err != nil {
		return "", errors.New("could not read the projected OpenBao lease caller pin")
	}
	value := string(raw)
	if _, valid := canonicalPublicPin(value, false); !valid {
		return "", errors.New("invalid projected OpenBao lease caller pin")
	}
	return value, nil
}

// OpenOpenBaoBindingLeaseOwner exposes the installation's signing identity
// over mTLS to enrolled binding readers and the separate data broker.
func OpenOpenBaoBindingLeaseOwner(ctx context.Context, path string) (*http.Server, func(), error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not read OpenBao binding lease configuration")
	}
	defer clear(raw)
	var cfg openBaoBindingLeaseOwnerConfiguration
	if err := decodeStrictJSON(raw, &cfg, "OpenBao binding lease configuration"); err != nil {
		return nil, nil, err
	}
	timeout := cfg.Timeout.Value()
	if cfg.Version != 1 || !installationIDPattern.MatchString(cfg.InstallationID) || timeout <= 0 || timeout > 3*time.Second {
		return nil, nil, errors.New("invalid OpenBao binding lease installation or caller")
	}
	callerURI, callerPin := leaseReaderURI, "d5-lease-client.spki.sha256"
	if cfg.Caller.URI == leaseProxyURI+"binding-lease" {
		if cfg.Caller.SPKISHA256File == "" || cfg.WorkloadBindingCaller != nil || cfg.DataCaller == nil || cfg.DataCaller.SPKISHA256File == "" {
			return nil, nil, errors.New("the managed OpenBao binding lease requires separate projected binding and data callers")
		}
		callerURI, callerPin = cfg.Caller.URI, leaseBindingPin
	}
	caller, err := cfg.Caller.peer(referencemeta.DatabaseDeclarationRole, callerURI, callerPin)
	if err != nil {
		return nil, nil, errors.New("invalid OpenBao binding lease installation or caller")
	}
	peers := []referencemeta.DatabaseOwnerPeer{caller}
	if cfg.WorkloadBindingCaller != nil {
		workload, err := cfg.WorkloadBindingCaller.peer(referencemeta.DatabaseDeclarationRole,
			leaseProxyURI+"binding-lease", leaseBindingPin)
		if err != nil || workload.URI == caller.URI || workload.SPKISHA256 == caller.SPKISHA256 {
			return nil, nil, errors.New("OpenBao binding lease requires a separate enrolled workload caller")
		}
		peers = append(peers, workload)
	}
	bindingCallers := peers
	var dataCaller referencemeta.DatabaseOwnerPeer
	var dataCAFile string
	if cfg.DataCaller != nil {
		dataProfile := openBaoLeaseCallerConfiguration{URI: cfg.DataCaller.URI, SPKISHA256: cfg.DataCaller.SPKISHA256,
			SPKISHA256File: cfg.DataCaller.SPKISHA256File}
		dataCaller, err = dataProfile.peer(referencemeta.DatabaseVerifierRole,
			leaseProxyURI+"data-lease", leaseDataPin)
		if err != nil {
			return nil, nil, errors.New("OpenBao data lease requires a separate enrolled caller")
		}
		for _, binding := range bindingCallers {
			if dataCaller.URI == binding.URI || dataCaller.SPKISHA256 == binding.SPKISHA256 {
				return nil, nil, errors.New("OpenBao data lease requires a separate enrolled caller")
			}
		}
		peers = append(peers, dataCaller)
		dataCAFile = cfg.DataCaller.ClientCAFile
	}
	server, err := openBaoBindingLeaseListener(cfg.Listen, peers, dataCAFile, timeout)
	if err != nil {
		return nil, nil, err
	}
	walTLS, err := (ReferenceOwner{Owner: cfg.WAL.Owner, Timeout: cfg.WAL.Timeout}).load()
	if err != nil {
		return nil, nil, err
	}
	seed, signingPublic, err := loadD5LeaseSigningKey(cfg.SigningSeedFile, cfg.SigningPublicKeyFile)
	if err != nil {
		return nil, nil, err
	}
	defer clear(seed)
	identities := []vaultRouteIdentity{
		{&server.TLSConfig.Certificates[0], x509.ExtKeyUsageServerAuth},
		{&walTLS.ClientCertificate, x509.ExtKeyUsageClientAuth},
	}
	reserved := []string{caller.URI, walTLS.PeerURI}
	var extraPins [][sha256.Size]byte
	for _, peer := range peers[1:] {
		reserved = append(reserved, peer.URI)
		extraPins = append(extraPins, peer.SPKISHA256)
	}
	if err := databaseReferenceSeparateIdentities(reserved, caller.SPKISHA256, signingPublic, identities, extraPins); err != nil {
		return nil, nil, errors.New("OpenBao binding lease requires independent transport and signing identities")
	}
	wal, err := walauthority.New(walauthority.Config{InstallationID: cfg.InstallationID, Profile: cfg.WAL.Profile,
		Origin: walTLS.Origin, PeerURI: walTLS.PeerURI, ClientCertificate: walTLS.ClientCertificate, RootCAs: walTLS.RootCAs, Timeout: walTLS.Timeout})
	if err != nil {
		return nil, nil, err
	}
	database, err := cfg.Database.Load()
	if err != nil {
		return nil, nil, err
	}
	var signer *dborderowner.OpenBaoBindingLeaseSigner
	if err := waitForBindingLeaseRegistry(ctx, func(attempt context.Context) error {
		candidate, err := dborderowner.OpenOpenBaoBindingLeaseSigner(attempt, database, wal, seed)
		if err != nil {
			return err
		}
		if err := candidate.ConfirmReadiness(attempt); err != nil {
			candidate.Close()
			return err
		}
		if err := attempt.Err(); err != nil {
			candidate.Close()
			return err
		}
		signer = candidate
		return nil
	}); err != nil {
		return nil, nil, err
	}
	metadata := openBaoBindingLeaseHandler(cfg.InstallationID, bindingCallers, timeout, signer.Sign)
	var data http.Handler
	if cfg.DataCaller != nil {
		data = openBaoDataLeaseHandler(cfg.InstallationID, dataCaller, timeout, func(scope dborderowner.Scope) (databaseDataLeaseRegistry, error) {
			// Only the enrolled broker can select a scope within this installation.
			// The signer matches the exact coordinates against the active registry.
			return signer.DatabaseData(scope)
		})
	}
	server.Handler = openBaoBindingLeaseRoutes(metadata, data)
	return server, signer.Close, nil
}

// PostgreSQL and the signer start in the same Helm release. The proxy
// publishes WAL admission before opening the signer's SQL path. Retry the
// read-only registry probe, never a signing operation or a policy denial.
func waitForBindingLeaseRegistry(ctx context.Context, probe func(context.Context) error) error {
	startup, stop := context.WithTimeout(ctx, 4*time.Minute)
	defer stop()
	for attempts := 1; ; attempts++ {
		if err := startup.Err(); err != nil {
			return err
		}
		attempt, cancel := context.WithTimeout(startup, 8*time.Second)
		err := probe(attempt)
		cancel()
		if err == nil || !errors.Is(err, dborderowner.ErrUnavailable) {
			return err
		}
		if attempts == 1 || attempts%10 == 0 {
			slog.Info("Waiting for the binding lease registry and WAL admission", "attempt", attempts)
		}
		select {
		case <-startup.Done():
			return startup.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func openBaoBindingLeaseListener(listen ControllerListener, peers []referencemeta.DatabaseOwnerPeer, dataCAFile string, timeout time.Duration) (*http.Server, error) {
	server, err := databaseOrderMetadataListener(listen, peers, timeout)
	if err != nil {
		return nil, err
	}
	if dataCAFile != "" {
		raw, err := readMaterial(dataCAFile, maxCertificateSize, false)
		if err != nil || !server.TLSConfig.ClientCAs.AppendCertsFromPEM(raw) {
			return nil, errors.New("could not load the OpenBao data lease caller CA")
		}
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	verifyEnrolledPeer := server.TLSConfig.VerifyConnection
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		now := time.Now()
		for _, chain := range state.VerifiedChains {
			if ownerhttp.CertificateChainValidAt(chain, now) {
				return verifyEnrolledPeer(state)
			}
		}
		return errors.New("OpenBao binding lease peer certificate is outside its validity interval")
	}
	return server, nil
}

func openBaoBindingLeaseRoutes(metadata, data http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.RequestURI() {
		case DatabaseReferenceLeasePath:
			metadata.ServeHTTP(w, r)
			return
		case DatabaseDataEnrollmentPath, DatabaseDataLeasePath:
			if data != nil {
				data.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		http.NotFound(w, r)
	})
}

func loadD5LeaseSigningKey(seedFile, publicFile string) ([]byte, ed25519.PublicKey, error) {
	public, err := loadD5LeasePublicKey(publicFile)
	if err != nil {
		return nil, nil, err
	}
	seed, err := readMaterial(seedFile, ed25519.SeedSize, true)
	if err != nil || len(seed) != ed25519.SeedSize || ([ed25519.SeedSize]byte)(seed) == ([ed25519.SeedSize]byte{}) {
		clear(seed)
		return nil, nil, errors.New("OpenBao binding lease requires a protected Ed25519 seed")
	}
	signingKey := ed25519.NewKeyFromSeed(seed)
	defer clear(signingKey)
	if !public.Equal(signingKey.Public()) {
		clear(seed)
		return nil, nil, errors.New("OpenBao binding lease seed differs from the installed public key")
	}
	return seed, public, nil
}

func loadD5LeasePublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := readMaterial(path, 43, false)
	if err != nil {
		return nil, errors.New("could not read the D5 lease public key")
	}
	public, err := decodeProofKey(string(raw))
	if err != nil || ([ed25519.PublicKeySize]byte)(public) == ([ed25519.PublicKeySize]byte{}) {
		return nil, errors.New("invalid D5 lease public key")
	}
	return public, nil
}

func openBaoBindingLeaseHandler(installation string, callers []referencemeta.DatabaseOwnerPeer, timeout time.Duration, sign func(context.Context,
	dborderowner.OpenBaoBindingFenceRequest) (dborderowner.OpenBaoBindingSignedFenceLease, error),
) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.RequestURI() != DatabaseReferenceLeasePath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !validOpenBaoLeaseCaller(r.TLS, callers...) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		raw, ok := readOpenBaoLeaseRequest(w, r, 64<<10)
		if !ok {
			return
		}
		var request dborderowner.OpenBaoBindingFenceRequest
		if !decodeOpenBaoLeaseJSON(raw, &request) || request.Enrollment.Enrollment.Read.Scope.InstallationID != installation {
			http.Error(w, "invalid lease request", http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		signed, err := sign(ctx, request)
		switch {
		case errors.Is(err, dborderowner.ErrInvalid):
			http.Error(w, "invalid lease request", http.StatusBadRequest)
		case errors.Is(err, dborderowner.ErrDenied):
			http.Error(w, "lease denied", http.StatusForbidden)
		case err != nil:
			http.Error(w, "lease authority unavailable", http.StatusServiceUnavailable)
		case !validOpenBaoLeaseCaller(r.TLS, callers...):
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(signed)
		}
	})
}

func readOpenBaoLeaseRequest(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	contentTypes := r.Header.Values("Content-Type")
	if len(contentTypes) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		http.Error(w, "expected JSON", http.StatusUnsupportedMediaType)
		return nil, false
	}
	media, params, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || media != "application/json" ||
		(len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8"))) {
		http.Error(w, "expected JSON", http.StatusUnsupportedMediaType)
		return nil, false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		http.Error(w, "invalid lease request", http.StatusBadRequest)
		return nil, false
	}
	return raw, true
}

func validOpenBaoLeaseCaller(state *tls.ConnectionState, callers ...referencemeta.DatabaseOwnerPeer) bool {
	if state == nil || state.Version != tls.VersionTLS13 || !ownerhttp.PeerValidAt(*state, time.Now()) {
		return false
	}
	leaf := state.PeerCertificates[0]
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	for _, caller := range callers {
		if pin == caller.SPKISHA256 && ownerhttp.MatchesPeerURI(leaf, caller.URI) {
			return true
		}
	}
	return false
}
