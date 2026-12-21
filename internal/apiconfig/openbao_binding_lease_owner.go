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
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type openBaoBindingLeaseOwnerConfiguration struct {
	Version              int                                 `json:"version"`
	InstallationID       string                              `json:"installationId"`
	Listen               ControllerListener                  `json:"listen"`
	Caller               openBaoLeaseCallerConfiguration     `json:"caller"`
	DataCaller           openBaoDataLeaseCallerConfiguration `json:"dataCaller"`
	Timeout              Duration                            `json:"timeout"`
	Database             Database                            `json:"database"`
	WAL                  WALConfig                           `json:"wal"`
	SigningSeedFile      string                              `json:"signingSeedFile"`
	SigningPublicKeyFile string                              `json:"signingPublicKeyFile"`
}

type openBaoLeaseCallerConfiguration struct {
	URI            string `json:"uri"`
	SPKISHA256File string `json:"spkiSha256File"`
}

type openBaoDataLeaseCallerConfiguration struct {
	URI            string `json:"uri"`
	SPKISHA256File string `json:"spkiSha256File"`
	ClientCAFile   string `json:"clientCAFile,omitempty"`
}

const (
	leasePinMount   = "/var/run/iori/openbao-binding-lease/"
	leaseProxyURI   = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-database-"
	leaseBindingURI = leaseProxyURI + "binding-lease"
	leaseDataURI    = leaseProxyURI + "data-lease"
	leaseBindingPin = "iori-proxy-to-database-binding-lease-client.spki.sha256"
	leaseDataPin    = "iori-proxy-to-database-data-lease-client.spki.sha256"
)

func openBaoLeasePeer(role referencemeta.DatabaseOwnerRole, uri, path string, readPin func(string) (string, error)) (referencemeta.DatabaseOwnerPeer, error) {
	value, err := readPin(path)
	if err != nil {
		return referencemeta.DatabaseOwnerPeer{}, err
	}
	pin, valid := canonicalPublicPin(value, false)
	if !valid {
		return referencemeta.DatabaseOwnerPeer{}, errors.New("invalid projected OpenBao lease caller pin")
	}
	return referencemeta.DatabaseOwnerPeer{Role: role, URI: uri, SPKISHA256: pin}, nil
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
// over mTLS to the enrolled proxy binding caller and the separate data broker.
func OpenOpenBaoBindingLeaseOwner(ctx context.Context, path string) (*http.Server, func(), error) {
	return openOpenBaoBindingLeaseOwner(ctx, path, readProjectedLeasePin)
}

func openOpenBaoBindingLeaseOwner(ctx context.Context, path string, readPin func(string) (string, error)) (*http.Server, func(), error) {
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
	if cfg.Caller.URI != leaseBindingURI || cfg.Caller.SPKISHA256File != leasePinMount+leaseBindingPin ||
		cfg.DataCaller.URI != leaseDataURI || cfg.DataCaller.SPKISHA256File != leasePinMount+leaseDataPin {
		return nil, nil, errors.New("the OpenBao binding lease requires separate projected binding and data callers")
	}
	binding, err := openBaoLeasePeer(referencemeta.DatabaseDeclarationRole, cfg.Caller.URI, cfg.Caller.SPKISHA256File, readPin)
	if err != nil {
		return nil, nil, err
	}
	dataCaller, err := openBaoLeasePeer(referencemeta.DatabaseVerifierRole, cfg.DataCaller.URI, cfg.DataCaller.SPKISHA256File, readPin)
	if err != nil {
		return nil, nil, err
	}
	if dataCaller.SPKISHA256 == binding.SPKISHA256 {
		return nil, nil, errors.New("OpenBao data lease requires a separate enrolled caller")
	}
	peers := []referencemeta.DatabaseOwnerPeer{binding, dataCaller}
	server, err := openBaoBindingLeaseListener(cfg.Listen, peers, cfg.DataCaller.ClientCAFile, timeout)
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
	reserved := []string{binding.URI, walTLS.PeerURI, dataCaller.URI}
	if err := databaseReferenceSeparateIdentities(reserved, binding.SPKISHA256, signingPublic, identities, [][sha256.Size]byte{dataCaller.SPKISHA256}); err != nil {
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
	if !store.InstalledDatabaseLogin(database, store.ContractBindingLease.Login()) {
		return nil, nil, errors.New("the binding lease signer requires its installed PostgreSQL mTLS login")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	signer, err := dborderowner.OpenOpenBaoBindingLeaseSigner(ctx, database, wal, seed)
	if err != nil {
		return nil, nil, err
	}
	metadata := openBaoBindingLeaseHandler(cfg.InstallationID, []referencemeta.DatabaseOwnerPeer{binding}, timeout, signer.Sign)
	data := openBaoDataLeaseHandler(cfg.InstallationID, dataCaller, timeout, func(scope dborderowner.Scope) (databaseDataLeaseRegistry, error) {
		// Only the enrolled broker can select a scope within this installation.
		// The signer matches the exact coordinates against the active registry.
		return signer.DatabaseData(scope)
	})
	server.Handler = openBaoBindingLeaseRoutes(metadata, data)
	return server, signer.Close, nil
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
