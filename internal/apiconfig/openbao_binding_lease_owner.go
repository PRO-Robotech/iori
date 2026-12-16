// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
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
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

type openBaoBindingLeaseOwnerConfiguration struct {
	Version        int                `json:"version"`
	InstallationID string             `json:"installationId"`
	Listen         ControllerListener `json:"listen"`
	Caller         struct {
		URI        string `json:"uri"`
		SPKISHA256 string `json:"spkiSha256"`
	} `json:"caller"`
	Timeout              Duration  `json:"timeout"`
	Database             Database  `json:"database"`
	WAL                  WALConfig `json:"wal"`
	SigningSeedFile      string    `json:"signingSeedFile"`
	SigningPublicKeyFile string    `json:"signingPublicKeyFile"`
}

// OpenOpenBaoBindingLeaseOwner loads the installation's signing identity
// and exposes it only to the pinned database reference owner over mTLS.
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
	callerPin, err := ownerFingerprint(cfg.Caller.SPKISHA256)
	if cfg.Version != 1 || !installationIDPattern.MatchString(cfg.InstallationID) || timeout <= 0 ||
		timeout > 3*time.Second || !ownerhttp.ValidPeerURI(cfg.Caller.URI) || err != nil || callerPin == ([sha256.Size]byte{}) {
		return nil, nil, errors.New("invalid OpenBao binding lease installation or caller")
	}
	caller := referencemeta.DatabaseOwnerPeer{Role: referencemeta.DatabaseDeclarationRole, URI: cfg.Caller.URI, SPKISHA256: callerPin}
	server, err := databaseOrderMetadataListener(cfg.Listen, []referencemeta.DatabaseOwnerPeer{caller}, timeout)
	if err != nil {
		return nil, nil, err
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
	if err := databaseReferenceSeparateIdentities([]string{caller.URI, walTLS.PeerURI}, callerPin, signingPublic, identities, nil); err != nil {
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
	startup, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	signer, err := dborderowner.OpenOpenBaoBindingLeaseSigner(startup, database, wal, seed)
	if err != nil {
		return nil, nil, err
	}
	if err := signer.ConfirmReadiness(startup); err != nil {
		signer.Close()
		return nil, nil, err
	}
	server.Handler = openBaoBindingLeaseHandler(cfg.InstallationID, caller, timeout, signer.Sign)
	return server, signer.Close, nil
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

func openBaoBindingLeaseHandler(installation string, caller referencemeta.DatabaseOwnerPeer, timeout time.Duration, sign func(context.Context,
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
		if !validOpenBaoLeaseCaller(r.TLS, caller) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		contentTypes := r.Header.Values("Content-Type")
		if len(contentTypes) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
			http.Error(w, "expected JSON", http.StatusUnsupportedMediaType)
			return
		}
		media, params, err := mime.ParseMediaType(contentTypes[0])
		if err != nil || media != "application/json" ||
			(len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8"))) {
			http.Error(w, "expected JSON", http.StatusUnsupportedMediaType)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		var request dborderowner.OpenBaoBindingFenceRequest
		if err != nil || json.Unmarshal(raw, &request) != nil {
			http.Error(w, "invalid lease request", http.StatusBadRequest)
			return
		}
		canonical, err := json.Marshal(request)
		if err != nil || !bytes.Equal(raw, canonical) || request.Enrollment.Enrollment.Read.Scope.InstallationID != installation {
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
		case !validOpenBaoLeaseCaller(r.TLS, caller):
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(signed)
		}
	})
}

func validOpenBaoLeaseCaller(state *tls.ConnectionState, caller referencemeta.DatabaseOwnerPeer) bool {
	if state == nil || state.Version != tls.VersionTLS13 || !ownerhttp.PeerValidAt(*state, time.Now()) {
		return false
	}
	leaf := state.PeerCertificates[0]
	return sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == caller.SPKISHA256 && ownerhttp.MatchesPeerURI(leaf, caller.URI)
}
