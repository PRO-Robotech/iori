// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"maps"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const cnpgKindCaptureCaller = dbordereffect.CNPGKindQualificationVerifierURI

// The CNPG installation precedes Iori. Its reader may be ready to witness the
// empty audit stream while both Iori clients are still absent. Neither route
// accepts requests until one complete generation of peer identities exists.
type cnpgKindReader struct {
	audit            *cnpgAuditCutAuthority
	local            map[string]string
	load             func() (map[string]string, error)
	readProfile      func() ([]byte, error)
	mu               sync.Mutex
	pinned           map[string]string
	capture          http.Handler
	qualify          dbordereffect.CaptureCNPGQualificationDryRun
	metadataKey      ed25519.PrivateKey
	material         func(context.Context, cnpgKindMaterialQuery) (cnpgKindMaterialEvidence, error)
	grants           *cnpgMaterialGrants
	grantRead        *AssignmentDatabaseQualificationReadConfig
	migrationMachine dbordereffect.ReadCNPGMigrationMachineTLS
}

func installCNPGKindReader(server *http.Server, a *cnpgAuditCutAuthority, local map[string]string) *cnpgKindReader {
	r := &cnpgKindReader{audit: a, local: local, load: func() (map[string]string, error) {
		return loadProjectedPublicPinValues(kindQualificationCapturePublicMount, kindQualificationCapturePublicPins[:])
	}, readProfile: func() ([]byte, error) { return readMaterial(cnpgKindAuditProfile+"capture.json", maxConfigSize, false) }}
	server.TLSConfig.VerifyConnection = r.verify
	server.TLSConfig.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		pair, err := loadAdmissionKeyPair(cnpgKindAuditTLS+"reader.crt", cnpgKindAuditTLS+"reader.key")
		if err != nil {
			return nil, dborderowner.ErrUnavailable
		}
		pin, err := cnpgKindObservedPin(pair, cnpgKindReaderServerURI, x509.ExtKeyUsageServerAuth)
		if err != nil || pin != local["reader-server.spki.sha256"] || pair.Leaf.VerifyHostname("iori-cnpg-qualification-capture.prt-cnpg.svc.cluster.local") != nil {
			return nil, dborderowner.ErrDenied
		}
		return &pair, nil
	}
	server.TLSConfig.Certificates = nil
	server.SetKeepAlivesEnabled(false)
	server.Protocols = new(http.Protocols)
	server.Protocols.SetHTTP1(true)
	server.Handler = r
	return r
}

func (r *cnpgKindReader) enrolled() (map[string]string, error) {
	pins, err := r.load()
	if err != nil || len(pins) != len(kindQualificationCapturePublicPins) {
		return nil, dborderowner.ErrUnavailable
	}
	seen := map[string]bool{}
	for _, val := range r.local {
		seen[val] = true
	}
	for _, field := range kindQualificationCapturePublicPins {
		val := pins[field]
		if cnpgAuditSHA256(val) == ([sha256.Size]byte{}) || seen[val] {
			return nil, dborderowner.ErrDenied
		}
		seen[val] = true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pinned == nil {
		r.pinned = maps.Clone(pins)
	}
	if !maps.Equal(pins, r.pinned) {
		return nil, dborderowner.ErrDenied
	}
	return r.pinned, nil
}

func (r *cnpgKindReader) verify(state tls.ConnectionState) error {
	// VerifyConnection runs before Go marks a handshake complete. The TLS
	// stack already verified each chain against the mounted client CA.
	if len(state.VerifiedChains) == 0 {
		return dborderowner.ErrDenied
	}
	pins, err := r.enrolled()
	if err != nil {
		return err
	}
	if !databaseOwnerPeerIdentity(cnpgKindReaderURI, cnpgAuditSHA256(pins[kindQualificationReadCallerPin]), &state) &&
		!databaseOwnerPeerIdentity(cnpgKindCaptureCaller, cnpgAuditSHA256(pins[kindQualificationIssuerCallerPin]), &state) {
		return dborderowner.ErrDenied
	}
	return nil
}

func (r *cnpgKindReader) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !r.audit.publicationReady() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	pins, err := r.enrolled()
	if err != nil || req.TLS == nil || !ownerhttp.PeerValidAt(*req.TLS, time.Now()) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if req.URL.Path == assignmentCNPGMigrationBrokerPath || req.URL.Path == assignmentCNPGMaterialPath {
		verifier := databaseOwnerPeerIdentity(cnpgKindCaptureCaller, cnpgAuditSHA256(pins[kindQualificationIssuerCallerPin]), req.TLS)
		reader := databaseOwnerPeerIdentity(cnpgKindReaderURI, cnpgAuditSHA256(pins[kindQualificationReadCallerPin]), req.TLS)
		allowed := req.URL.Path == assignmentCNPGMaterialPath && reader ||
			req.URL.Path == assignmentCNPGMigrationBrokerPath && verifier
		if !allowed {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		handler, err := r.openCapture(req.Context(), pins)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		handler.ServeHTTP(w, req)
		return
	}
	port := cnpgAuditPortFile{PeerURI: cnpgKindReaderURI, PeerSPKI: pins[kindQualificationReadCallerPin]}
	port.protect(cnpgKindAuditTimeout, http.HandlerFunc(r.audit.serveReader)).ServeHTTP(w, req)
}

func (r *cnpgKindReader) openCapture(ctx context.Context, pins map[string]string) (http.Handler, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.capture != nil {
		return r.capture, nil
	}
	raw, err := r.readProfile()
	if err != nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	defer clear(raw)
	var profile databaseQualificationCaptureEnrollment
	if err := decodeStrictJSON(raw, &profile, "CNPG qualification capture"); err != nil {
		return nil, err
	}
	p, err := profile.resolveKindPublicReferencesWithLoader(raw, r.audit.epoch.Namespace.Scope.InstallationID, func() (map[string]string, error) { return pins, nil })
	if err != nil {
		return nil, err
	}
	caller, err := p.Caller.peer()
	if err != nil || caller.URI != cnpgKindCaptureCaller || caller.SPKISHA256 != cnpgAuditSHA256(pins[kindQualificationIssuerCallerPin]) ||
		p.CNPGFile != cnpgKindAuditProfile+"cnpg.json" || p.CaptureSeedFile != cnpgKindAuditTLS+"capture.key" ||
		p.DryRunTokenFile != cnpgKindAuditKube+"token" || p.Read.CapturePublicKeyFile != cnpgKindAuditProfile+"capture.ed25519" {
		return nil, dborderowner.ErrDenied
	}
	cnpg, err := LoadAssignmentDatabaseCNPG(p.CNPGFile)
	if err != nil {
		return nil, err
	}
	if cnpg.file.Kubernetes.Origin != r.audit.epoch.APIServer.Origin || cnpg.serverPin != r.audit.epoch.APIServer.SPKISHA256 ||
		cnpg.file.Kubernetes.NamespaceUID != r.audit.epoch.Namespace.NamespaceUID {
		return nil, dborderowner.ErrDenied
	}
	if r.grants == nil {
		return nil, dborderowner.ErrUnavailable
	}
	p.materialGrants = r.grants
	grantRead, err := p.openServerMetadata(r.audit, caller)
	if err != nil {
		return nil, err
	}
	cfg, err := p.openCaptureConfig(r.audit, cnpgKindAuditFile, caller)
	if err != nil {
		return nil, err
	}
	qualify, err := openAssignmentDatabaseQualificationCapture(cfg, true)
	if err != nil {
		return nil, err
	}
	if !p.ServerMetadata {
		return nil, dborderowner.ErrDenied
	}

	materialReader := AssignmentDatabaseQualificationPeer{URI: cnpgKindReaderURI, SPKISHA256: cnpgAuditSHA256(pins[kindQualificationReadCallerPin])}
	provenance := cnpgMaterialProvenance{password: r.audit.confirmRuntimePasswordWriter, tenantTLS: grantRead.CNPG.confirmTenantTLSGuards}
	material, err := p.protectedMaterialHandler(r.audit, grantRead, materialReader, provenance)
	if err != nil {
		return nil, err
	}
	var migrationBroker http.Handler = http.NotFoundHandler()
	if cnpg.file.Migration != nil {
		if os.Getenv(kindidentity.CNPGMigrationHolderEnabledEnv) != "true" {
			migrationBroker = p.protectedMigrationBrokerHandler(r.audit, caller)
		}
		r.migrationMachine = func(ctx context.Context, db dbordereffect.CNPGMigrationDatabase) (dbordereffect.CNPGMigrationMachineTLS, error) {
			if !r.audit.armed(ctx) {
				return dbordereffect.CNPGMigrationMachineTLS{}, dborderowner.ErrUnavailable
			}
			pem, err := p.readMigrationBroker(ctx, r.audit, grantRead, db)
			defer clear(pem.TLSKey)
			if err != nil {
				return dbordereffect.CNPGMigrationMachineTLS{}, err
			}
			return pem.MachineTLS(db)
		}
	}
	metadataKey, err := qualificationSigningKey(cfg.Read.CNPG, caller, cfg.Read.CapturePublicKey, cfg.CaptureSeedFile)
	if err != nil {
		return nil, err
	}
	r.grantRead, r.qualify, r.metadataKey = &grantRead, qualify, metadataKey
	r.material = func(ctx context.Context, query cnpgKindMaterialQuery) (cnpgKindMaterialEvidence, error) {
		return p.readMaterialEvidence(ctx, r.audit, grantRead, query, provenance)
	}
	r.capture = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case assignmentCNPGMaterialPath:
			material.ServeHTTP(w, req)
		case assignmentCNPGMigrationBrokerPath:
			migrationBroker.ServeHTTP(w, req)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	return r.capture, nil
}

func (r *cnpgKindReader) localMigrationMachineTLS(ctx context.Context, database dbordereffect.CNPGMigrationDatabase) (
	dbordereffect.CNPGMigrationMachineTLS, error,
) {
	var empty dbordereffect.CNPGMigrationMachineTLS
	pins, err := r.enrolled()
	if err != nil {
		return empty, err
	}
	if _, err := r.openCapture(ctx, pins); err != nil {
		return empty, err
	}
	r.mu.Lock()
	read := r.migrationMachine
	r.mu.Unlock()
	if read == nil {
		return empty, dborderowner.ErrDenied
	}
	return read(ctx, database)
}

func (r *cnpgKindReader) captureInstalledQualification(ctx context.Context, request dbordereffect.CNPGQualificationRequest) (dbordereffect.SignedCNPGQualificationCapture, error) {
	var empty dbordereffect.SignedCNPGQualificationCapture
	if !r.audit.armed(ctx) {
		return empty, dborderowner.ErrUnavailable
	}
	pins, err := r.enrolled()
	if err != nil {
		return empty, err
	}
	if _, err := r.openCapture(ctx, pins); err != nil {
		return empty, err
	}
	r.mu.Lock()
	capture := r.qualify
	r.mu.Unlock()
	if capture == nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	return capture(ctx, request, nil)
}

// Confirm uses the same independently authenticated API and SQL/WAL read
// authorities as the capture path. Its state read never requests a Secret grant.
func (r *cnpgKindReader) confirmMaterialGrant(ctx context.Context, intent cnpgMaterialGrantIntent,
	actor dbordereffect.WriterIdentity,
) (time.Time, error) {
	r.mu.Lock()
	config := r.grantRead
	r.mu.Unlock()
	if config == nil || config.CNPG.qualificationActor() != actor ||
		intent.namespace != config.CNPG.namespace(intent.order.Key.Scope, config.Registry.ClusterID) ||
		intent.migration != (config.CNPG.file.Migration != nil) || !r.audit.armed(ctx) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	state, profiles, err := config.materialState(ctx, intent.order)
	if err != nil {
		return time.Time{}, err
	}
	defer state.Close()
	defer profiles.CloseIdleConnections()
	fact, _, err := state.ReadForMaterialGrant(ctx, intent.order)
	if err != nil || fact.Namespace != intent.namespace || ctx.Err() != nil {
		return time.Time{}, dborderowner.ErrDenied
	}
	switch intent.purpose {
	case cnpgMaterialTLSGrant:
		if fact.Closed {
			return time.Time{}, dborderowner.ErrDenied
		}
	case cnpgMaterialBindingGrant:
		if !fact.Frozen || fact.Closed {
			return time.Time{}, dborderowner.ErrDenied
		}
	case cnpgMaterialMigrationGrant:
		if !intent.migration || !fact.Frozen {
			return time.Time{}, dborderowner.ErrDenied
		}
	case cnpgMaterialReplicaGrant, cnpgMaterialBrokerGrant:
		if !intent.migration || fact.Closed && !fact.Frozen {
			return time.Time{}, dborderowner.ErrDenied
		}
	default:
		return time.Time{}, dborderowner.ErrDenied
	}
	// A closed order can be checked by the existing migration drain, which
	// uses the machine certificate to revoke PostgreSQL sessions.
	return state.ValidUntil(), nil
}
