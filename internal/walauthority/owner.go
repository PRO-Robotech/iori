// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/corelib/httpbody"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	confirmCatchupBudget     = 300 * time.Millisecond
	kindConfirmCatchupBudget = 750 * time.Millisecond
	maxPinnedOwnerCallers    = 7
)

const (
	QualificationCaptureRole = "qualificationCapture"
	QualificationCaptureURI  = "spiffe://iori-kind.local/ns/prt-cnpg/sa/iori-cnpg-qualification-wal"
	MigrationStageIssuerRole = "migrationStageIssuer"
	MigrationStageIssuerURI  = "spiffe://iori-kind.local/ns/prt-openbao/sa/openbao-platform-database"
)

// OwnerConfig scopes read-only verification to an installation and trusted
// caller identities. Additional callers need an exact URI and leaf key pin.
type OwnerConfig struct {
	InstallationID string
	Profile        Profile
	CallerURI      string
	AllowedCallers []OwnerCaller
	Timeout        time.Duration
	Activity       *OwnerActivity // Optional diagnostics for the Kind profile.
}

type OwnerCaller struct {
	URI        string
	SPKISHA256 [sha256.Size]byte
	Role       string // Optional fixed label for diagnostic counts.
}

// WorkloadPlanCallerRole identifies the dedicated external plan owner.
const WorkloadPlanCallerRole = "workloadPlan"

// ValidPinnedCallerRole reports whether name is an installed additional role.
func ValidPinnedCallerRole(name string) bool {
	switch name {
	case "proxy", "assignmentController", WorkloadPlanCallerRole, "leaseSigner", "vaultRoute",
		"vaultWorkloadGuard", "projectionProof", "projectionReconciler", "workloadFenceReadback", "workloadReadback", QualificationCaptureRole, MigrationStageIssuerRole:
		return true
	default:
		return false
	}
}

type walOwner struct {
	*walPublication
	*walVerification
}

type walVerification struct {
	installationID string
	profile        Profile
	timeout        time.Duration
	reader         AdmissionReader
	observer       StreamObserver
	kindBackend    *kindOwnerBackend
	readiness      *ownerReadiness

	mu         sync.Mutex
	latest     Admission
	generation uint64
	usable     bool
}

type walPublication struct {
	config   OwnerConfig
	lifetime context.Context
	respond  func(context.Context, wireRequest) ([]byte, error)
}

// NewOwner constructs the read-only WAL verification handler. The server must
// require and verify client certificates against the installation's trusted
// client CA and bound HTTP header and body read times.
func NewOwner(config OwnerConfig, reader AdmissionReader, observer StreamObserver) (http.Handler, error) {
	owner, err := newOwnerWithBackend(config, reader, observer)
	if err != nil {
		return nil, err
	}
	return owner, nil
}

func newOwnerWithBackend(config OwnerConfig, reader AdmissionReader, observer StreamObserver) (*walOwner, error) {
	if reader == nil || observer == nil {
		return nil, errInvalidConfig
	}
	api, err := newWALPublication(config)
	if err != nil {
		return nil, err
	}
	verifier := &walVerification{
		installationID: config.InstallationID, profile: config.Profile, timeout: api.config.Timeout,
		reader: reader, observer: observer,
	}
	api.respond = verifier.respondLocal
	return &walOwner{walPublication: api, walVerification: verifier}, nil
}

func newWALPublication(config OwnerConfig) (*walPublication, error) {
	if config.Timeout == 0 {
		config.Timeout = defaultTimeout
	}
	if !wireID.MatchString(config.InstallationID) || !config.Profile.Valid() ||
		!ownerhttp.ValidPeerURI(config.CallerURI) || config.CallerURI == QualificationCaptureURI || config.CallerURI == MigrationStageIssuerURI ||
		config.Timeout < 0 || config.Timeout > maxTimeout {
		return nil, errInvalidConfig
	}
	if len(config.AllowedCallers) > maxPinnedOwnerCallers+1 {
		return nil, errInvalidConfig
	}
	seenURIs := map[string]bool{config.CallerURI: true}
	seenPins := make(map[[sha256.Size]byte]bool, len(config.AllowedCallers))
	for _, caller := range config.AllowedCallers {
		capture := caller.Role == QualificationCaptureRole
		migration := caller.Role == MigrationStageIssuerRole
		if !ownerhttp.ValidPeerURI(caller.URI) || caller.SPKISHA256 == ([sha256.Size]byte{}) ||
			seenURIs[caller.URI] || seenPins[caller.SPKISHA256] || (caller.Role != "" && !ValidPinnedCallerRole(caller.Role)) ||
			capture != (caller.URI == QualificationCaptureURI) || migration != (caller.URI == MigrationStageIssuerURI) ||
			(capture || migration) && config.Profile != ProfileKindSingleNode {
			return nil, errInvalidConfig
		}
		seenURIs[caller.URI], seenPins[caller.SPKISHA256] = true, true
	}
	if len(config.AllowedCallers) > maxPinnedOwnerCallers && !seenURIs[MigrationStageIssuerURI] {
		return nil, errInvalidConfig
	}
	if config.Profile != ProfileKindSingleNode {
		config.Activity = nil
	}
	config.AllowedCallers = slices.Clone(config.AllowedCallers)
	return &walPublication{config: config}, nil
}

func (a *walPublication) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() != verifyPath || r.URL.ForceQuery || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	caller := verifiedWALCaller(r.TLS, a.config.CallerURI, a.config.AllowedCallers...)
	if caller < 0 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !walJSONRequest(r.Header) {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	if httpbody.Cap(w, r, maxRequestBytes) {
		if r.ProtoMajor == 1 {
			// Avoid draining the oversized body before writing the response.
			w.Header().Set("Connection", "close")
		}
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	if r.Body == nil {
		r.Body = http.NoBody
	}
	ctx, cancel := context.WithTimeout(r.Context(), a.config.Timeout)
	defer cancel()
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid WAL request", http.StatusBadRequest)
		return
	}
	packet, valid := decodeWALRequest(raw)
	if !valid {
		http.Error(w, "invalid WAL request", http.StatusBadRequest)
		return
	}
	if packet.InstallationID != a.config.InstallationID {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if a.lifetime != nil {
		stop := context.AfterFunc(a.lifetime, cancel)
		defer stop()
	}
	// A TLS client may only consume contracts for its own component.
	if contractPhase(packet.Phase) && !a.allowsContract(caller, packet.wireContract) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if caller > 0 && !allowsWALPhase(a.config.AllowedCallers[caller-1].Role, packet.Phase) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if a.config.Activity != nil && !readsWALReadiness(packet.Phase) {
		role := "primary"
		if caller > 0 {
			role = a.config.AllowedCallers[caller-1].Role
			if role == "" {
				role = "additional"
			}
		}
		a.config.Activity.record(role, packet.Phase)
	}
	started := time.Now()
	body, err := a.respond(ctx, packet)
	if errors.Is(err, errUnavailable) {
		http.Error(w, "WAL authority unavailable", http.StatusServiceUnavailable)
		return
	}
	if err != nil || len(body) > maxResponseBytes || verificationExpired(ctx) || (a.lifetime != nil && a.lifetime.Err() != nil) {
		logWALOwnerFailure(ctx, packet, "response_finalize", started)
		http.Error(w, "WAL authority unavailable", http.StatusServiceUnavailable)
		return
	}
	if !authorizedWALCaller(r.TLS, a.config.CallerURI, a.config.AllowedCallers...) {
		logWALOwnerFailure(ctx, packet, "caller_revalidation", started)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write(body); err != nil {
		logWALOwnerFailure(ctx, packet, "response_write", started)
	}
}

func allowsWALPhase(role, phase string) bool {
	if role == WorkloadPlanCallerRole {
		return contractPhase(phase)
	}
	return phase != readinessPhase || role == "proxy"
}

func (a *walPublication) allowsContract(caller int, scope wireContract) bool {
	if !scope.valid() {
		return false
	}
	if apiDatabaseContract(scope.Contract) || scope.Contract == store.ContractCLILogin || scope.Contract == store.ContractJobOutcome {
		return caller == 0
	}
	if caller <= 0 || caller > len(a.config.AllowedCallers) {
		return false
	}
	// The combined proxy uses one pinned identity. A separately enrolled
	// reader can request only the contract of its own listener.
	switch a.config.AllowedCallers[caller-1].Role {
	case "proxy":
		// A new grant must be assigned explicitly. Some consumers use
		// separate certificates even in the combined installation.
		switch scope.Contract {
		case store.ContractFenceReader, store.ContractDeploymentAdmission, store.ContractWorkloadSnapshot,
			store.ContractVaultRoute, store.ContractVaultWorkloadGuard, store.ContractProjectionReader,
			store.ContractJobReceiptWrite, store.ContractJobReceiptRead, store.ContractJobPlan,
			store.ContractJobPod, store.ContractJobActivation, store.ContractJobMigration:
			return true
		default:
			return false
		}
	case "assignmentController", WorkloadPlanCallerRole:
		return scope.Contract == store.ContractWorkloadPlan
	case MigrationStageIssuerRole:
		return scope.Contract == store.ContractJobMigrationReader
	case "leaseSigner":
		return scope.Contract == store.ContractBindingLease
	case "vaultRoute":
		return scope.Contract == store.ContractVaultRoute
	case "vaultWorkloadGuard":
		return scope.Contract == store.ContractVaultWorkloadGuard
	case "projectionProof":
		return scope.Contract == store.ContractProjectionReader
	case "workloadFenceReadback":
		return scope.Contract == store.ContractFenceReader || scope.Contract == store.ContractDeploymentAdmission
	case "workloadReadback":
		return scope.Contract == store.ContractWorkloadSnapshot
	default:
		return false
	}
}

func (o *walVerification) respondLocal(ctx context.Context, packet wireRequest) ([]byte, error) {
	if readsWALReadiness(packet.Phase) {
		return json.Marshal(o.readReadiness(ctx, packet))
	}
	reply, ok := o.verify(ctx, packet)
	if !ok {
		return nil, errUnavailable
	}
	return json.Marshal(reply)
}

func verificationExpired(ctx context.Context) bool {
	deadline, bounded := ctx.Deadline()
	return ctx.Err() != nil || bounded && !time.Now().Before(deadline)
}

func authorizedWALCaller(state *tls.ConnectionState, want string, allowed ...OwnerCaller) bool {
	return verifiedWALCaller(state, want, allowed...) >= 0
}

// verifiedWALCaller returns zero for the primary caller, a one-based index
// for an additional pinned caller, or -1 on refusal.
func verifiedWALCaller(state *tls.ConnectionState, want string, allowed ...OwnerCaller) int {
	if state == nil || !ownerhttp.PeerValidAt(*state, time.Now()) {
		return -1
	}
	leaf := state.PeerCertificates[0]
	if ownerhttp.MatchesPeerURI(leaf, want) {
		return 0
	}
	if len(allowed) == 0 {
		return -1
	}
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	for i, peer := range allowed {
		if pin == peer.SPKISHA256 && ownerhttp.MatchesPeerURI(leaf, peer.URI) {
			return i + 1
		}
	}
	return -1
}

func walJSONRequest(headers http.Header) bool {
	values := headers.Values("Content-Type")
	if len(values) != 1 || len(headers.Values("Content-Encoding")) != 0 {
		return false
	}
	media, params, err := mime.ParseMediaType(values[0])
	return err == nil && media == "application/json" &&
		(len(params) == 0 || len(params) == 1 && strings.EqualFold(params["charset"], "utf-8"))
}

func decodeWALRequest(raw []byte) (wireRequest, bool) {
	packet, valid := decodeWALRequestFields(raw)
	return packet, valid && packet.Primary.standbyName() != ""
}

func decodeWALRequestFields(raw []byte) (wireRequest, bool) {
	var packet wireRequest
	var envelope struct {
		Phase string `json:"phase"`
	}
	if !utf8.Valid(raw) || json.Unmarshal(raw, &envelope) != nil {
		return packet, false
	}
	keys := []string{"version", "requestId", "installationId", "phase", "primary"}
	switch envelope.Phase {
	case openPhase, contractOpenPhase:
	case confirmPhase, contractConfirmPhase:
		keys = append(keys, "generation", "standbyChannel", "insertLsn")
	case readinessPhase, contractReadinessPhase:
		keys = append(keys, "insertLsn", "waitMillis")
	default:
		return packet, false
	}
	if contractPhase(envelope.Phase) {
		keys = append(keys, "contract", "databaseOid", "loginOid")
	}
	if decodeObject(raw, &packet, keys...) != nil || packet.Version != wireVersion || !wireID.MatchString(packet.InstallationID) {
		return wireRequest{}, false
	}
	id, err := uuid.Parse(packet.RequestID)
	if err != nil || id.String() != packet.RequestID || id.Variant() != uuid.RFC4122 {
		return wireRequest{}, false
	}
	if contractPhase(packet.Phase) && !packet.wireContract.valid() ||
		packet.Phase == contractReadinessPhase && !apiDatabaseContract(packet.Contract) {
		return wireRequest{}, false
	}
	if packet.Phase != openPhase && packet.Phase != contractOpenPhase && parseLSN(packet.InsertLSN) == 0 ||
		confirmsWAL(packet.Phase) && (decimalID(packet.Generation) == 0 || !validWALChannel(packet.StandbyChannel)) ||
		readsWALReadiness(packet.Phase) && (packet.WaitMillis == nil || *packet.WaitMillis < 0 ||
			*packet.WaitMillis > int(readinessMaxWait.Milliseconds())) {
		return wireRequest{}, false
	}
	return packet, true
}

func (o *walVerification) verify(ctx context.Context, packet wireRequest) (wireResponse, bool) {
	started := time.Now()
	// Only log fixed stage names and the validated phase. Admission details,
	// addresses, database errors and request bodies must not reach the log.
	reject := func(stage string) (wireResponse, bool) {
		logWALOwnerFailure(ctx, packet, stage, started)
		return wireResponse{}, false
	}
	if o.kindBackend != nil && !o.kindBackend.prepare(ctx, o) {
		return reject("kind_placement")
	}
	admission, ok := o.readAdmission(ctx)
	if !ok {
		return reject("admission_open")
	}
	approval := admission.approval()
	if confirmsWAL(packet.Phase) && (approval.Generation != packet.Generation || approval.Standby.Channel != packet.StandbyChannel) {
		return reject("generation_or_channel")
	}
	// Keep the quorum record intact. The observer checks the effective address
	// against the independently authenticated topology and SQL session.
	observationAdmission := admission
	var servingAddress *string
	if approval.Primary != packet.Primary {
		if o.profile != ProfileKindSingleNode || !validKindAddressChange(approval.Primary.ServerAddress, packet.Primary.ServerAddress) {
			return reject("primary_address")
		}
		observationAdmission.Primary.ServerAddress = packet.Primary.ServerAddress
		if wirePrimary(observationAdmission.Primary) != packet.Primary {
			return reject("primary_identity")
		}
		servingAddress = &observationAdmission.Primary.ServerAddress
	}
	observed, ok := o.observeStream(ctx, admission, observationAdmission)
	if !ok {
		return reject("stream_observation")
	}
	if confirmsWAL(packet.Phase) {
		observed, ok = o.awaitFlush(ctx, admission, observationAdmission, observed, parseLSN(packet.InsertLSN))
		if !ok {
			return reject("standby_catchup")
		}
	}
	reply := wireResponse{
		Version: packet.Version, RequestID: packet.RequestID, InstallationID: packet.InstallationID,
		Phase: packet.Phase, Approval: approval, ObservedAt: observed.ObservedAt.UTC().Format(time.RFC3339Nano),
		ServingAddress: servingAddress,
	}
	if confirmsWAL(packet.Phase) {
		reply.Flush = &wireFlush{
			Channel: observed.Channel, SystemIdentifier: observed.SystemIdentifier,
			Timeline: observed.Timeline, FlushLSN: observed.FlushLSN, Authenticated: true,
		}
		if !reply.Flush.proves(approval, parseLSN(packet.InsertLSN)) {
			return reject("flush_proof")
		}
	}
	current, ok := o.readAdmission(ctx)
	if !ok || current != admission {
		return reject("admission_close")
	}
	if contractPhase(packet.Phase) {
		observedAt, ok := o.contractPublication(admission, packet)
		if !ok {
			return reject("database_contract_" + string(packet.Contract))
		}
		reply.wireContract = packet.wireContract
		reply.ContractObservedAt = observedAt.UTC().Format(time.RFC3339Nano)
	}
	return reply, true
}

// A changed address always requires the full placement proof, including when
// the serving IP has returned to the one recorded at Helm installation.
type kindAddressObserver interface {
	observeKindAddress(context.Context, Admission, string) ([]StreamObservation, error)
}

func (o *walVerification) observeStream(ctx context.Context, published, admission Admission) (StreamObservation, bool) {
	started := time.Now()
	var observations []StreamObservation
	var err error
	if published != admission {
		observer, ok := o.observer.(kindAddressObserver)
		if !ok {
			return StreamObservation{}, false
		}
		observations, err = observer.observeKindAddress(ctx, admission, published.Primary.ServerAddress)
	} else {
		observations, err = o.observer.ObserveStreams(ctx, admission)
	}
	if verificationExpired(ctx) {
		return StreamObservation{}, false
	}
	if err != nil || len(observations) != 1 || !observations[0].proves(admission, started, time.Now()) {
		o.invalidateReadinessStream(published, wirePrimary(admission.Primary))
		return StreamObservation{}, false
	}
	return observations[0], true
}

// awaitFlush keeps the original boundary and waits only on a proven lagging sender.
func (o *walVerification) awaitFlush(ctx context.Context, admission, observationAdmission Admission, observed StreamObservation, boundary uint64) (StreamObservation, bool) {
	flush := parseLSN(observed.FlushLSN)
	if flush >= boundary {
		return observed, true
	}
	if flush == 0 || observed.SenderPID <= 0 || observed.SenderStartedAt.IsZero() {
		return StreamObservation{}, false
	}
	offsets := [...]time.Duration{
		25 * time.Millisecond, 50 * time.Millisecond, 75 * time.Millisecond,
		150 * time.Millisecond, 250 * time.Millisecond, 275 * time.Millisecond,
		425 * time.Millisecond, 650 * time.Millisecond,
	}
	budget, rechecks := confirmCatchupBudget, offsets[:6]
	if o.profile == ProfileKindSingleNode {
		budget, rechecks = kindConfirmCatchupBudget, offsets[:]
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	started := time.Now()
	for _, offset := range rechecks {
		select {
		case <-ctx.Done():
			return StreamObservation{}, false
		case <-time.After(time.Until(started.Add(offset))):
		}
		if verificationExpired(ctx) {
			return StreamObservation{}, false
		}
		current, ok := o.readAdmission(ctx)
		if !ok || current != admission {
			return StreamObservation{}, false
		}
		next, ok := o.observeStream(ctx, admission, observationAdmission)
		if !ok || next.SenderPID != observed.SenderPID || !next.SenderStartedAt.Equal(observed.SenderStartedAt) {
			return StreamObservation{}, false
		}
		nextFlush := parseLSN(next.FlushLSN)
		if nextFlush < flush {
			return StreamObservation{}, false
		}
		if nextFlush >= boundary {
			return next, true
		}
		flush = nextFlush
	}
	return StreamObservation{}, false
}
