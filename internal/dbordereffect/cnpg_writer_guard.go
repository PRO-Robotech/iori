// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	// CNPGWriterGuardOperationalFence is the installation owner's commitment to
	// exclusive control over reconfiguration of the covered admission path. Any
	// change requires stopping issuance, disabling the writer, revoking its
	// CREATE authorization and draining all in-flight requests before changing
	// the webhook, its dependencies or the selected API-server route. Until then
	// the signer keeps the exact certified path in force through ValidUntil and
	// prevents use of the writer credential on routes outside that coverage.
	CNPGWriterGuardOperationalFence = "iori-cnpg-writer-disable-revoke-drain-v1"
	cnpgWriterGuardMaxLease         = 2 * time.Minute
	cnpgWriterGuardMaxExchange      = 30 * time.Second
	cnpgWriterGuardMaxEvidence      = 5 << 20
	cnpgWriterGuardProbeCount       = 3

	cnpgInfrastructureNamespace = "prt-cnpg"
	cnpgInstallationWriter      = "system:serviceaccount:prt-iori:iori-controller"
)

var cnpgWriterGuardProbeKinds = [cnpgWriterGuardProbeCount]string{"Cluster", "Database", "DatabaseRole"}

// CNPGWriterGuardAPIServer pins a direct Kubernetes HTTPS route and serving
// key to the independently enrolled lifetime UID of one kube-apiserver. The
// installation owner must enroll a key unique to that route and lifetime.
type CNPGWriterGuardAPIServer struct {
	Origin     string
	UID        string
	SPKISHA256 [sha256.Size]byte
}

func (s CNPGWriterGuardAPIServer) valid() bool {
	origin, err := ioriclient.NormalizeOrigin(s.Origin)
	return err == nil && s.Origin == origin && jwsv1.ValidJTI(s.UID) && s.SPKISHA256 != ([sha256.Size]byte{})
}

// CNPGWriterGuardRevision binds the identity, native revision and canonical
// webhook list digest of the live ValidatingWebhookConfiguration.
type CNPGWriterGuardRevision struct {
	Name            string
	UID             string
	Generation      int64
	ResourceVersion string
	Digest          string
}

// CNPGWriterGuardProbe is one authenticated native writer dry-run response and
// its unique, full RequestResponse audit event. The signatory independently
// authenticates the API-server TLS peer and audit source. It sends no Audit-ID
// header, impersonation or redirect, accepts one native response Audit-ID and
// retrieves every competing event for the Audit-ID or nonce before signing.
// Request, Response and Audit preserve the original bytes as signable evidence.
type CNPGWriterGuardProbe struct {
	Target     CreateTarget
	Nonce      string
	RequestURI string
	AuditID    string
	HTTPStatus int
	StartedAt  time.Time
	FinishedAt time.Time
	Request    []byte
	Response   []byte
	Audit      []byte
}

// CNPGWriterGuardLease attests an external operational fence. The owner that
// controls the complete admission path signs after proving a denial for each
// of Cluster, Database and DatabaseRole within the same active interval.
type CNPGWriterGuardLease struct {
	Mechanism   string
	ID          string
	Namespace   NamespaceTarget
	Writer      WriterIdentity
	APIServer   CNPGWriterGuardAPIServer
	Revision    CNPGWriterGuardRevision
	WebhookName string
	ActiveSince time.Time
	IssuedAt    time.Time
	ValidUntil  time.Time
	Probes      [cnpgWriterGuardProbeCount]CNPGWriterGuardProbe
}

type CNPGSignedWriterGuardLease struct {
	Lease     CNPGWriterGuardLease
	Signature []byte

	// A live reader can only shorten the signed horizon. This observation
	// belongs to the authenticated read and is never part of a wire artifact.
	witnessUntil time.Time
}

func (s CNPGSignedWriterGuardLease) WithLiveWitness(until time.Time) (CNPGSignedWriterGuardLease, error) {
	if !time.Now().Before(until) {
		return CNPGSignedWriterGuardLease{}, dborderowner.ErrUnavailable
	}
	if s.witnessUntil.IsZero() || until.Before(s.witnessUntil) {
		s.witnessUntil = until
	}
	return s, nil
}

type ReadCNPGWriterGuardLease func(context.Context) (CNPGSignedWriterGuardLease, error)

// CNPGWriterGuardConfig belongs to the protected, installed native owner.
// ReadVWC independently authenticates and measures the current VWC inventory.
// ReadLease comes from the authority controlling reconfiguration and attesting
// the denied probe. A separate installed key verifies that authority's lease.
type CNPGWriterGuardConfig struct {
	Namespace      NamespaceTarget
	Writer         WriterIdentity
	APIServer      CNPGWriterGuardAPIServer
	VWCName        string
	WebhookName    string
	Endpoint       CNPGWriterGuardWebhookEndpoint
	Qualifier      WriterIdentity
	LeasePublicKey ed25519.PublicKey
	Timeout        time.Duration
	ReadVWC        ReadCNPGWriterGuardVWC
	ReadLease      ReadCNPGWriterGuardLease
}

type CNPGWriterGuard struct{ cfg CNPGWriterGuardConfig }

func NewCNPGWriterGuard(cfg CNPGWriterGuardConfig) (*CNPGWriterGuard, error) {
	if !validCNPGWriterGuardEnrollment(cfg) ||
		len(cfg.LeasePublicKey) != ed25519.PublicKeySize || bytes.Equal(cfg.LeasePublicKey, make([]byte, ed25519.PublicKeySize)) ||
		cfg.ReadLease == nil {
		return nil, dborderowner.ErrInvalid
	}
	cfg.LeasePublicKey = bytes.Clone(cfg.LeasePublicKey)
	return &CNPGWriterGuard{cfg}, nil
}

func validCNPGWriterGuardEnrollment(cfg CNPGWriterGuardConfig) bool {
	if !cnpgWriterGuardTargetValid(cfg.Namespace, cfg.Writer) ||
		!cfg.APIServer.valid() || !objectName(cfg.VWCName) || !validCNPGWriterGuardWebhookName(cfg.WebhookName) || !cfg.Endpoint.valid() ||
		cfg.ReadVWC == nil || cfg.Timeout <= 0 || cfg.Timeout > cnpgWriterGuardMaxExchange {
		return false
	}
	qualifier := cfg.Qualifier
	return qualifier == (WriterIdentity{}) || qualifiedCNPGActor(qualifier, cfg.Namespace.Namespace) &&
		!strings.HasSuffix(qualifier.Username, ":default") && qualifier.Username != cfg.Writer.Username &&
		qualifier.UID != cfg.Writer.UID && qualifier.UID != cfg.Namespace.NamespaceUID
}

// CNPGWriterGuardTarget returns the installation-wide guard target for the Kind
// controller. The protected webhook covers its entire infrastructure namespace.
// Tenant scopes still bind the distinct order authorization and execution.
func CNPGWriterGuardTarget(target NamespaceTarget, writer WriterIdentity) NamespaceTarget {
	if target.Namespace == cnpgInfrastructureNamespace && writer.Username == cnpgInstallationWriter && observedNamespaceValid(target) {
		return cnpgInstallationNamespace(target)
	}
	return target
}

func cnpgWriterGuardNamespaceValid(target NamespaceTarget) bool {
	return observedNamespaceValid(target) || target.Namespace == cnpgInfrastructureNamespace &&
		target == cnpgInstallationNamespace(target) && jwsv1.ValidID(target.Scope.InstallationID) &&
		jwsv1.ValidID(target.ClusterID) && jwsv1.ValidJTI(target.NamespaceUID)
}

func cnpgWriterGuardTargetValid(target NamespaceTarget, writer WriterIdentity) bool {
	return cnpgWriterGuardNamespaceValid(target) && principal.MatchString(writer.Username) && jwsv1.ValidJTI(writer.UID) &&
		writer.UID != target.NamespaceUID && (target != cnpgInstallationNamespace(target) || writer.Username == cnpgInstallationWriter)
}

// APIServer returns the authority the native writer must also pin.
func (g *CNPGWriterGuard) APIServer() CNPGWriterGuardAPIServer {
	if g == nil {
		return CNPGWriterGuardAPIServer{}
	}
	return g.cfg.APIServer
}

// UsesLeaseKey keeps other proof roles independent from this guard's signer.
func (g *CNPGWriterGuard) UsesLeaseKey(key ed25519.PublicKey) bool {
	return g != nil && g.cfg.LeasePublicKey.Equal(key)
}

// CoversWriter checks the native write destination and the observer's audit selector.
func (g *CNPGWriterGuard) CoversWriter(writer CNPGCreateClientConfig, webhookName string) bool {
	return g != nil && g.coversNamespace(writer.Namespace) && g.cfg.Writer == writer.Writer &&
		g.cfg.APIServer.Origin == writer.Origin && g.cfg.APIServer.SPKISHA256 == writer.ServerSPKISHA256 &&
		g.cfg.WebhookName == webhookName
}

func (g *CNPGWriterGuard) coversNamespace(namespace NamespaceTarget) bool {
	return namespace == g.cfg.Namespace || CNPGWriterGuardTarget(namespace, g.cfg.Writer) == g.cfg.Namespace
}

// CNPGWriterGuardLeaseProofBody gives the installation signatory its exact
// domain-separated Ed25519 message. The signatory must enforce the operational
// fence and collect all three native probes before signing.
func CNPGWriterGuardLeaseProofBody(lease CNPGWriterGuardLease) ([]byte, error) {
	lease.ActiveSince, lease.IssuedAt, lease.ValidUntil = lease.ActiveSince.UTC(), lease.IssuedAt.UTC(), lease.ValidUntil.UTC()
	for i := range lease.Probes {
		probe := &lease.Probes[i]
		if !boundedCNPGWriterGuardProbe(*probe) {
			return nil, dborderowner.ErrInvalid
		}
		probe.StartedAt, probe.FinishedAt = probe.StartedAt.UTC(), probe.FinishedAt.UTC()
	}
	raw, err := json.Marshal(lease)
	if err != nil || len(raw) > cnpgWriterGuardMaxEvidence {
		return nil, dborderowner.ErrInvalid
	}
	return append([]byte("iori/database/cnpg/writer-admission-guard-lease/v2\x00"), raw...), nil
}

// EncodeCNPGWriterGuardLease prepares the canonical signed file artifact.
func EncodeCNPGWriterGuardLease(signed CNPGSignedWriterGuardLease) ([]byte, error) {
	if len(signed.Signature) != ed25519.SignatureSize {
		return nil, dborderowner.ErrInvalid
	}
	for _, probe := range signed.Lease.Probes {
		if !boundedCNPGWriterGuardProbe(probe) {
			return nil, dborderowner.ErrInvalid
		}
	}
	return encodeCNPGQualification(signed, cnpgWriterGuardMaxEvidence)
}

func boundedCNPGWriterGuardProbe(probe CNPGWriterGuardProbe) bool {
	return len(probe.Request) <= maxReviewSize && len(probe.Response) <= maxReviewSize && len(probe.Audit) <= maxReviewSize
}

// Confirm implements ConfirmCNPGAdmissionGuard. The caller must bound the
// native CREATE by the returned deadline. The operator also drains requests
// before reconfiguration because a client deadline cannot stop a request
// already being processed inside kube-apiserver.
func (g *CNPGWriterGuard) Confirm(ctx context.Context, namespace NamespaceTarget, writer WriterIdentity) (time.Time, error) {
	if g == nil || ctx == nil || ctx.Err() != nil || !g.coversNamespace(namespace) || writer != g.cfg.Writer {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, g.cfg.Timeout)
	defer cancel()
	signed, err := g.cfg.ReadLease(ctx)
	if err != nil || ctx.Err() != nil || len(signed.Signature) != ed25519.SignatureSize {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	lease := signed.Lease
	deadline := lease.ValidUntil.Add(-cnpgAuditClockSkew)
	if !signed.witnessUntil.IsZero() && signed.witnessUntil.Before(deadline) {
		deadline = signed.witnessUntil
	}
	now := time.Now()
	if lease.Mechanism != CNPGWriterGuardOperationalFence || !jwsv1.ValidJTI(lease.ID) || lease.Namespace != g.cfg.Namespace || lease.Writer != writer ||
		lease.APIServer != g.cfg.APIServer || lease.Revision.Name != g.cfg.VWCName || lease.WebhookName != g.cfg.WebhookName ||
		!validCNPGWriterGuardInterval(lease, deadline, now) {
		return time.Time{}, dborderowner.ErrDenied
	}
	message, err := CNPGWriterGuardLeaseProofBody(lease)
	if err != nil || !ed25519.Verify(g.cfg.LeasePublicKey, message, signed.Signature) || !g.validProbes(lease.Probes) {
		return time.Time{}, dborderowner.ErrDenied
	}
	ctx, cancelDeadline := context.WithDeadline(ctx, deadline)
	defer cancelDeadline()
	object, err := g.readCurrentVWC(ctx)
	if err != nil || !time.Now().Before(deadline) {
		return time.Time{}, dborderowner.ErrUnavailable
	}
	if !g.matchesVWC(object, lease) || ctx.Err() != nil || !time.Now().Before(deadline) {
		return time.Time{}, dborderowner.ErrDenied
	}
	return deadline, nil
}

func (g *CNPGWriterGuard) readCurrentVWC(ctx context.Context) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	started := time.Now()
	live, err := g.cfg.ReadVWC(ctx, CNPGWriterGuardVWCQuery{APIServer: g.cfg.APIServer, Name: g.cfg.VWCName, WebhookName: g.cfg.WebhookName})
	if err != nil || ctx.Err() != nil || live.APIServer != g.cfg.APIServer || !live.UniqueWebhookName ||
		!freshMaterialRead(live.MeasuredAt, started, time.Now()) || len(live.Object) > maxReviewSize {
		return nil, dborderowner.ErrUnavailable
	}
	return live.Object, nil
}

func validCNPGWriterGuardInterval(lease CNPGWriterGuardLease, deadline, now time.Time) bool {
	first := lease.Probes[0]
	finished := lease.ActiveSince
	for _, probe := range lease.Probes {
		if probe.StartedAt.IsZero() || probe.StartedAt.Before(finished) || probe.FinishedAt.Before(probe.StartedAt) {
			return false
		}
		finished = probe.FinishedAt
	}
	return !lease.ActiveSince.IsZero() && finished.Sub(first.StartedAt) <= cnpgWriterGuardMaxExchange &&
		!lease.IssuedAt.Before(finished) && !lease.IssuedAt.After(now) && now.Before(deadline) &&
		lease.ValidUntil.Sub(first.FinishedAt) <= cnpgWriterGuardMaxLease
}

// CNPGWriterGuardProbeRequestURI is the literal native dry-run URI for the
// installed writer. The request must carry the original actor credential and
// the only request verb is POST. Use a new nonce and an unapproved CNPG body.
func CNPGWriterGuardProbeRequestURI(target CreateTarget, nonce string) string {
	if !cnpgWriterGuardNamespaceValid(target.NamespaceTarget) || !objectName(target.Name) || target.Resource == "" ||
		cnpgResource(target.Kind) != target.Resource || !jwsv1.ValidJTI(nonce) {
		return ""
	}
	return "/apis/" + cnpgGroup + "/" + cnpgVersion + "/namespaces/" + target.Namespace + "/" + target.Resource + "?dryRun=All&" + cnpgCreateQuery(nonce)
}

func (g *CNPGWriterGuard) validProbes(probes [cnpgWriterGuardProbeCount]CNPGWriterGuardProbe) bool {
	seen := make(map[string]bool, 2*len(probes))
	for i, probe := range probes {
		if probe.Target.Kind != cnpgWriterGuardProbeKinds[i] || seen[probe.Nonce] || seen[probe.AuditID] || !g.validProbe(probe) {
			return false
		}
		seen[probe.Nonce], seen[probe.AuditID] = true, true
	}
	return true
}

func (g *CNPGWriterGuard) validProbe(probe CNPGWriterGuardProbe) bool {
	uri := CNPGWriterGuardProbeRequestURI(probe.Target, probe.Nonce)
	if probe.Target.NamespaceTarget != g.cfg.Namespace || uri == "" || probe.RequestURI != uri ||
		probe.Target.Name != cnpgWriterGuardProbeName(probe.Nonce) || !jwsv1.ValidJTI(probe.AuditID) ||
		probe.AuditID == probe.Nonce || probe.HTTPStatus != http.StatusForbidden {
		return false
	}
	if _, ok := cnpgCreateSubmissionDigest(probe.Target, probe.Request); !ok {
		return false
	}
	return g.matchesProbeAudit(probe)
}

func cnpgWriterGuardProbeName(nonce string) string {
	digest := strings.TrimPrefix(domainDigest("iori/database/cnpg/writer-guard-probe-name/v1", []byte(nonce)), "sha256:")
	return "iori-writer-guard-" + digest[:24]
}
