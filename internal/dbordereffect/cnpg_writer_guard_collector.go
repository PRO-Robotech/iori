// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

type CNPGWriterGuardProbeAuditQuery struct {
	APIServer CNPGWriterGuardAPIServer
	CNPGQualificationAuditQuery
}

type CNPGWriterGuardProbeAuditBatch struct {
	APIServer CNPGWriterGuardAPIServer
	CNPGQualificationAuditBatch
}

// ReadCNPGWriterGuardProbeAudit selects only the native writer probe from the
// separately authenticated sink enrolled for the selected API-server lifetime.
// Return all ResponseComplete candidates for the Audit-ID or field manager in
// the request window, including mismatches and any competing response. Return
// an error if the complete RequestResponse history is uncertain or truncated.
type ReadCNPGWriterGuardProbeAudit func(context.Context, CNPGWriterGuardProbeAuditQuery) (CNPGWriterGuardProbeAuditBatch, error)

// CNPGWriterGuardCollectorConfig is installed inside the protected operator
// boundary. Credentials supplies the original writer's scoped short-lived
// bearer there. ReadVWC and VerifyNamespace use independent read identities.
// The operational authority and authenticated audit sink are separate ports.
// Profile supplies the sentinel shape without an order or an approval file.
// The Kind writer can use CNPGWriterGuardTarget to share the installation target
// with the consumer of the lease.
type CNPGWriterGuardCollectorConfig struct {
	Profile         CNPGOrderPlanProfile
	PlanApprovalKey ed25519.PublicKey
	Namespace       NamespaceTarget
	Writer          WriterIdentity
	APIServer       CNPGWriterGuardAPIServer
	VWCName         string
	WebhookName     string
	Endpoint        CNPGWriterGuardWebhookEndpoint
	Qualifier       WriterIdentity
	CAFile          string
	Timeout         time.Duration
	SigningKey      ed25519.PrivateKey
	FencePublicKey  ed25519.PublicKey
	Credentials     CNPGCreateCredential
	VerifyNamespace VerifyNamespace
	ReadVWC         ReadCNPGWriterGuardVWC
	ReadFence       ReadCNPGWriterGuardFence
	ReadAudit       ReadCNPGWriterGuardProbeAudit
}

type CNPGWriterGuardCollector struct {
	guard           CNPGWriterGuard
	profile         CNPGOrderPlanProfile
	client          *http.Client
	signingKey      ed25519.PrivateKey
	fenceKey        ed25519.PublicKey
	credentials     CNPGCreateCredential
	verifyNamespace VerifyNamespace
	readFence       ReadCNPGWriterGuardFence
	readAudit       ReadCNPGWriterGuardProbeAudit
}

func NewCNPGWriterGuardCollector(cfg CNPGWriterGuardCollectorConfig) (*CNPGWriterGuardCollector, error) {
	guard := CNPGWriterGuardConfig{Namespace: cfg.Namespace, Writer: cfg.Writer, APIServer: cfg.APIServer, VWCName: cfg.VWCName,
		WebhookName: cfg.WebhookName, Endpoint: cfg.Endpoint, Qualifier: cfg.Qualifier, Timeout: cfg.Timeout, ReadVWC: cfg.ReadVWC}
	_, _, validWriter := CNPGWriterServiceAccount(cfg.Namespace.Namespace, cfg.Writer)
	if !validCNPGWriterGuardEnrollment(guard) || cfg.Profile.Namespace != cfg.Namespace || cfg.Profile.Writer != cfg.Writer ||
		!cfg.Profile.validSettings() || !validWriter || cfg.CAFile == "" ||
		!validIssuanceSigningKey(cfg.SigningKey) || len(cfg.FencePublicKey) != ed25519.PublicKeySize ||
		bytes.Equal(cfg.FencePublicKey, make([]byte, ed25519.PublicKeySize)) ||
		bytes.Equal(cfg.FencePublicKey, cfg.SigningKey.Public().(ed25519.PublicKey)) ||
		len(cfg.PlanApprovalKey) != ed25519.PublicKeySize || bytes.Equal(cfg.PlanApprovalKey, make([]byte, ed25519.PublicKeySize)) ||
		bytes.Equal(cfg.PlanApprovalKey, cfg.SigningKey.Public().(ed25519.PublicKey)) || bytes.Equal(cfg.PlanApprovalKey, cfg.FencePublicKey) ||
		cfg.Credentials == nil || cfg.VerifyNamespace == nil || cfg.ReadFence == nil || cfg.ReadAudit == nil {
		return nil, dborderowner.ErrInvalid
	}
	client, err := cnpgWriterGuardClient(cfg.APIServer, cfg.CAFile, nil)
	if err != nil {
		return nil, err
	}
	return &CNPGWriterGuardCollector{guard: CNPGWriterGuard{cfg: guard}, profile: cfg.Profile, client: client,
		signingKey: bytes.Clone(cfg.SigningKey), fenceKey: bytes.Clone(cfg.FencePublicKey), credentials: cfg.Credentials,
		verifyNamespace: cfg.VerifyNamespace, readFence: cfg.ReadFence, readAudit: cfg.ReadAudit}, nil
}

// CNPGWriterServiceAccount locates the ServiceAccount enrolled as the writer.
// The platform controller in prt-iori is the only cross-namespace writer for prt-cnpg.
func CNPGWriterServiceAccount(targetNamespace string, writer WriterIdentity) (namespace, name string, ok bool) {
	if !dnsLabel.MatchString(targetNamespace) {
		return "", "", false
	}
	namespace = targetNamespace
	if targetNamespace == cnpgInfrastructureNamespace && writer.Username == cnpgInstallationWriter {
		namespace = "prt-iori"
	}
	if !qualifiedCNPGActor(writer, namespace) {
		return "", "", false
	}
	name = strings.TrimPrefix(writer.Username, "system:serviceaccount:"+namespace+":")
	if name == "default" {
		return "", "", false
	}
	return namespace, name, true
}

// Collect brackets three native dry-run denials and their audit evidence with
// current VWC and challenged operator-fence reads. It constructs sentinel
// objects internally without reserving a live CNPG CREATE attempt.
func (c *CNPGWriterGuardCollector) Collect(ctx context.Context) (CNPGSignedWriterGuardLease, error) {
	var empty CNPGSignedWriterGuardLease
	if c == nil || c.client == nil || ctx == nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, c.guard.cfg.Timeout)
	defer cancel()
	revision, err := c.currentRevision(ctx, time.Now())
	if err != nil {
		return empty, err
	}
	before, err := c.observeFence(ctx, revision)
	if err != nil {
		return empty, err
	}
	ctx, cancelFence := context.WithDeadline(ctx, before.Interval.ValidUntil.Add(-cnpgAuditClockSkew))
	defer cancelFence()
	if err := c.verifyNamespace(ctx, c.guard.cfg.Namespace); err != nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	probes, err := c.captureProbes(ctx)
	if err != nil {
		return empty, err
	}
	first, last := probes[0], probes[len(probes)-1]
	current, err := c.currentRevision(ctx, first.StartedAt)
	if err != nil {
		return empty, err
	}
	if current != revision {
		return empty, dborderowner.ErrDenied
	}
	if err := c.verifyNamespace(ctx, c.guard.cfg.Namespace); err != nil || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	after, err := c.observeFence(ctx, current)
	if err != nil {
		return empty, err
	}
	if after.Interval != before.Interval || after.Query.Challenge == before.Query.Challenge || after.ObservedAt.Before(before.ObservedAt) ||
		before.ObservedAt.After(first.StartedAt.Add(cnpgAuditClockSkew)) || after.ObservedAt.Before(last.FinishedAt.Add(-cnpgAuditClockSkew)) {
		return empty, dborderowner.ErrDenied
	}
	return c.signLease(ctx, current, after.Interval, probes)
}

func (c *CNPGWriterGuardCollector) currentRevision(ctx context.Context, activeBy time.Time) (CNPGWriterGuardRevision, error) {
	raw, err := c.guard.readCurrentVWC(ctx)
	if err != nil {
		return CNPGWriterGuardRevision{}, err
	}
	return c.guard.verifyVWC(raw, activeBy)
}

func (c *CNPGWriterGuardCollector) captureProbes(ctx context.Context) ([cnpgWriterGuardProbeCount]CNPGWriterGuardProbe, error) {
	var probes [cnpgWriterGuardProbeCount]CNPGWriterGuardProbe
	config := c.guard.cfg
	token, err := c.credentials(ctx, config.Namespace, config.Writer)
	if err != nil || ctx.Err() != nil || len(token) > maxCNPGWriterBearerBytes || !cnpgWriterBearer.MatchString(token) {
		return probes, dborderowner.ErrUnavailable
	}
	for i, kind := range cnpgWriterGuardProbeKinds {
		var spec map[string]any
		switch kind {
		case "Cluster":
			spec = c.profile.clusterSpec()
		case "Database":
			spec = cnpgOrderDatabaseSpec(probes[0].Target.Name)
		case "DatabaseRole":
			spec = cnpgOrderRoleSpec(probes[0].Target.Name, cnpgMigrationUser)
		}
		probes[i], err = c.captureProbe(ctx, token, kind, spec)
		if err != nil {
			return probes, err
		}
	}
	// Each audit authority cut covers the end of its probe plus clock skew.
	// Start every probe before requesting the cuts so those windows can overlap.
	for i := range probes {
		if err := c.attachProbeAudit(ctx, &probes[i]); err != nil {
			return probes, err
		}
	}
	if !c.guard.validProbes(probes) {
		return probes, dborderowner.ErrDenied
	}
	return probes, nil
}

func (c *CNPGWriterGuardCollector) captureProbe(ctx context.Context, token, kind string, spec map[string]any) (CNPGWriterGuardProbe, error) {
	var empty CNPGWriterGuardProbe
	config := c.guard.cfg
	nonce, err := uuid.NewRandom()
	if err != nil {
		return empty, dborderowner.ErrUnavailable
	}
	target := CreateTarget{NamespaceTarget: config.Namespace, Kind: kind, Resource: cnpgResource(kind), Name: cnpgWriterGuardProbeName(nonce.String())}
	uri := CNPGWriterGuardProbeRequestURI(target, nonce.String())
	body, err := json.Marshal(map[string]any{"apiVersion": cnpgGroup + "/" + cnpgVersion, "kind": target.Kind,
		"metadata": map[string]any{"name": target.Name, "namespace": target.Namespace}, "spec": spec})
	if err != nil || uri == "" || len(body) > maxReviewSize {
		return empty, dborderowner.ErrInvalid
	}
	started := time.Now().UTC()
	auditID, response, err := postCNPGDryRun(ctx, c.client, config.APIServer.Origin, uri, body, token, http.StatusForbidden)
	finished := time.Now().UTC()
	if err != nil || ctx.Err() != nil || auditID == nonce.String() {
		return empty, dborderowner.ErrUnavailable
	}
	if !c.guard.matchesProbeResponse(jsonObject(response)) {
		return empty, dborderowner.ErrDenied
	}
	return CNPGWriterGuardProbe{Target: target, Nonce: nonce.String(), RequestURI: uri, AuditID: auditID, HTTPStatus: http.StatusForbidden,
		StartedAt: started, FinishedAt: finished, Request: body, Response: response}, nil
}

func (c *CNPGWriterGuardCollector) attachProbeAudit(ctx context.Context, probe *CNPGWriterGuardProbe) error {
	config := c.guard.cfg
	query := CNPGQualificationAuditQuery{Target: probe.Target, RequestURI: probe.RequestURI, AuditID: probe.AuditID,
		StartedAt: probe.StartedAt, FinishedAt: probe.FinishedAt}
	batch, err := c.readAudit(ctx, CNPGWriterGuardProbeAuditQuery{APIServer: config.APIServer, CNPGQualificationAuditQuery: query})
	if err != nil || ctx.Err() != nil || batch.APIServer != config.APIServer || batch.Namespace != config.Namespace ||
		len(batch.Events) != 1 || len(batch.Events[0]) > maxReviewSize {
		return dborderowner.ErrUnavailable
	}
	probe.Audit = bytes.Clone(batch.Events[0])
	return nil
}

func (c *CNPGWriterGuardCollector) signLease(ctx context.Context, revision CNPGWriterGuardRevision, interval CNPGWriterGuardFenceInterval,
	probes [cnpgWriterGuardProbeCount]CNPGWriterGuardProbe,
) (CNPGSignedWriterGuardLease, error) {
	config := c.guard.cfg
	validUntil := probes[0].FinishedAt.Add(cnpgWriterGuardMaxLease)
	if interval.ValidUntil.Before(validUntil) {
		validUntil = interval.ValidUntil
	}
	lease := CNPGWriterGuardLease{Mechanism: interval.Mechanism, ID: interval.ID, Namespace: config.Namespace, Writer: config.Writer,
		APIServer: config.APIServer, Revision: revision, WebhookName: config.WebhookName, ActiveSince: interval.ActiveSince,
		IssuedAt: time.Now().UTC(), ValidUntil: validUntil, Probes: probes}
	deadline := validUntil.Add(-cnpgAuditClockSkew)
	if ctx.Err() != nil || !validCNPGWriterGuardInterval(lease, deadline, lease.IssuedAt) {
		return CNPGSignedWriterGuardLease{}, dborderowner.ErrUnavailable
	}
	message, err := CNPGWriterGuardLeaseProofBody(lease)
	if err != nil || ctx.Err() != nil || !time.Now().Before(deadline) {
		return CNPGSignedWriterGuardLease{}, dborderowner.ErrUnavailable
	}
	return CNPGSignedWriterGuardLease{Lease: lease, Signature: ed25519.Sign(c.signingKey, message)}, nil
}
