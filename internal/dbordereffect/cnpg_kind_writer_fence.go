// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// The stock Kind profile relies on a singleton API server and an ordinary
// Helm-owned VAP. The installation owner and Kubernetes control plane are
// trusted to retain the policy and its dependencies until the writer drains.
// Kubernetes deliberately exempts VAP and VAPBinding administration from VAP.
const (
	CNPGKindWriterFencePath       = "/internal/cnpg/writer-fence/v1"
	CNPGKindWriterFencePolicy     = "iori-cnpg-writer-fence"
	CNPGKindWriterFenceWebhook    = "cnpg-create.iori.pro-robotech.io"
	cnpgKindWriterFenceVWC        = "iori-controller-cnpg-create"
	cnpgKindWriterFenceService    = "iori-controller-native-create"
	cnpgKindWriterFenceCanary     = CNPGKindWriterFencePolicy + "-canary"
	cnpgKindWriterFencePolicyHash = "46cbea6d6423eb6e930b64fa9143615748f746c111227433db39481ab96a6e79"
)

type CNPGKindWriterFenceConfig struct {
	APIServer        CNPGWriterGuardAPIServer
	ProcessStart     time.Time
	Namespace        NamespaceTarget
	WebhookCA        []byte
	KubernetesCAFile string
	KubernetesRoots  *x509.CertPool
	Timeout          time.Duration
	Credentials      func(context.Context) (string, error)
	SigningKey       ed25519.PrivateKey
	EnrollmentSHA256 [sha256.Size]byte
	ConfirmInterval  func(context.Context, string, [sha256.Size]byte) (string, time.Time, time.Time, error)
}

// CNPGKindWriterFence attests the exact policy and its protected dependencies
// from a separate installation identity. The collector and writer retain their
// own complete VWC inventory checks, including preexisting conflicting names.
type CNPGKindWriterFence struct {
	cfg      CNPGKindWriterFenceConfig
	client   *http.Client
	checks   chan struct{}
	mu       sync.Mutex
	stopped  bool
	interval CNPGWriterGuardFenceInterval
}

func NewCNPGKindWriterFence(cfg CNPGKindWriterFenceConfig) (*CNPGKindWriterFence, error) {
	if cfg.Namespace.Namespace != cnpgInfrastructureNamespace || cfg.Namespace != cnpgInstallationNamespace(cfg.Namespace) ||
		cfg.Namespace.ClusterID != "iori-kind" || !cnpgWriterGuardNamespaceValid(cfg.Namespace) ||
		!cfg.APIServer.valid() || cfg.ProcessStart.IsZero() || cfg.ProcessStart.After(time.Now()) ||
		len(cfg.WebhookCA) == 0 || len(cfg.WebhookCA) > maxReviewSize || !x509.NewCertPool().AppendCertsFromPEM(cfg.WebhookCA) ||
		cfg.KubernetesCAFile == "" || cfg.Timeout <= 0 || cfg.Timeout > cnpgWriterGuardMaxExchange ||
		cfg.Credentials == nil || !validIssuanceSigningKey(cfg.SigningKey) ||
		cfg.ConfirmInterval == nil || cfg.EnrollmentSHA256 == ([sha256.Size]byte{}) {
		return nil, dborderowner.ErrInvalid
	}
	client, err := cnpgWriterGuardClient(cfg.APIServer, cfg.KubernetesCAFile, cfg.KubernetesRoots)
	if err != nil {
		return nil, err
	}
	cfg.SigningKey = bytes.Clone(cfg.SigningKey)
	cfg.WebhookCA = bytes.Clone(cfg.WebhookCA)
	return &CNPGKindWriterFence{cfg: cfg, client: client, checks: make(chan struct{}, 1)}, nil
}

// StopIssuing closes the signer and returns the last signed horizon, if any.
// Keep the protected route in force while dispatch stops, writer CREATE
// authorization is revoked, outstanding requests drain and the horizon passes.
// Allow for the full maximum interval if the authority ended without reporting.
func (f *CNPGKindWriterFence) StopIssuing() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = true
	clear(f.cfg.SigningKey)
	return f.interval.ValidUntil
}

func (f *CNPGKindWriterFence) ReadFence(ctx context.Context, query CNPGWriterGuardFenceQuery) (CNPGWriterGuardFenceObservation, []byte, error) {
	var empty CNPGWriterGuardFenceObservation
	if ctx == nil || query.APIServer != f.cfg.APIServer || query.Namespace != f.cfg.Namespace ||
		query.Writer.Username != cnpgInstallationWriter || query.WebhookName != CNPGKindWriterFenceWebhook ||
		query.Revision.Name != cnpgKindWriterFenceVWC {
		return empty, nil, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, f.cfg.Timeout)
	defer cancel()
	select {
	case f.checks <- struct{}{}:
		defer func() { <-f.checks }()
	case <-ctx.Done():
		return empty, nil, dborderowner.ErrUnavailable
	}
	f.mu.Lock()
	stopped := f.stopped
	f.mu.Unlock()
	if stopped || ctx.Err() != nil {
		return empty, nil, dborderowner.ErrUnavailable
	}
	token, err := f.cfg.Credentials(ctx)
	if err != nil || len(token) > maxCNPGWriterBearerBytes || !cnpgWriterBearer.MatchString(token) {
		return empty, nil, dborderowner.ErrUnavailable
	}
	reader := cnpgKindFenceReader{origin: f.cfg.APIServer.Origin, client: f.client, token: token}
	snapshot, err := f.check(ctx, reader, query)
	if err != nil {
		return empty, nil, err
	}
	fingerprint, err := f.fingerprint(snapshot)
	if err != nil {
		return empty, nil, err
	}
	id, since, until, err := f.cfg.ConfirmInterval(ctx, f.cfg.Namespace.Scope.InstallationID, fingerprint)
	if err != nil || !jwsv1.ValidJTI(id) || since.IsZero() || until.Sub(since) != cnpgWriterGuardMaxLease {
		return empty, nil, dborderowner.ErrUnavailable
	}
	if err := reader.confirmActiveSnapshot(ctx, f.cfg.ProcessStart, snapshot); err != nil {
		return empty, nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now().UTC()
	if f.stopped || ctx.Err() != nil || now.Before(since) || !now.Before(until.Add(-cnpgAuditClockSkew)) {
		return empty, nil, dborderowner.ErrUnavailable
	}
	interval := CNPGWriterGuardFenceInterval{Mechanism: CNPGWriterGuardOperationalFence, ID: id,
		ActiveSince: since.UTC(), ValidUntil: until.UTC()}
	observation := CNPGWriterGuardFenceObservation{Query: query, Interval: interval, ObservedAt: now}
	body, err := CNPGWriterGuardFenceProofBody(observation)
	if err != nil {
		return empty, nil, err
	}
	f.interval = interval
	return observation, ed25519.Sign(f.cfg.SigningKey, body), nil
}

func (f *CNPGKindWriterFence) fingerprint(snapshot cnpgKindFenceSnapshot) ([sha256.Size]byte, error) {
	material := struct {
		Enrollment                                                                                    [sha256.Size]byte
		APIServer                                                                                     CNPGWriterGuardAPIServer
		ProcessStart                                                                                  time.Time
		Namespace                                                                                     NamespaceTarget
		Policy, Binding, Canary, Service, Writer, Qualifier, IoriNamespace, WriterRole, WriterBinding string
		CRDs                                                                                          [3]string
		Revision                                                                                      CNPGWriterGuardRevision
	}{
		Enrollment: f.cfg.EnrollmentSHA256, APIServer: f.cfg.APIServer, ProcessStart: f.cfg.ProcessStart.UTC(),
		Namespace: f.cfg.Namespace, Policy: snapshot.protection.policy.uid, Binding: snapshot.protection.binding.uid,
		Canary: snapshot.protection.canary.uid, Service: snapshot.serviceUID, Writer: snapshot.writerUID,
		Qualifier: snapshot.qualifierUID, IoriNamespace: snapshot.ioriNamespaceUID, WriterRole: snapshot.writerRoleUID,
		WriterBinding: snapshot.writerBindingUID, CRDs: snapshot.crdUIDs, Revision: snapshot.revision,
	}
	data, err := json.Marshal(material)
	if err != nil {
		return [sha256.Size]byte{}, dborderowner.ErrInvalid
	}
	return sha256.Sum256(append([]byte("iori/cnpg/kind-writer-fence/v1\x00"), data...)), nil
}

func (f *CNPGKindWriterFence) check(ctx context.Context, reader cnpgKindFenceReader,
	query CNPGWriterGuardFenceQuery,
) (cnpgKindFenceSnapshot, error) {
	var empty cnpgKindFenceSnapshot
	if err := reader.confirmProcess(ctx, f.cfg.ProcessStart); err != nil {
		return empty, err
	}
	before, err := reader.protection(ctx)
	if err != nil {
		return empty, err
	}
	if err := reader.confirmCanary(ctx, before.canary); err != nil {
		return empty, err
	}
	snapshot, qualifier, err := reader.checkDependencies(ctx, query)
	if err != nil {
		return empty, err
	}
	raw, _, err := reader.object(ctx, cnpgWriterGuardVWCPath, cnpgVWCVersion, "ValidatingWebhookConfiguration", "", cnpgKindWriterFenceVWC)
	if err != nil {
		return empty, err
	}
	caPin, err := CNPGKindWriterWebhookCABundleSHA256(f.cfg.WebhookCA, raw)
	if err != nil {
		return empty, err
	}
	endpoint := CNPGWriterGuardWebhookEndpoint{ServiceNamespace: "prt-iori", ServiceName: cnpgKindWriterFenceService,
		ServicePort: 443, CABundleSHA256: caPin}
	revision, err := VerifyCNPGQualificationWebhook(raw, query.Namespace, qualifier, cnpgKindWriterFenceVWC, CNPGKindWriterFenceWebhook, endpoint)
	if err != nil || revision != query.Revision {
		return empty, fmt.Errorf("CNPG writer fence webhook revision: %w", dborderowner.ErrDenied)
	}
	after, err := reader.protection(ctx)
	if err != nil || before != after {
		return empty, fmt.Errorf("CNPG writer fence protection changed across its probe: %w", dborderowner.ErrDenied)
	}
	if err := reader.confirmProcess(ctx, f.cfg.ProcessStart); err != nil {
		return empty, err
	}
	snapshot.protection, snapshot.revision = after, revision
	return snapshot, nil
}

// CNPGKindWriterWebhookCABundleSHA256 pins the original admitted caBundle
// bytes after comparison with the installed trust-manager issuer. Bundle
// issuance may omit the final newline in the same published PEM.
func CNPGKindWriterWebhookCABundleSHA256(publicPEM, vwcRaw []byte) ([sha256.Size]byte, error) {
	var empty [sha256.Size]byte
	object := jsonObject(vwcRaw)
	meta, _ := object["metadata"].(map[string]any)
	hooks, _ := object["webhooks"].([]any)
	if object["apiVersion"] != cnpgVWCVersion || object["kind"] != "ValidatingWebhookConfiguration" ||
		meta["name"] != cnpgKindWriterFenceVWC || len(hooks) != 1 || len(publicPEM) == 0 || len(publicPEM) > maxReviewSize {
		return empty, dborderowner.ErrDenied
	}
	hook, _ := hooks[0].(map[string]any)
	client, _ := hook["clientConfig"].(map[string]any)
	pem64, _ := client["caBundle"].(string)
	rawCA, err := base64.StdEncoding.Strict().DecodeString(pem64)
	if hook["name"] != CNPGKindWriterFenceWebhook || err != nil || !bytes.Equal(bytes.TrimSpace(rawCA), bytes.TrimSpace(publicPEM)) ||
		!x509.NewCertPool().AppendCertsFromPEM(rawCA) {
		return empty, dborderowner.ErrDenied
	}
	return sha256.Sum256(rawCA), nil
}
