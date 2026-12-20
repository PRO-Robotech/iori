// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	assignmentOpenBaoV2CredentialPath = "/internal/iori/v1/openbao-current-credential"
	assignmentOpenBaoV2PortLimit      = 16 << 10
)

type (
	assignmentOpenBaoV2GrantRequest = kindidentity.DatabaseBindingGrantRequest
	assignmentOpenBaoV2Grant        = kindidentity.DatabaseBindingGrant
	assignmentOpenBaoV2LeaseRequest = kindidentity.DatabaseBindingLeaseRequest
	assignmentOpenBaoV2LeaseReply   = kindidentity.DatabaseBindingLeaseReply
)

// AssignmentDatabaseOpenBaoV2Endpoint uses the installation's authenticated
// mTLS client and the exact serving SPKI of one independently run owner.
type AssignmentDatabaseOpenBaoV2Endpoint struct {
	Owner              ReadOwner `json:"owner"`
	PeerSPKISHA256     string    `json:"peerSpkiSha256,omitempty"`
	PeerSPKISHA256File string    `json:"peerSpkiSha256File,omitempty"`
}

func assignmentDatabaseOpenBaoV2Pin(literal, file string) ([sha256.Size]byte, error) {
	switch {
	case literal != "" && file == "":
		return ownerFingerprint(literal)
	case literal == "" && file != "":
		return databaseProjectedPin(file)
	default:
		return [sha256.Size]byte{}, dborderowner.ErrInvalid
	}
}

type AssignmentDatabaseOpenBaoV2PortsConfig struct {
	Values             AssignmentDatabaseOpenBaoV2Endpoint       `json:"values"`
	Metadata           AssignmentDatabaseOpenBaoV2Endpoint       `json:"metadata"`
	ValuesUID          string                                    `json:"valuesUid"`
	MetadataUID        string                                    `json:"metadataUid"`
	AuditUID           string                                    `json:"auditUid"`
	Kubernetes         *kindidentity.DatabaseV2RuntimeKubernetes `json:"kubernetes,omitempty"`
	GrantPublicKeyFile string                                    `json:"grantPublicKeyFile"`
	OpenBaoCAFile      string                                    `json:"openBaoCAFile"`
}

// AssignmentDatabaseOpenBaoV2Ports joins the installed private authorities.
// It retains the public grant key and the controller's mTLS client identities.
type AssignmentDatabaseOpenBaoV2Ports struct {
	values, metadata *ownerhttp.Client
	audit            *assignmentDatabaseOpenBaoAuditReader
	sessions         *activeDatabaseWriterSessions
	public           ed25519.PublicKey
	config           AssignmentDatabaseOpenBaoV2PortsConfig
}

func NewAssignmentDatabaseOpenBaoV2Ports(config AssignmentDatabaseOpenBaoV2PortsConfig) (*AssignmentDatabaseOpenBaoV2Ports, error) {
	if config.Kubernetes == nil && !assignmentDatabaseOpenBaoV2DistinctUIDs(config.ValuesUID, config.MetadataUID, config.AuditUID) {
		return nil, dborderowner.ErrInvalid
	}
	if config.Kubernetes != nil {
		if !config.Kubernetes.Valid() || config.ValuesUID != "" || config.MetadataUID != "" || config.AuditUID != "" {
			return nil, dborderowner.ErrInvalid
		}
		projected := *config.Kubernetes
		config.Kubernetes = &projected
	}
	public, err := loadD5LeasePublicKey(config.GrantPublicKeyFile)
	if err != nil || !validMaterialPath(config.OpenBaoCAFile) {
		return nil, dborderowner.ErrUnavailable
	}
	p := &AssignmentDatabaseOpenBaoV2Ports{public: public, config: config}
	endpoints := [...]AssignmentDatabaseOpenBaoV2Endpoint{config.Values, config.Metadata}
	slots := [...]**ownerhttp.Client{&p.values, &p.metadata}
	seen := make(map[[sha256.Size]byte]bool, len(endpoints))
	for i, endpoint := range endpoints {
		transport, _, err := loadV2ControllerEndpoint(endpoint.Owner, dborderowner.DatabaseProviderProbeLifetime)
		if err != nil {
			return nil, err
		}
		pin, err := assignmentDatabaseOpenBaoV2Pin(endpoint.PeerSPKISHA256, endpoint.PeerSPKISHA256File)
		if err != nil || pin == ([sha256.Size]byte{}) || pin == sha256.Sum256(transport.ClientCertificate.Leaf.RawSubjectPublicKeyInfo) || seen[pin] {
			return nil, dborderowner.ErrDenied
		}
		seen[pin] = true
		transport.PeerSPKISHA256 = pin
		transport.RequestLimit, transport.ResponseLimit = assignmentOpenBaoV2PortLimit, assignmentOpenBaoV2PortLimit
		transport.MinTLSVersion, transport.CancelDialWithRequest = tls.VersionTLS13, true
		transport.Path = assignmentOpenBaoV2CredentialPath
		client, err := ownerhttp.New(transport)
		if err != nil {
			return nil, err
		}
		*slots[i] = client
	}
	return p, nil
}

func assignmentDatabaseOpenBaoV2DistinctUIDs(values, metadata, audit string) bool {
	return jwsv1.ValidJTI(values) && jwsv1.ValidJTI(metadata) && jwsv1.ValidJTI(audit) && values != metadata && values != audit && metadata != audit
}

func (p *AssignmentDatabaseOpenBaoV2Ports) roleUIDs(ctx context.Context) ([3]string, error) {
	uids := [3]string{p.config.ValuesUID, p.config.MetadataUID, p.config.AuditUID}
	if p.config.Kubernetes != nil {
		group, ctx := errgroup.WithContext(ctx)
		purposes := [...]kindidentity.DatabaseCurrentBindingPurpose{kindidentity.DatabaseCurrentBindingValues,
			kindidentity.DatabaseCurrentBindingMetadata, kindidentity.DatabaseCurrentBindingAudit}
		for i, purpose := range purposes {
			group.Go(func() error {
				uid, err := p.config.Kubernetes.RoleUID(ctx, purpose)
				uids[i] = uid
				return err
			})
		}
		if err := group.Wait(); err != nil {
			return [3]string{}, dborderowner.ErrUnavailable
		}
	}
	if !assignmentDatabaseOpenBaoV2DistinctUIDs(uids[0], uids[1], uids[2]) {
		return [3]string{}, dborderowner.ErrDenied
	}
	return uids, nil
}

func (p *AssignmentDatabaseOpenBaoV2Ports) ReadLease(ctx context.Context, report DatabaseEnrollmentReportReadback,
	query dbordereffect.OpenBaoBindingIssuanceQuery,
) (dbordereffect.OpenBaoBindingEnrollmentLease, []byte, error) {
	var none dbordereffect.OpenBaoBindingEnrollmentLease
	if p == nil || ctx == nil || ctx.Err() != nil {
		return none, nil, dborderowner.ErrUnavailable
	}
	nonce, err := uuid.NewRandom()
	if err != nil {
		return none, nil, dborderowner.ErrUnavailable
	}
	req := assignmentOpenBaoV2LeaseRequest{Nonce: nonce.String(), Receipt: report.Receipt, Server: report.OpenBaoServerSPKISHA256, Query: query}
	order := query.Claim.Request.Intent.Order
	result, err := p.readControl(ctx, kindidentity.DatabaseBindingControlRequest{Kind: kindidentity.DatabaseBindingSignLease,
		Nonce: req.Nonce, Key: order.Key, Generation: report.Receipt.Generation, SignLease: &req})
	if err != nil || result.Lease == nil {
		return none, nil, dborderowner.ErrUnavailable
	}
	return result.Lease.Lease, result.Lease.Proof, nil
}

func (p *AssignmentDatabaseOpenBaoV2Ports) OpenCurrent(ctx context.Context, report DatabaseEnrollmentReportReadback) (
	AssignmentDatabaseOpenBaoV2Current, error,
) {
	r := report.Receipt
	if p == nil || p.sessions == nil || p.audit == nil || ctx == nil || ctx.Err() != nil || r.Version != kindidentity.DatabaseEnrollmentKubernetesVersion {
		return AssignmentDatabaseOpenBaoV2Current{}, dborderowner.ErrDenied
	}
	uids, err := p.roleUIDs(ctx)
	if err != nil {
		return AssignmentDatabaseOpenBaoV2Current{}, err
	}
	target := func(query dbordereffect.OpenBaoBindingReadQuery) kindidentity.DatabaseCurrentBindingTarget {
		return kindidentity.DatabaseCurrentBindingTarget{Order: query.Order, Vault: query.Target.Vault, Binding: query.Target.Binding,
			Enrollment: databaseidentity.OpenBaoEnrollment{Generation: r.Generation, NamespaceID: query.Source.NamespaceID, MountAccessor: query.Source.MountAccessor},
			ServerSPKI: report.OpenBaoServerSPKISHA256}
	}
	issue := func(authority *ownerhttp.Client, role dbordereffect.OpenBaoCurrentRole,
		purpose kindidentity.DatabaseCurrentBindingPurpose,
	) dbordereffect.IssueOpenBaoCurrentCredential {
		return func(ctx context.Context, access dbordereffect.OpenBaoCurrentAccess) (dbordereffect.OpenBaoCurrentCredential, error) {
			var none dbordereffect.OpenBaoCurrentCredential
			t := target(access.Query)
			path, err := kindidentity.ValidateDatabaseCurrentBindingTarget(t, purpose)
			if err != nil || access.Role != role || access.Path != path ||
				(purpose == kindidentity.DatabaseCurrentBindingValues && access.Version != "1") ||
				(purpose == kindidentity.DatabaseCurrentBindingMetadata && access.Version != "") {
				return none, dborderowner.ErrDenied
			}
			secret, err := p.credential(ctx, authority, assignmentOpenBaoV2GrantRequest{
				ObservationID: access.ObservationID, ActorUID: role.UID, Receipt: r, Target: t, Purpose: purpose, Probe: access.Probe,
			})
			if err != nil {
				return none, err
			}
			return dbordereffect.OpenBaoCurrentCredential{Access: access, Token: secret.Token, ExpiresAt: secret.ExpiresAt}, nil
		}
	}
	values := dbordereffect.OpenBaoCurrentRole{Principal: assignmentOpenBaoValuesPrincipal, UID: uids[0]}
	metadata := dbordereffect.OpenBaoCurrentRole{Principal: assignmentOpenBaoMetadataPrincipal, UID: uids[1]}
	audit := dbordereffect.OpenBaoCurrentRole{Principal: assignmentOpenBaoHashPrincipal, UID: uids[2]}
	return AssignmentDatabaseOpenBaoV2Current{ValuesRole: values, MetadataRole: metadata, AuditHashRole: audit,
		IssueValues:   issue(p.values, values, kindidentity.DatabaseCurrentBindingValues),
		IssueMetadata: issue(p.metadata, metadata, kindidentity.DatabaseCurrentBindingMetadata),
		HashAudit: func(ctx context.Context, query dbordereffect.OpenBaoCurrentHashQuery) (dbordereffect.OpenBaoCurrentHashes, error) {
			var none dbordereffect.OpenBaoCurrentHashes
			if query.Role != audit || query.NativeRead.ReaderUID != values.UID {
				return none, dborderowner.ErrDenied
			}
			request := assignmentOpenBaoV2GrantRequest{ObservationID: query.ObservationID, ActorUID: audit.UID, Receipt: r,
				Target: target(query.Read), Purpose: kindidentity.DatabaseCurrentBindingAudit, AuditRead: &query.NativeRead}
			grant, err := p.authorizeCurrent(ctx, request)
			if err != nil {
				return none, err
			}
			proof, err := p.revalidateCurrent(ctx, grant)
			if err != nil {
				return none, err
			}
			return p.audit.readCurrent(ctx, query, *proof)
		},
	}, nil
}

func (p *AssignmentDatabaseOpenBaoV2Ports) credential(ctx context.Context, client *ownerhttp.Client, request assignmentOpenBaoV2GrantRequest) (
	dbordereffect.OpenBaoBindingNativeRequestCredential, error,
) {
	var none dbordereffect.OpenBaoBindingNativeRequestCredential
	grant, err := p.authorizeCurrent(ctx, request)
	if err != nil {
		return none, err
	}
	ctx, cancel := context.WithDeadline(ctx, grant.ExpiresAt)
	defer cancel()
	var secret dbordereffect.OpenBaoBindingNativeRequestCredential
	path, err := kindidentity.ValidateDatabaseCurrentBindingTarget(request.Target, request.Purpose)
	if err != nil {
		return none, err
	}
	namespace := request.Target.Vault.Namespace
	if err := postAssignmentOpenBaoV2(ctx, client, grant, &secret); err != nil || ctx.Err() != nil ||
		secret.Path != path || secret.Namespace != namespace || !time.Now().Before(secret.ExpiresAt) ||
		secret.ExpiresAt.After(grant.ExpiresAt) || len(secret.Token) == 0 || len(secret.Token) > 16<<10 || strings.TrimSpace(secret.Token) != secret.Token {
		return none, dborderowner.ErrUnavailable
	}
	proof, err := p.revalidateCurrent(ctx, grant)
	if err != nil || !time.Now().Before(secret.ExpiresAt) {
		return none, dborderowner.ErrUnavailable
	}
	if proof.ValidUntil.Before(secret.ExpiresAt) {
		secret.ExpiresAt = proof.ValidUntil
	}
	return secret, nil
}

func (p *AssignmentDatabaseOpenBaoV2Ports) authorizeCurrent(ctx context.Context, request assignmentOpenBaoV2GrantRequest) (
	assignmentOpenBaoV2Grant, error,
) {
	var none assignmentOpenBaoV2Grant
	id, err := uuid.NewRandom()
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	request.ID = id.String()
	if !request.Valid() {
		return none, dborderowner.ErrDenied
	}
	result, err := p.readControl(ctx, kindidentity.DatabaseBindingControlRequest{Kind: kindidentity.DatabaseBindingAuthorize,
		Nonce: request.ID, Key: request.Target.Order.Key, Generation: request.Receipt.Generation, Authorize: &request})
	if err != nil || result.Grant == nil || !result.Grant.Verify(p.public, time.Now()) {
		return none, dborderowner.ErrUnavailable
	}
	return *result.Grant, nil
}

func (p *AssignmentDatabaseOpenBaoV2Ports) revalidateCurrent(ctx context.Context, grant assignmentOpenBaoV2Grant) (
	*assignmentOpenBaoV2ControlProof, error,
) {
	nonce, err := uuid.NewRandom()
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	request := grant.Request
	proof, err := p.readControl(ctx, kindidentity.DatabaseBindingControlRequest{Kind: kindidentity.DatabaseBindingRevalidate,
		Nonce: nonce.String(), Key: request.Target.Order.Key, Generation: request.Receipt.Generation, Revalidate: &grant})
	if err != nil || !proof.Revalidated || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	return proof, nil
}

type assignmentOpenBaoV2ControlProof struct {
	Request                                    kindidentity.DatabaseBindingControlRequest `json:"request"`
	*kindidentity.DatabaseBindingControlResult `json:"result"`
}

func (p *AssignmentDatabaseOpenBaoV2Ports) readControl(ctx context.Context, request kindidentity.DatabaseBindingControlRequest) (
	*assignmentOpenBaoV2ControlProof, error,
) {
	if p == nil || p.sessions == nil || ctx == nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	writer, err := p.sessions.lookup(ctx, request.Key.Scope)
	if err != nil || p.sessions.bindingControl == nil || !jwsv1.ValidJTI(writer.publicationID) {
		return nil, dborderowner.ErrUnavailable
	}
	request.WriterSessionID = writer.publicationID
	return readActiveDatabaseWriter(ctx, p.sessions, writer, func(live context.Context) (*assignmentOpenBaoV2ControlProof, error) {
		writer.bindingWaits.Add(1)
		defer writer.bindingWaits.Add(-1)
		select {
		case writer.bindingWake <- struct{}{}:
		default:
		}
		return p.requestControl(live, request, p.sessions.bindingControl)
	})
}

func (p *AssignmentDatabaseOpenBaoV2Ports) requestControl(ctx context.Context, request kindidentity.DatabaseBindingControlRequest,
	submit kindidentity.DatabaseBindingControlSource,
) (*assignmentOpenBaoV2ControlProof, error) {
	started := time.Now().UTC()
	until := started.Add(dborderowner.DatabaseProviderProbeLifetime)
	if request.Revalidate != nil && request.Revalidate.ExpiresAt.Before(until) {
		until = request.Revalidate.ExpiresAt
	}
	ctx, stop := context.WithDeadline(ctx, until)
	defer stop()
	deadline, _ := ctx.Deadline()
	request.Version, request.StartedAt, request.Deadline = 1, started, deadline.UTC()
	result, err := submit(ctx, request)
	if err != nil || result == nil || ctx.Err() != nil || !result.Verify(request, p.public, time.Now()) || result.Denied {
		return nil, dborderowner.ErrUnavailable
	}
	return &assignmentOpenBaoV2ControlProof{Request: request, DatabaseBindingControlResult: result}, nil
}

func postAssignmentOpenBaoV2[T any](ctx context.Context, client *ownerhttp.Client, request any, reply *T) error {
	raw, err := json.Marshal(request)
	if err != nil {
		return dborderowner.ErrDenied
	}
	defer clear(raw)
	packet, err := client.Post(ctx, raw)
	defer clear(packet)
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	if !decodeDatabaseOwnerPacket(packet, reply) {
		return dborderowner.ErrDenied
	}
	return nil
}
