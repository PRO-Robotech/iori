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
	assignmentOpenBaoV2AuthorizePath  = "/internal/iori/v1/openbao-current-authorization"
	assignmentOpenBaoV2RevalidatePath = "/internal/iori/v1/openbao-current-revalidation"
	assignmentOpenBaoV2CredentialPath = "/internal/iori/v1/openbao-current-credential"
	assignmentOpenBaoV2LeasePath      = "/internal/iori/v1/openbao-initial-binding-lease"
	assignmentOpenBaoV2PortLimit      = 16 << 10
)

type assignmentOpenBaoV2GrantRequest struct {
	ID            string                                     `json:"id"`
	ObservationID string                                     `json:"observationId"`
	ActorUID      string                                     `json:"actorUid"`
	Receipt       kindidentity.DatabaseEnrollmentReceipt     `json:"receipt"`
	Target        kindidentity.DatabaseCurrentBindingTarget  `json:"target"`
	Purpose       kindidentity.DatabaseCurrentBindingPurpose `json:"purpose"`
	Probe         dbordereffect.OpenBaoCurrentProbe          `json:"probe,omitzero"`
}

func (r assignmentOpenBaoV2GrantRequest) valid() bool {
	target, receipt := r.Target, r.Receipt
	if !jwsv1.ValidJTI(r.ID) || !jwsv1.ValidJTI(r.ObservationID) || !jwsv1.ValidJTI(r.ActorUID) ||
		receipt.Version != kindidentity.DatabaseEnrollmentKubernetesVersion ||
		receipt.Generation != target.Enrollment.Generation || receipt.Scope != target.Order.Key.Scope ||
		receipt.Namespace != target.Vault.Namespace || receipt.NamespaceID != target.Enrollment.NamespaceID ||
		receipt.BindingMount != target.Vault.KVMount || receipt.BindingAccessor != target.Enrollment.MountAccessor ||
		target.ServerSPKI == ([sha256.Size]byte{}) || target.Vault.Origin != databaseOpenBaoOrigin {
		return false
	}
	if _, err := kindidentity.DatabaseEnrollmentReceiptSHA256(receipt); err != nil {
		return false
	}
	if _, err := kindidentity.ValidateDatabaseCurrentBindingTarget(target, r.Purpose); err != nil {
		return false
	}
	switch r.Purpose {
	case kindidentity.DatabaseCurrentBindingValues:
		return r.Probe == dbordereffect.OpenBaoVersionOne
	case kindidentity.DatabaseCurrentBindingMetadata:
		return r.Probe == dbordereffect.OpenBaoMetadataBefore || r.Probe == dbordereffect.OpenBaoMetadataAfter
	default:
		return r.Purpose == kindidentity.DatabaseCurrentBindingAudit && r.Probe == ""
	}
}

type assignmentOpenBaoV2Grant struct {
	Request          assignmentOpenBaoV2GrantRequest `json:"request"`
	WriterSessionID  string                          `json:"writerSessionId"`
	AssignmentSHA256 [sha256.Size]byte               `json:"assignmentSha256"`
	IssuedAt         time.Time                       `json:"issuedAt"`
	ExpiresAt        time.Time                       `json:"expiresAt"`
	Proof            []byte                          `json:"proof,omitzero"`
}

func (g assignmentOpenBaoV2Grant) body() ([]byte, error) {
	g.Proof = nil
	raw, err := json.Marshal(g)
	return append([]byte("iori/database/openbao/current-binding-grant/v2\x00"), raw...), err
}

func (g assignmentOpenBaoV2Grant) verify(public ed25519.PublicKey, now time.Time) bool {
	if len(g.Proof) != ed25519.SignatureSize || len(public) != ed25519.PublicKeySize || !g.Request.valid() ||
		!jwsv1.ValidJTI(g.WriterSessionID) || g.AssignmentSHA256 == ([sha256.Size]byte{}) ||
		g.IssuedAt.IsZero() || now.Before(g.IssuedAt) || !now.Before(g.ExpiresAt) || g.ExpiresAt.Sub(g.IssuedAt) > dborderowner.DatabaseProviderProbeLifetime {
		return false
	}
	body, err := g.body()
	return err == nil && ed25519.Verify(public, body, g.Proof)
}

type assignmentOpenBaoV2LeaseRequest struct {
	Nonce   string                                    `json:"nonce"`
	Receipt kindidentity.DatabaseEnrollmentReceipt    `json:"receipt"`
	Server  [sha256.Size]byte                         `json:"serverSpkiSha256"`
	Query   dbordereffect.OpenBaoBindingIssuanceQuery `json:"query"`
}

type assignmentOpenBaoV2LeaseReply struct {
	Nonce string                                      `json:"nonce"`
	Lease dbordereffect.OpenBaoBindingEnrollmentLease `json:"lease"`
	Proof []byte                                      `json:"proof"`
}

type assignmentOpenBaoV2GrantAcknowledgment struct {
	ID string `json:"id"`
}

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
	Platform           AssignmentDatabaseOpenBaoV2Endpoint       `json:"platform"`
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
	grant, revalidate, lease, values, metadata, audit *ownerhttp.Client
	public                                            ed25519.PublicKey
	config                                            AssignmentDatabaseOpenBaoV2PortsConfig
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
	endpoints := [...]AssignmentDatabaseOpenBaoV2Endpoint{config.Platform, config.Values, config.Metadata}
	slots := [...]**ownerhttp.Client{&p.audit, &p.values, &p.metadata}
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
		if i == 0 {
			transport.Path = assignmentOpenBaoV2AuthorizePath
			if p.grant, err = ownerhttp.New(transport); err != nil {
				return nil, err
			}
			transport.Path = assignmentOpenBaoV2RevalidatePath
			if p.revalidate, err = ownerhttp.New(transport); err != nil {
				return nil, err
			}
			transport.Path = assignmentOpenBaoV2LeasePath
			if p.lease, err = ownerhttp.New(transport); err != nil {
				return nil, err
			}
		}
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
	var response assignmentOpenBaoV2LeaseReply
	if err := postAssignmentOpenBaoV2(ctx, p.lease, req, &response); err != nil || response.Nonce != req.Nonce || response.Lease.Query != query ||
		len(response.Proof) != ed25519.SignatureSize {
		return none, nil, dborderowner.ErrUnavailable
	}
	return response.Lease, response.Proof, nil
}

func (p *AssignmentDatabaseOpenBaoV2Ports) OpenCurrent(ctx context.Context, report DatabaseEnrollmentReportReadback) (
	AssignmentDatabaseOpenBaoV2Current, error,
) {
	r := report.Receipt
	if p == nil || ctx == nil || ctx.Err() != nil || r.Version != kindidentity.DatabaseEnrollmentKubernetesVersion {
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
		HashAudit: func(ctx context.Context, input dbordereffect.OpenBaoCurrentHashInput) (dbordereffect.OpenBaoCurrentHashes, error) {
			if input.Query.Role != audit {
				return dbordereffect.OpenBaoCurrentHashes{}, dborderowner.ErrDenied
			}
			t := target(input.Query.Read)
			secret, err := p.credential(ctx, p.audit, assignmentOpenBaoV2GrantRequest{
				ObservationID: input.Query.ObservationID, ActorUID: audit.UID, Receipt: r, Target: t, Purpose: kindidentity.DatabaseCurrentBindingAudit,
			})
			if err != nil {
				return dbordereffect.OpenBaoCurrentHashes{}, err
			}
			return kindidentity.HashDatabaseCurrentBinding(ctx, t.Vault.Origin, p.config.OpenBaoCAFile, t.ServerSPKI, secret, input)
		},
	}, nil
}

func (p *AssignmentDatabaseOpenBaoV2Ports) credential(ctx context.Context, client *ownerhttp.Client, request assignmentOpenBaoV2GrantRequest) (
	dbordereffect.OpenBaoBindingNativeRequestCredential, error,
) {
	var none dbordereffect.OpenBaoBindingNativeRequestCredential
	id, err := uuid.NewRandom()
	if err != nil {
		return none, dborderowner.ErrUnavailable
	}
	request.ID = id.String()
	if !request.valid() {
		return none, dborderowner.ErrDenied
	}
	var grant assignmentOpenBaoV2Grant
	if err := postAssignmentOpenBaoV2(ctx, p.grant, request, &grant); err != nil || !grant.verify(p.public, time.Now()) ||
		!sameAssignmentOpenBaoV2GrantRequest(grant.Request, request) {
		return none, dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, grant.ExpiresAt)
	defer cancel()
	var secret dbordereffect.OpenBaoBindingNativeRequestCredential
	path, err := kindidentity.ValidateDatabaseCurrentBindingTarget(request.Target, request.Purpose)
	if err != nil {
		return none, err
	}
	namespace := request.Target.Vault.Namespace
	if request.Purpose == kindidentity.DatabaseCurrentBindingAudit {
		namespace = ""
	}
	if err := postAssignmentOpenBaoV2(ctx, client, grant, &secret); err != nil || ctx.Err() != nil ||
		secret.Path != path || secret.Namespace != namespace || !time.Now().Before(secret.ExpiresAt) ||
		secret.ExpiresAt.After(grant.ExpiresAt) || len(secret.Token) == 0 || len(secret.Token) > 16<<10 || strings.TrimSpace(secret.Token) != secret.Token {
		return none, dborderowner.ErrUnavailable
	}
	var ack assignmentOpenBaoV2GrantAcknowledgment
	if err := postAssignmentOpenBaoV2(ctx, p.revalidate, grant, &ack); err != nil || ack.ID != request.ID ||
		ctx.Err() != nil || !time.Now().Before(secret.ExpiresAt) {
		return none, dborderowner.ErrUnavailable
	}
	return secret, nil
}

func sameAssignmentOpenBaoV2GrantRequest(first, second assignmentOpenBaoV2GrantRequest) bool {
	firstDigest, firstErr := kindidentity.DatabaseEnrollmentReceiptSHA256(first.Receipt)
	secondDigest, secondErr := kindidentity.DatabaseEnrollmentReceiptSHA256(second.Receipt)
	return firstErr == nil && secondErr == nil && firstDigest == secondDigest &&
		first.ID == second.ID && first.ObservationID == second.ObservationID && first.ActorUID == second.ActorUID && first.Target == second.Target &&
		first.Purpose == second.Purpose && first.Probe == second.Probe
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
	if err := decodeStrictJSON(packet, reply, "OpenBao V2 authority reply"); err != nil {
		return dborderowner.ErrDenied
	}
	return nil
}
