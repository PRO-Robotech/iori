// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	cnpgkube "github.com/PRO-Robotech/iori/internal/cnpgmetrics/kube"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	assignmentDatabaseAuditPath  = "/internal/iori/v1/cnpg-native-audit-cut"
	assignmentDatabaseAuditLimit = 8 << 10
)

// The operator enrolls a dedicated mTLS caller and mounts the sink's JSONL
// stream read-only. The authority certifies the exact prefix for each challenge
// only after it confirms continuous native coverage on the pinned API server.
type assignmentDatabaseOrderAudit struct {
	Owner                   ReadOwner                          `json:"owner"`
	AuditFile               string                             `json:"auditFile,omitempty"`
	KindConfigurationSHA256 string                             `json:"kindConfigurationSha256,omitempty"`
	KindPeerSPKISHA256      string                             `json:"kindPeerSpkiSha256,omitempty"`
	CutPublicKey            string                             `json:"cutPublicKey"`
	ItemReader              *assignmentDatabaseOrderItemReader `json:"itemReader,omitempty"`
}

type assignmentDatabaseOrderItemReader struct {
	Username  string       `json:"username"`
	UID       string       `json:"uid"`
	TokenFile string       `json:"tokenFile"`
	KindNode  cnpgKindNode `json:"kindNode,omitzero"`
}

type assignmentDatabaseAuditRequest struct {
	Version int                                   `json:"version"`
	Query   dbordereffect.CNPGNativeAuditCutQuery `json:"query"`
}

type assignmentDatabaseAuditResponse struct {
	Version   int                              `json:"version"`
	Cut       dbordereffect.CNPGNativeAuditCut `json:"cut"`
	Signature string                           `json:"signature"`
}

type assignmentDatabaseOrderAuditReader struct {
	path              string
	kindConfiguration [sha256.Size]byte
	key               ed25519.PublicKey
	client            *ownerhttp.Client
	itemReader        assignmentDatabaseOrderItemReader
	timeout           time.Duration
}

func (cfg *assignmentDatabaseOrderAudit) open(budget time.Duration, claims *controllerEndpointClaims) (*assignmentDatabaseOrderAuditReader, error) {
	if cfg == nil {
		return nil, nil
	}
	var zero [sha256.Size]byte
	kindConfig, kindPeer := cnpgAuditSHA256(cfg.KindConfigurationSHA256), cnpgAuditSHA256(cfg.KindPeerSPKISHA256)
	if cfg.KindConfigurationSHA256 != "" || cfg.KindPeerSPKISHA256 != "" {
		if kindConfig == zero || kindPeer == zero || cfg.AuditFile != "" || cfg.ItemReader == nil {
			return nil, errors.New("Kind CNPG observation requires its own policy, serving pin and item reader")
		}
	} else if !validMaterialPath(cfg.AuditFile) || cfg.AuditFile == cfg.Owner.TLS.CertificateFile || cfg.AuditFile == cfg.Owner.TLS.KeyFile ||
		cfg.AuditFile == cfg.Owner.TLS.CAFile {
		return nil, errors.New("database order audit requires a separate protected native audit file")
	}
	var itemReader assignmentDatabaseOrderItemReader
	if cfg.ItemReader != nil {
		itemReader = *cfg.ItemReader
		if (kindConfig != zero && (!itemReader.KindNode.valid() || itemReader.Username != cnpgItemReaderUsername || itemReader.KindNode.UID == itemReader.UID)) ||
			(kindConfig == zero && itemReader.KindNode != (cnpgKindNode{})) {
			return nil, dborderowner.ErrInvalid
		}
		if itemReader.Username == "" || !jwsv1.ValidJTI(itemReader.UID) || !validMaterialPath(itemReader.TokenFile) ||
			itemReader.TokenFile == cfg.AuditFile || itemReader.TokenFile == cfg.Owner.TLS.CertificateFile ||
			itemReader.TokenFile == cfg.Owner.TLS.KeyFile || itemReader.TokenFile == cfg.Owner.TLS.CAFile {
			return nil, errors.New("database order item readback requires a separate Kubernetes reader identity and token file")
		}
	}
	key, err := decodeProofKey(cfg.CutPublicKey)
	if err != nil || key.Equal(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))) {
		return nil, errors.New("database order audit requires an independent audit-cut signing key")
	}
	transport, pin, err := loadV2ControllerEndpoint(cfg.Owner, budget)
	if err != nil {
		return nil, errors.New("could not load the database order audit authority transport")
	}
	clientKey, _ := transport.ClientCertificate.Leaf.PublicKey.(ed25519.PublicKey)
	if key.Equal(clientKey) || !claimControllerEndpoint(pin, claims.origins, claims.identities) {
		return nil, errors.New("database order audit requires a separate authority endpoint and client identity")
	}
	reader := &assignmentDatabaseOrderAuditReader{path: cfg.AuditFile, kindConfiguration: kindConfig, key: key, itemReader: itemReader, timeout: budget}
	if kindConfig != zero {
		if kindPeer == sha256.Sum256(transport.ClientCertificate.Leaf.RawSubjectPublicKeyInfo) {
			return nil, dborderowner.ErrDenied
		}
		// The remaining capture material readers use the enrolled direct
		// endpoint. The native CREATE evidence itself comes from Iori API.
		return reader, nil
	}
	transport.Path = assignmentDatabaseAuditPath
	transport.RequestLimit = assignmentDatabaseAuditLimit
	transport.ResponseLimit = assignmentDatabaseAuditLimit
	transport.MinTLSVersion = tls.VersionTLS13
	transport.CancelDialWithRequest = true
	reader.client, err = ownerhttp.New(transport)
	if err != nil {
		return nil, errors.New("could not open the database order audit authority transport")
	}
	return reader, nil
}

func (r *assignmentDatabaseOrderAuditReader) readCut(ctx context.Context, query dbordereffect.CNPGNativeAuditCutQuery,
) (dbordereffect.CNPGNativeAuditCut, []byte, error) {
	var none dbordereffect.CNPGNativeAuditCut
	if ctx == nil || ctx.Err() != nil {
		return none, nil, dborderowner.ErrUnavailable
	}
	if !jwsv1.ValidJTI(query.Challenge) || query.Create == (dbordereffect.CNPGCreateAuditQuery{}) ||
		query.Qualification != (dbordereffect.CNPGQualificationAuditQuery{}) {
		return none, nil, dborderowner.ErrInvalid
	}
	body, err := json.Marshal(assignmentDatabaseAuditRequest{Version: 1, Query: query})
	if err != nil {
		return none, nil, dborderowner.ErrInvalid
	}
	raw, err := r.client.Post(ctx, body)
	if err != nil || ctx.Err() != nil {
		return none, nil, dborderowner.ErrUnavailable
	}
	var response assignmentDatabaseAuditResponse
	if !decodeDatabaseOwnerPacket(raw, &response) || response.Version != 1 || response.Cut.Query != query {
		return none, nil, dborderowner.ErrDenied
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(response.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(signature) != response.Signature {
		return none, nil, dborderowner.ErrDenied
	}
	return response.Cut, signature, nil
}

func (r *assignmentDatabaseOrderAuditReader) bind(lifetime context.Context, runtime *NativeDatabaseOrderRuntime) error {
	owner, cnpg := &runtime.Owner, &runtime.Owner.CNPG
	if cnpg.Observer.ReadAudit != nil || r.key.Equal(cnpg.Plan.ApprovalKey) || r.key.Equal(owner.OpenBao.IssuanceVerificationKey) {
		return dborderowner.ErrInvalid
	}
	for _, proof := range owner.Proof.Keys {
		if r.key.Equal(proof.PublicKey) {
			return dborderowner.ErrInvalid
		}
	}
	if err := runtime.loadWriterGuard(); err != nil {
		return err
	}
	if !cnpg.Guard.CoversWriter(cnpg.Writer, cnpg.Observer.WebhookName) || cnpg.Observer.Namespace != cnpg.Writer.Namespace {
		return dborderowner.ErrDenied
	}
	var read dbordereffect.ReadCNPGCreateAudit
	if r.kindConfiguration != ([sha256.Size]byte{}) {
		epoch := dbordereffect.CNPGNativeAuditCoverageEpoch{APIServer: cnpg.Guard.APIServer(), Namespace: cnpg.Writer.Namespace, ConfigurationSHA256: r.kindConfiguration}
		source, err := r.openKindCreateAudit(lifetime, runtime.GuardConfigFile, cnpg.Writer.CAFile, epoch.APIServer)
		if err != nil {
			return err
		}
		observation, err := dbordereffect.NewCNPGKindCreateAudit(epoch, r.key, source)
		if err != nil {
			return err
		}
		read = observation
	} else {
		source, err := dbordereffect.NewCNPGNativeAuditSource(dbordereffect.CNPGNativeAuditSourceConfig{
			APIServer: cnpg.Guard.APIServer(), Namespace: cnpg.Writer.Namespace, Path: r.path,
			CutPublicKey: r.key, ReadCut: r.readCut,
		})
		if err != nil {
			return err
		}
		read = source.ReadCreateAudit
	}
	if r.itemReader != (assignmentDatabaseOrderItemReader{}) {
		if cnpg.Observer.ReadItem != nil || cnpg.Observer.VerifyNamespace != nil || cnpg.Writer.VerifyNamespace == nil {
			return dborderowner.ErrInvalid
		}
		credentials, err := r.itemReader.credentials(cnpg.Writer, r.timeout)
		if err != nil {
			return err
		}
		items, err := dbordereffect.NewCNPGCreateItemReader(dbordereffect.CNPGCreateItemReaderConfig{
			Guard: cnpg.Guard, Writer: cnpg.Writer, WebhookName: cnpg.Observer.WebhookName, Timeout: r.timeout,
			Reader:      dbordereffect.WriterIdentity{Username: r.itemReader.Username, UID: r.itemReader.UID},
			Credentials: credentials,
		})
		if err != nil {
			return err
		}
		if cnpg.TenantMetrics || runtime.tenantLogs != nil {
			if r.itemReader.Username != cnpgkube.ReaderUsername {
				return dborderowner.ErrDenied
			}
			ownership, err := cnpgkube.NewOwnershipReader(cnpgkube.OwnershipReaderConfig{
				Origin: cnpg.Writer.Origin, CAFile: cnpg.Writer.CAFile, Roots: cnpg.Writer.RootCAs,
				ServerSPKI: cnpg.Writer.ServerSPKISHA256, ReaderUID: r.itemReader.UID,
				Credentials: credentials, Timeout: min(r.timeout, dborderowner.DatabaseProviderProbeLifetime),
			})
			if err != nil {
				return err
			}
			if cnpg.TenantMetrics {
				cnpg.ReadCNPGMetricsOwnership = bindAssignmentDatabaseRead(lifetime, ownership.Observe)
			}
			if runtime.tenantLogs != nil {
				cnpg.ReadCNPGLogsOwnership = bindAssignmentDatabaseRead(lifetime, ownership.ObserveLogs)
			}
		}
		cnpg.Observer.ReadItem = bindAssignmentDatabaseRead(lifetime, items)
		cnpg.Observer.VerifyNamespace = cnpg.Writer.VerifyNamespace
	}
	// The guard is already loaded from the enrolled profile. Reuse the same
	// instance when the owner starts so the writer and its audit share a pin.
	runtime.GuardConfigFile = ""
	cnpg.Observer.ReadAudit = bindAssignmentDatabaseRead(lifetime, read)
	return nil
}

func bindAssignmentDatabaseRead[Query, Result any](lifetime context.Context, load func(context.Context, Query) (Result, error),
) func(context.Context, Query) (Result, error) {
	return func(ctx context.Context, query Query) (Result, error) {
		var unavailable Result
		if ctx == nil || ctx.Err() != nil || lifetime.Err() != nil {
			return unavailable, dborderowner.ErrUnavailable
		}
		read, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(lifetime, cancel)
		defer stop()
		defer cancel()
		result, err := load(read, query)
		if read.Err() != nil || lifetime.Err() != nil {
			return unavailable, dborderowner.ErrUnavailable
		}
		return result, err
	}
}
