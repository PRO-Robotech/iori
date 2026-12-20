// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const CNPGMigrationStagingMount = "db-migration"

type CNPGMigrationStageAction string

const (
	CNPGMigrationStageRead    CNPGMigrationStageAction = "read"
	CNPGMigrationStageCreate  CNPGMigrationStageAction = "create"
	CNPGMigrationStageInspect CNPGMigrationStageAction = "inspect"
	CNPGMigrationStageDestroy CNPGMigrationStageAction = "destroy"
)

// CNPGMigrationStageClaim identifies one action on one exact KV path.
// The issuer reads the control journal independently before minting a
// no-default-policy credential for the current version and action.
type CNPGMigrationStageClaim struct {
	Record    CNPGMigrationLeaseRecord
	Action    CNPGMigrationStageAction
	Namespace string
	Path      string
}

type CNPGMigrationStageGrant struct {
	Claim     CNPGMigrationStageClaim
	Token     string `json:"-"`
	ExpiresAt time.Time
}

func (CNPGMigrationStageGrant) String() string   { return "[CNPG migration staging grant redacted]" }
func (CNPGMigrationStageGrant) GoString() string { return "[CNPG migration staging grant redacted]" }

type IssueCNPGMigrationStageGrant func(context.Context, CNPGMigrationStageClaim) (CNPGMigrationStageGrant, error)

type CNPGMigrationOpenBaoStageConfig struct {
	Vault            vaultkv.Endpoint
	RootCAs          *x509.CertPool
	ServerSPKISHA256 [sha256.Size]byte
	Timeout          time.Duration
	Issue            IssueCNPGMigrationStageGrant
}

type CNPGMigrationOpenBaoStage struct {
	vault  vaultkv.Endpoint
	origin url.URL
	client *http.Client
	issue  IssueCNPGMigrationStageGrant
}

func NewCNPGMigrationOpenBaoStage(config CNPGMigrationOpenBaoStageConfig) (*CNPGMigrationOpenBaoStage, error) {
	if config.Vault.Validate() != nil || config.Vault.KVMount != CNPGMigrationStagingMount ||
		config.RootCAs == nil || config.RootCAs.Equal(x509.NewCertPool()) ||
		config.ServerSPKISHA256 == ([sha256.Size]byte{}) || config.Timeout <= 0 || config.Issue == nil {
		return nil, dborderowner.ErrInvalid
	}
	origin, err := url.Parse(config.Vault.Origin)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	client := openBaoBindingClient(OpenBaoBrokerConfig{RootCAs: config.RootCAs.Clone(), Timeout: min(config.Timeout, vaultkv.MaxOperationTime)})
	client.Transport.(*http.Transport).TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != config.ServerSPKISHA256 {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	return &CNPGMigrationOpenBaoStage{vault: config.Vault, origin: *origin, client: client, issue: config.Issue}, nil
}

// OpenCNPGMigrationStagedPasswordReader exposes only the exact native GET for
// version 1. A missing stage is returned without attempting CAS creation.
func OpenCNPGMigrationStagedPasswordReader(config CNPGMigrationOpenBaoStageConfig) (ReadCNPGMigrationStagedPassword, func(), error) {
	stage, err := NewCNPGMigrationOpenBaoStage(config)
	if err != nil {
		return nil, nil, err
	}
	return stage.read, stage.Close, nil
}

func (c *CNPGMigrationOpenBaoStage) Close() {
	if c != nil && c.client != nil {
		c.client.CloseIdleConnections()
	}
}

// CNPGMigrationStagePath is the canonical literal ACL path without /v1/.
func CNPGMigrationStagePath(record CNPGMigrationLeaseRecord, action CNPGMigrationStageAction) (string, error) {
	if !record.Valid() || (!record.open() && record.Phase != CNPGMigrationClosing) {
		return "", dborderowner.ErrDenied
	}
	var verb string
	switch action {
	case CNPGMigrationStageRead, CNPGMigrationStageCreate:
		verb = "data"
	case CNPGMigrationStageInspect:
		verb = "metadata"
	case CNPGMigrationStageDestroy:
		verb = "destroy"
	default:
		return "", dborderowner.ErrInvalid
	}
	if (verb == "metadata" || verb == "destroy") && record.Phase != CNPGMigrationClosing ||
		action == CNPGMigrationStageRead && record.Phase == CNPGMigrationClosing {
		return "", dborderowner.ErrDenied
	}
	key := record.Request.Key
	scope := key.Database.Order.Key.Scope
	address := scope.Address
	return strings.Join([]string{CNPGMigrationStagingMount, verb, scope.InstallationID, address.AccountID,
		address.ProjectID, address.EnvironmentID, key.Database.SourceID, key.DecisionID}, "/"), nil
}

type cnpgMigrationStageData struct {
	ApprovalDigest string `json:"approvalDigest"`
	LeaseDigest    string `json:"leaseDigest"`
	JobUID         string `json:"jobUid"`
	PodUID         string `json:"podUid"`
	ExpiresAt      string `json:"expiresAt"`
	Password       string `json:"password,omitempty"`
	Closed         bool   `json:"closed,omitempty"`
}

func migrationStageData(q CNPGMigrationLeaseRequest) cnpgMigrationStageData {
	return cnpgMigrationStageData{ApprovalDigest: q.Key.ApprovalDigest, LeaseDigest: q.Key.LeaseDigest,
		JobUID: q.Key.JobUID, PodUID: q.Key.PodUID, ExpiresAt: q.ExpiresAt.Format(time.RFC3339Nano)}
}

func (c *CNPGMigrationOpenBaoStage) Stage(ctx context.Context, record CNPGMigrationLeaseRecord) ([]byte, error) {
	if !record.Valid() || !record.open() {
		return nil, dborderowner.ErrDenied
	}
	password, err := c.read(ctx, record)
	if !errors.Is(err, dborderowner.ErrNotFound) {
		return password, err
	}
	var random [32]byte
	defer clear(random[:])
	if _, err := rand.Read(random[:]); err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	data := migrationStageData(record.Request)
	data.Password = base64.RawURLEncoding.EncodeToString(random[:])
	// Always recover through the exact native read. A lost create response
	// and racing CAS=0 writers follow the same recovery path.
	createErr := c.create(ctx, record, data)
	password, err = c.read(ctx, record)
	if err != nil && errors.Is(createErr, dborderowner.ErrDenied) {
		return nil, createErr
	}
	if errors.Is(err, dborderowner.ErrNotFound) {
		return nil, dborderowner.ErrDenied
	}
	return password, err
}

func (c *CNPGMigrationOpenBaoStage) read(ctx context.Context, record CNPGMigrationLeaseRecord) ([]byte, error) {
	raw, err := c.call(ctx, record, CNPGMigrationStageRead, nil)
	defer clear(raw)
	if err != nil {
		return nil, err
	}
	var response struct {
		Data struct {
			Data     json.RawMessage `json:"data"`
			Metadata struct {
				Version      int64  `json:"version"`
				Destroyed    bool   `json:"destroyed"`
				DeletionTime string `json:"deletion_time"`
			} `json:"metadata"`
		} `json:"data"`
	}
	var payload cnpgMigrationStageData
	if !decodeMigrationStage(raw, &response) || json.Unmarshal(response.Data.Data, &payload) != nil ||
		response.Data.Metadata.Version != 1 || response.Data.Metadata.Destroyed || response.Data.Metadata.DeletionTime != "" {
		return nil, dborderowner.ErrUnavailable
	}
	password := []byte(payload.Password)
	payload.Password = ""
	if payload != migrationStageData(record.Request) || !validMigrationPassword(password) || !record.open() {
		clear(password)
		return nil, dborderowner.ErrDenied
	}
	return password, nil
}

func (c *CNPGMigrationOpenBaoStage) create(ctx context.Context, record CNPGMigrationLeaseRecord, data cnpgMigrationStageData) error {
	body, err := json.Marshal(struct {
		Options struct {
			CAS int `json:"cas"`
		} `json:"options"`
		Data cnpgMigrationStageData `json:"data"`
	}{Data: data})
	defer clear(body)
	if err != nil {
		return dborderowner.ErrUnavailable
	}
	reply, err := c.call(ctx, record, CNPGMigrationStageCreate, body)
	clear(reply)
	return err
}

func (c *CNPGMigrationOpenBaoStage) Destroy(ctx context.Context, record CNPGMigrationLeaseRecord) error {
	if !record.Valid() || record.Phase != CNPGMigrationClosing {
		return dborderowner.ErrDenied
	}
	destroyed, err := c.destroyed(ctx, record)
	if errors.Is(err, dborderowner.ErrNotFound) {
		tombstone := migrationStageData(record.Request)
		tombstone.Closed = true
		createErr := c.create(ctx, record, tombstone)
		destroyed, err = c.destroyed(ctx, record)
		if err != nil && errors.Is(createErr, dborderowner.ErrDenied) {
			return createErr
		}
	}
	if err != nil || destroyed {
		return err
	}
	raw, err := c.call(ctx, record, CNPGMigrationStageDestroy, []byte(`{"versions":[1]}`))
	clear(raw)
	if errors.Is(err, dborderowner.ErrDenied) {
		return err
	}
	confirmed, readErr := c.destroyed(ctx, record)
	if readErr != nil || !confirmed {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func (c *CNPGMigrationOpenBaoStage) destroyed(ctx context.Context, record CNPGMigrationLeaseRecord) (bool, error) {
	raw, err := c.call(ctx, record, CNPGMigrationStageInspect, nil)
	defer clear(raw)
	if err != nil {
		return false, err
	}
	var response struct {
		Data struct {
			CurrentVersion int64 `json:"current_version"`
			Versions       map[string]struct {
				Destroyed *bool `json:"destroyed"`
			} `json:"versions"`
		} `json:"data"`
	}
	if !decodeMigrationStage(raw, &response) || response.Data.CurrentVersion != 1 ||
		len(response.Data.Versions) != 1 || response.Data.Versions["1"].Destroyed == nil {
		return false, dborderowner.ErrDenied
	}
	return *response.Data.Versions["1"].Destroyed, nil
}

func (c *CNPGMigrationOpenBaoStage) call(ctx context.Context, record CNPGMigrationLeaseRecord, action CNPGMigrationStageAction,
	body []byte,
) ([]byte, error) {
	if c == nil || c.client == nil || ctx == nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	path, err := CNPGMigrationStagePath(record, action)
	if err != nil {
		return nil, err
	}
	claim := CNPGMigrationStageClaim{Record: record, Action: action, Namespace: c.vault.Namespace, Path: path}
	grant, err := c.issue(ctx, claim)
	if err != nil || ctx.Err() != nil {
		return nil, migrationBrokerError(err)
	}
	now := time.Now()
	if grant.Claim != claim || len(grant.Token) > maxOpenBaoBindingToken || !openBaoBindingToken.MatchString(grant.Token) ||
		!grant.ExpiresAt.After(now) || grant.ExpiresAt.Sub(now) > maxOpenBaoBindingTTL ||
		(record.Phase != CNPGMigrationClosing && (!record.open() || grant.ExpiresAt.After(record.Request.ExpiresAt))) {
		return nil, dborderowner.ErrDenied
	}
	ctx, cancel := context.WithDeadline(ctx, grant.ExpiresAt)
	defer cancel()
	endpoint := c.origin
	endpoint.Path = "/v1/" + path
	method := http.MethodGet
	switch action {
	case CNPGMigrationStageRead:
		endpoint.RawQuery = "version=1"
	case CNPGMigrationStageCreate:
		method = http.MethodPost
	case CNPGMigrationStageDestroy:
		method = http.MethodPut
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	request.GetBody = nil
	request.Header.Set("X-Vault-Token", grant.Token)
	request.Header.Set("X-Vault-No-Request-Forwarding", "true")
	request.Header.Set("Cache-Control", "no-store")
	if method != http.MethodGet {
		request.Header.Set("Content-Type", "application/json")
	}
	if claim.Namespace != "" {
		request.Header.Set("X-Vault-Namespace", claim.Namespace)
	}
	response, err := c.client.Do(request)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK, http.StatusNoContent:
	case http.StatusForbidden:
		return nil, dborderowner.ErrDenied
	case http.StatusNotFound:
		if method == http.MethodGet {
			return nil, dborderowner.ErrNotFound
		}
		return nil, dborderowner.ErrUnavailable
	default:
		return nil, dborderowner.ErrUnavailable
	}
	const responseLimit = 32 << 10
	raw, err := io.ReadAll(io.LimitReader(response.Body, responseLimit+1))
	if err != nil || len(raw) > responseLimit || ctx.Err() != nil {
		clear(raw)
		return nil, dborderowner.ErrUnavailable
	}
	return raw, nil
}

func decodeMigrationStage(raw []byte, out any) bool {
	canonical, err := jcs.Transform(raw)
	defer clear(canonical)
	return err == nil && json.Unmarshal(canonical, out) == nil
}
