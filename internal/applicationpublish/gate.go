// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package applicationpublish connects the interactive Iori audience to the
// site's separate image pipeline. Registry credentials never enter the API.
package applicationpublish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	PublicPrefix = "/pipeline/v1/applications/"
	OwnerPath    = "/internal/v1/application-images"
	OwnerURI     = "spiffe://iori-kind.local/owners/application-publisher"
	ClientURI    = "spiffe://iori-kind.local/owners/application-publication-client"
	Destination  = "zot.prt-zot.svc.cluster.local:5000"
	maxBody      = 2048
)

var sourceRepository = regexp.MustCompile(`^iori/imports/[a-z0-9]+([._-][a-z0-9]+)*$`)

type Import struct {
	Source string `json:"source"`
}

// Order is the complete message crossing the mTLS boundary. Both the
// application address and the initiating user are established by the gate.
type Order struct {
	AccountID     string `json:"accountId"`
	ApplicationID string `json:"applicationId"`
	Subject       string `json:"subject"`
	Source        string `json:"source"`
}

type Result struct {
	State string `json:"state"`
	Image string `json:"image,omitempty"`
}

type catalog interface {
	GetRegistration(context.Context, string, string) (store.Registration, error)
}

type importAuthority interface {
	access.Authority
	ImageImportTokenID(context.Context, access.Actor) (string, error)
}

type importRequester interface {
	RequestImageImport(context.Context, store.ImageImportIntent, store.ImageImportPermit) (string, error)
}

type Dispatcher interface {
	Post(context.Context, []byte) ([]byte, error)
}

type Gate struct {
	registry, installation string
	authority              importAuthority
	catalog                catalog
	imports                importRequester
	slots                  chan struct{}
}

func NewGate(sourceRegistry, installation string, authority importAuthority, db catalog, requests importRequester) (*Gate, error) {
	if !ValidRegistry(sourceRegistry) || installation == "" || authority == nil || db == nil || requests == nil {
		return nil, errors.New("invalid external image publication profile")
	}
	return &Gate{registry: sourceRegistry, installation: installation, authority: authority, catalog: db,
		imports: requests, slots: make(chan struct{}, 8)}, nil
}

func ValidRegistry(host string) bool {
	ref, err := spec.ParseImage(host + "/iori/imports/pin@sha256:" + strings.Repeat("1", 64))
	return err == nil && ref.Registry == host && host != Destination && strings.Contains(host, ":")
}

func ValidSource(source, host string) bool {
	ref, err := spec.ParseImage(source)
	return err == nil && ref.Registry == host && ValidRegistry(host) && sourceRepository.MatchString(ref.Repository) &&
		ref.Registry+"/"+ref.Repository+"@"+ref.Digest == source
}

func (o Order) Image(host string) (string, bool) {
	repo, ok := registry.WorkloadApplicationRepository(o.AccountID, o.ApplicationID)
	if !ok || !strings.HasPrefix(o.Subject, "user:") || !ids.IsValid(strings.TrimPrefix(o.Subject, "user:"), "usr") || !ValidSource(o.Source, host) {
		return "", false
	}
	_, digest, _ := strings.Cut(o.Source, "@")
	return Destination + "/" + repo + "@" + digest, true
}

// Decode accepts one bounded, canonical message. Duplicate fields and aliases
// are rejected before a registry address or a workload identity is used.
func Decode(raw []byte, target any) bool {
	if len(raw) == 0 || len(raw) > maxBody || json.Unmarshal(raw, target) != nil {
		return false
	}
	encoded, err := json.Marshal(target)
	var compact bytes.Buffer
	return err == nil && json.Compact(&compact, raw) == nil && bytes.Equal(encoded, compact.Bytes())
}

func (g *Gate) Mount(next http.Handler, accepting func() bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, PublicPrefix) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		if !accepting() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		select {
		case g.slots <- struct{}{}:
			defer func() { <-g.slots }()
		default:
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		result, status := g.admit(r)
		w.WriteHeader(status)
		if status == http.StatusOK || status == http.StatusAccepted {
			_ = json.NewEncoder(w).Encode(result)
		}
	})
}

func (g *Gate) admit(r *http.Request) (Result, int) {
	var zero Result
	app, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, PublicPrefix), ":importImage")
	if !ok || !jwsv1.ValidApplicationID(app) || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Method != http.MethodPost {
		return zero, http.StatusNotFound
	}
	if len(r.Header.Values("Authorization")) != 1 || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return zero, http.StatusUnauthorized
	}
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
		return zero, http.StatusUnsupportedMediaType
	}
	input, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	var request Import
	if err != nil || !Decode(input, &request) || !ValidSource(request.Source, g.registry) {
		return zero, http.StatusBadRequest
	}
	ctx := access.WithTraceID(r.Context(), ids.NewID("req"))
	actor, err := g.authority.Authenticate(ctx, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if err != nil {
		return zero, authError(err)
	}
	if !strings.HasPrefix(actor.SubjectID, "user:") || !ids.IsValid(strings.TrimPrefix(actor.SubjectID, "user:"), "usr") ||
		actor.Level < 2 || actor.Level > 3 || !time.Now().Before(actor.ExpiresAt) || actor.InstallationController {
		return zero, http.StatusForbidden
	}
	row, err := g.catalog.GetRegistration(ctx, store.ConfirmApplicationRPC, app)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return zero, http.StatusServiceUnavailable
	}
	order := Order{AccountID: row.Address.AccountID, ApplicationID: app, Subject: actor.SubjectID, Source: request.Source}
	target, valid := order.Image(g.registry)
	if err != nil || !valid || row.Address.ApplicationID != app || row.Address.EnvironmentID != "" ||
		!ids.IsValid(row.Address.ProjectID, "prj") || !row.Confirmed || !row.ParentConfirmed ||
		!registrationversion.Valid(row.NativeSourceVersion) || (actor.AccountID != "" && row.Address.AccountID != actor.AccountID) {
		return zero, http.StatusForbidden
	}
	allowed, err := g.authority.Check(ctx, actor, "iori_application:"+app, "v_publishimagerepository")
	if err != nil {
		return zero, authError(err)
	}
	if !allowed || !time.Now().Before(actor.ExpiresAt) {
		return zero, http.StatusForbidden
	}
	tokenID, err := g.authority.ImageImportTokenID(ctx, actor)
	if err != nil {
		return zero, authError(err)
	}
	_, digest, _ := strings.Cut(target, "@")
	permitExpires := time.Now().Add(PermitLifetime)
	if actor.ExpiresAt.Before(permitExpires) {
		permitExpires = actor.ExpiresAt
	}
	state, err := g.imports.RequestImageImport(ctx, store.ImageImportIntent{
		Installation: g.installation, Address: row.Address, Digest: digest, Source: order.Source,
	}, store.ImageImportPermit{
		ID: ids.NewID("req"), Subject: actor.SubjectID, TokenID: tokenID,
		RegistrationVersion: row.NativeSourceVersion, Expires: permitExpires,
	})
	if errors.Is(err, store.ErrImageImportConflict) {
		return zero, http.StatusUnprocessableEntity
	}
	if err != nil {
		return zero, http.StatusServiceUnavailable
	}
	switch state {
	case "published":
		return Result{State: "published", Image: target}, http.StatusOK
	case "pending", "running":
		return Result{State: "pending"}, http.StatusAccepted
	case "failed":
		return zero, http.StatusUnprocessableEntity
	default:
		return zero, http.StatusServiceUnavailable
	}
}

func authError(err error) int {
	if errors.Is(err, access.ErrUnauthenticated) {
		return http.StatusUnauthorized
	}
	return http.StatusServiceUnavailable
}

func Client(cfg ownerhttp.Config) (*ownerhttp.Client, error) {
	if cfg.PeerURI != OwnerURI || cfg.ClientCertificate.Leaf == nil || !ownerhttp.MatchesPeerURI(cfg.ClientCertificate.Leaf, ClientURI) {
		return nil, errors.New("invalid client or peer identity for image publication")
	}
	cfg.Path, cfg.RequestLimit, cfg.ResponseLimit = OwnerPath, maxBody, maxBody
	return ownerhttp.New(cfg)
}
