// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// RoleProject is one canonical Account and Project permitted for the API peer.
type RoleProject struct {
	AccountID string `json:"accountId"`
	ProjectID string `json:"projectId"`
}

type RoleProofOwnerConfig struct {
	Profile          Profile
	CallerURI        string
	ExchangeCaller   string
	ExchangeAudience string
	Projects         []RoleProject
	SigningKey       SigningKey
	Timeout          time.Duration
}

// RoleReadBack verifies the derived role and policy against the installed Vault.
// A negative or uncertain decision cannot result in a proof.
type RoleReadBack interface {
	VerifyRole(context.Context, Scope) (bool, error)
}

type roleProofOwner struct {
	config   RoleProofOwnerConfig
	projects map[RoleProject]struct{}
	backend  RoleReadBack
}

// NewRoleProofOwner serves the role read-back protocol. The server must require
// and verify client certificates using the CA of this installation.
func NewRoleProofOwner(config RoleProofOwnerConfig, backend RoleReadBack) (http.Handler, error) {
	invalid := errors.New("invalid Vault role proof owner configuration")
	if backend == nil || config.Profile.AuthMode != "" || !validScopeProfile(config.Profile) || !ownerhttp.ValidPeerURI(config.CallerURI) ||
		!validCaller(config.ExchangeCaller) || !trustName.MatchString(config.ExchangeAudience) ||
		config.ExchangeAudience == config.Profile.VaultAudience || !validSigningKey(config.SigningKey) ||
		config.Timeout <= 0 || config.Timeout > maxWindow || len(config.Projects) == 0 {
		return nil, invalid
	}
	projects := make(map[RoleProject]struct{}, len(config.Projects))
	for _, scope := range config.Projects {
		if !jwsv1.ValidID(scope.AccountID) || !jwsv1.ValidID(scope.ProjectID) {
			return nil, invalid
		}
		if _, duplicate := projects[scope]; duplicate {
			return nil, invalid
		}
		projects[scope] = struct{}{}
	}
	config.SigningKey.Key = slices.Clone(config.SigningKey.Key)
	return &roleProofOwner{config: config, projects: projects, backend: backend}, nil
}

func (o *roleProofOwner) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() != roleOwnerPath || r.URL.ForceQuery || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !roleProofCaller(r.TLS, o.config.CallerURI) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), o.config.Timeout)
	defer cancel()
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRoleOwnerRequest))
	if err != nil {
		var oversized *http.MaxBytesError
		if errors.As(err, &oversized) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid role proof request", http.StatusBadRequest)
		return
	}
	var packet roleOwnerRequest
	if !jwsv1.DecodeCanonical(raw, &packet) || packet.Version != 1 ||
		packet.Scope.ACLPath != "" || packet.Scope.ACLDigest != "" || packet.Scope.ScopeDigest != "" ||
		!jwsv1.ValidJTI(packet.AttemptID) || !sha256Tag.MatchString(packet.MetadataHash) {
		http.Error(w, "invalid role proof request", http.StatusBadRequest)
		return
	}
	project := RoleProject{AccountID: packet.Scope.AccountID, ProjectID: packet.Scope.ProjectID}
	if _, allowed := o.projects[project]; !allowed || packet.InstallationID != o.config.Profile.InstallationID ||
		packet.Caller != o.config.ExchangeCaller || packet.ProfileDigest != o.config.Profile.VaultProfileDigest {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	scope, err := deriveProjectedRole(packet, o.config.Profile)
	if err != nil {
		http.Error(w, "invalid role proof request", http.StatusBadRequest)
		return
	}
	window, allowed := parseRoleProofWindow(packet, time.Now())
	if !allowed {
		http.Error(w, "Vault role proof unavailable", http.StatusServiceUnavailable)
		return
	}
	ctx, finish := context.WithDeadline(ctx, window.expires)
	defer finish()
	proof, err := o.prove(ctx, packet, scope, window)
	if err != nil {
		http.Error(w, "Vault role proof unavailable", http.StatusServiceUnavailable)
		return
	}
	response, err := json.Marshal(roleOwnerResponse{Version: 1, AttemptID: packet.AttemptID, MetadataHash: packet.MetadataHash, RoleJWS: proof})
	if err == nil {
		response, err = jcs.Transform(response)
	}
	if err != nil || len(response) > maxRoleOwnerResponse || ctx.Err() != nil || !time.Now().Before(window.expires) {
		http.Error(w, "Vault role proof unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(response)
}

func roleProofCaller(state *tls.ConnectionState, peer string) bool {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 || len(state.PeerCertificates) == 0 {
		return false
	}
	leaf := state.VerifiedChains[0][0]
	return leaf != nil && leaf.Equal(state.PeerCertificates[0]) && ownerhttp.MatchesPeerURI(leaf, peer)
}

func parseRoleProofWindow(packet roleOwnerRequest, now time.Time) (evidenceWindow, bool) {
	startedMS, startErr := strconv.ParseInt(packet.StartedAtMS, 10, 64)
	deadlineMS, deadlineErr := strconv.ParseInt(packet.DeadlineMS, 10, 64)
	if startErr != nil || deadlineErr != nil || startedMS <= 0 ||
		decimal(startedMS) != packet.StartedAtMS || decimal(deadlineMS) != packet.DeadlineMS {
		return evidenceWindow{}, false
	}
	started, deadline := time.UnixMilli(startedMS).UTC(), time.UnixMilli(deadlineMS).UTC()
	expires := deadline.Truncate(time.Second)
	if started.After(now) || !deadline.After(started) || deadline.Sub(started) > maxWindow ||
		!now.Before(expires) || expires.Unix() > jwsv1.MaxSafeEpoch {
		return evidenceWindow{}, false
	}
	return evidenceWindow{started: started, deadline: deadline, expires: expires}, true
}

// deriveProjectedRole works only from the minimal role request. It does not
// synthesize the actor expiry, source registration or CAS predecessor required
// by the grant issuer. Those checks still use the original signed metadata.
func deriveProjectedRole(packet roleOwnerRequest, profile Profile) (Scope, error) {
	input := packet.Scope
	version, err := strconv.ParseInt(input.ResourceVersion, 10, 64)
	if err != nil || version <= 0 || decimal(version) != input.ResourceVersion {
		return Scope{}, ErrScope
	}
	req := vaultkv.GrantRequest{
		Access: vaultkv.Access{RPC: input.RPC}, Purpose: input.Purpose, Operation: input.Operation,
		Target: vaultkv.Target{AccountID: input.AccountID, ProjectID: input.ProjectID, ApplicationID: input.ApplicationID,
			EnvironmentID: input.EnvironmentID, Kind: vaultkv.Kind(input.Kind), ResourceID: input.ResourceID, Version: version},
	}
	var authorizations []Authorization
	if isScopeMutation(input.Purpose) {
		mutation, found := scopeMutations[input.RPC]
		principal, userID, hasPrincipal := strings.Cut(input.SubjectID, ":")
		if !found || mutation.Kind != req.Target.Kind || !ids.IsValid(input.IntentID, "ior") || !hasPrincipal ||
			(principal != "user" && principal != "service_account") || !jwsv1.ValidID(userID) || !jwsv1.ValidID(input.ClientID) {
			return Scope{}, ErrScope
		}
		if (mutation.Action == "create" && version != 1) || (mutation.Action == "update" && version <= 1) {
			return Scope{}, ErrScope
		}
		if mutation.Action == "delete" {
			req.Target.RetireOperationID = input.IntentID
		}
		primary := mutation.authorization("iori_"+input.Kind+":"+input.ResourceID, "iori_environment:"+input.EnvironmentID)
		authorizations = []Authorization{primary}
	} else {
		var valid bool
		authorizations, valid = scopeAuthorizations(req)
		if !valid || input.SubjectID != "" || input.ClientID != "" || input.IntentID != "" {
			return Scope{}, ErrScope
		}
	}
	var kv vaultkv.Client
	vaultPath, err := kv.Path(req.Target)
	if err != nil {
		return Scope{}, ErrScope
	}
	acl, valid := scopeACL(req, profile.KVMount, vaultPath)
	if !valid {
		return Scope{}, ErrScope
	}
	primary := authorizations[len(authorizations)-1]
	return completeRoleScope(Scope{
		InstallationID: profile.InstallationID, AttemptID: packet.AttemptID, RPC: input.RPC,
		SubjectID: input.SubjectID, ClientID: input.ClientID, IntentID: input.IntentID, OperationID: input.IntentID,
		AccountID: input.AccountID, ProjectID: input.ProjectID, ApplicationID: input.ApplicationID, EnvironmentID: input.EnvironmentID,
		Kind: input.Kind, ResourceID: input.ResourceID, Version: input.ResourceVersion, Purpose: input.Purpose, Operation: input.Operation,
		VaultPath: vaultPath, ACL: acl, AuthzObject: primary.Object, Relation: primary.Relation, Authorizations: authorizations,
		VaultProfileDigest: profile.VaultProfileDigest, VaultAudience: profile.VaultAudience,
	}, profile)
}

func (o *roleProofOwner) prove(ctx context.Context, packet roleOwnerRequest, scope Scope, window evidenceWindow) (string, error) {
	if ctx.Err() != nil {
		return "", vaultkv.ErrUnavailable
	}
	verified, err := o.backend.VerifyRole(ctx, scope)
	observed := time.Now().UTC()
	if err != nil || !verified || ctx.Err() != nil || observed.Before(window.started) || !observed.Before(window.expires) {
		return "", vaultkv.ErrUnavailable
	}
	jti, err := uuid.NewRandom()
	if err != nil || jti.String() == packet.AttemptID {
		return "", vaultkv.ErrUnavailable
	}
	return signEd25519(o.config.SigningKey, roleType, roleClaims{
		evidenceClaims: evidenceClaims{
			SV: 1, Issuer: o.config.SigningKey.Issuer, Audience: o.config.ExchangeAudience,
			IssuedAt: observed.Unix(), NotBefore: observed.Unix(), ExpiresAt: window.expires.Unix(), JTI: jti.String(),
			InstallationID: packet.InstallationID, Caller: packet.Caller, AttemptID: packet.AttemptID,
			StartedAtMS: packet.StartedAtMS, DeadlineMS: packet.DeadlineMS,
		},
		MetadataHash: packet.MetadataHash, VaultPath: scope.VaultPath, Role: scope.Role, Policy: scope.Policy,
		RoleDigest: scope.RoleDigest, ACLDigest: scope.ACLDigest, VaultProfileDigest: scope.VaultProfileDigest,
		ObservedAtMS: decimal(observed.UnixMilli()),
	})
}
