// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"crypto/hmac"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// The protected route uses the signed millisecond deadline directly. A
// logical version remains a decimal string to preserve every int64 in JCS.
type protectedProofClaims struct {
	Version         int                 `json:"sv"`
	Issuer          string              `json:"iss"`
	Audience        string              `json:"aud"`
	JTI             string              `json:"jti"`
	StartedAtMS     int64               `json:"started_at_ms"`
	IssuedAtMS      int64               `json:"issued_at_ms"`
	DeadlineMS      int64               `json:"deadline_ms"`
	InstallationID  string              `json:"installation_id"`
	ProfileDigest   string              `json:"profile_digest"`
	Origin          string              `json:"origin"`
	Namespace       string              `json:"namespace"`
	PhysicalVersion int                 `json:"physical_version"`
	Credential      protectedCredential `json:"credential"`
	Target          protectedTarget     `json:"target"`
	RPC             string              `json:"rpc"`
	Purpose         vaultkv.Purpose     `json:"purpose"`
	Operation       vaultkv.Operation   `json:"operation"`
	Route           protectedRoute      `json:"route"`
	ACLDigest       string              `json:"acl_digest"`
	ScopeDigest     string              `json:"scope_digest"`
	Projection      protectedProjection `json:"projection"`
	Intent          *protectedIntent    `json:"intent,omitempty"`
	Write           *protectedWrite     `json:"write,omitempty"`
}

type protectedCredential struct {
	Issuer          string `json:"iss"`
	Subject         string `json:"sub"`
	SubjectID       string `json:"subject_id"`
	Audience        string `json:"aud"`
	AccountID       string `json:"account_id,omitempty"`
	PrimaryClientID string `json:"primary_client_id"`
	VaultClientID   string `json:"vault_client_id"`
	TokenDigest     string `json:"token_digest"`
}

type protectedTarget struct {
	AccountID                 string       `json:"account_id"`
	ProjectID                 string       `json:"project_id"`
	ApplicationID             string       `json:"application_id"`
	EnvironmentID             string       `json:"environment_id"`
	Kind                      vaultkv.Kind `json:"kind"`
	ResourceID                string       `json:"resource_id"`
	LogicalVersion            string       `json:"logical_version"`
	RetireOperationID         string       `json:"retire_operation_id,omitempty"`
	RegistrationSourceVersion string       `json:"registration_source_version"`
}

type protectedRoute struct {
	Method   string `json:"method"`
	Path     string `json:"path"`
	RawQuery string `json:"query"`
}

type protectedProjection struct {
	Revision string `json:"revision"`
	Digest   string `json:"digest"`
}

type protectedIntent struct {
	ID              string `json:"id"`
	ExpectedVersion string `json:"expected_version"`
	MarkerDigest    string `json:"marker_digest"`
}

type protectedWrite struct {
	CAS   int    `json:"cas"`
	KeyID string `json:"body_key_id"`
	MAC   string `json:"body_mac"`
}

func makeProtectedClaims(profile *protectedProofProfile, issuer string, now time.Time, req vaultkv.GrantRequest,
	route vaultkv.Route, token ProtectedToken, scope Scope, projection AppliedProjection,
) protectedProofClaims {
	_, subject, _ := strings.Cut(token.Actor.SubjectID, ":")
	claims := protectedProofClaims{
		Version: 1, Issuer: issuer, Audience: profile.audience, JTI: req.AttemptID,
		StartedAtMS: req.StartedAt.UnixMilli(), IssuedAtMS: now.UnixMilli(), DeadlineMS: req.Deadline.UnixMilli(),
		InstallationID: profile.profile.InstallationID, ProfileDigest: profile.profile.VaultProfileDigest,
		Origin: profile.endpoint.Origin, Namespace: profile.endpoint.Namespace, PhysicalVersion: 1,
		Credential: protectedCredential{
			Issuer: token.Issuer, Subject: subject, SubjectID: token.Actor.SubjectID, Audience: token.Audience,
			AccountID: token.Actor.AccountID, PrimaryClientID: req.Access.Actor.ClientID, VaultClientID: token.Actor.ClientID,
			TokenDigest: "sha256:" + hex.EncodeToString(token.Digest[:]),
		},
		Target: protectedTarget{
			AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID,
			EnvironmentID: scope.EnvironmentID, Kind: req.Target.Kind, ResourceID: scope.ResourceID, LogicalVersion: scope.Version,
			RetireOperationID: req.Target.RetireOperationID, RegistrationSourceVersion: scope.RegistrationSourceVersion,
		},
		RPC: scope.RPC, Purpose: scope.Purpose, Operation: scope.Operation, Route: fromProtectedRoute(route),
		ACLDigest: scope.ACLDigest, ScopeDigest: scope.RoleDigest,
		Projection: protectedProjection{Revision: projection.Revision, Digest: projection.Digest},
	}
	if isScopeMutation(req.Purpose) {
		claims.Intent = &protectedIntent{ID: scope.IntentID, ExpectedVersion: scope.ExpectedVersion, MarkerDigest: scope.MarkerDigest}
	}
	return claims
}

func (c protectedProofClaims) request(profile *protectedProofProfile, now time.Time, token ProtectedToken) (vaultkv.GrantRequest, bool) {
	started, issued, deadline := time.UnixMilli(c.StartedAtMS), time.UnixMilli(c.IssuedAtMS), time.UnixMilli(c.DeadlineMS)
	if c.Version != 1 || c.Audience != profile.audience || c.InstallationID != profile.profile.InstallationID ||
		c.ProfileDigest != profile.profile.VaultProfileDigest || c.Origin != profile.endpoint.Origin ||
		c.Namespace != profile.endpoint.Namespace || c.PhysicalVersion != 1 || !jwsv1.ValidJTI(c.JTI) ||
		!validProtectedWindow(started, issued, deadline, now) || deadline.After(token.Actor.ExpiresAt) ||
		!validProtectedProjection(AppliedProjection(c.Projection)) || !c.Credential.matches(token) ||
		isScopeMutation(c.Purpose) != (c.Intent != nil) {
		return vaultkv.GrantRequest{}, false
	}

	source, validSource := registrationversion.Parse(c.Target.RegistrationSourceVersion)
	version, canonicalVersion := protectedVersion(c.Target.LogicalVersion)
	if !validSource || !canonicalVersion {
		return vaultkv.GrantRequest{}, false
	}
	request := vaultkv.GrantRequest{
		Access: vaultkv.Access{
			Actor: access.Actor{
				SubjectID: token.Actor.SubjectID, ClientID: c.Credential.PrimaryClientID,
				AccountID: token.Actor.AccountID, ExpiresAt: token.Actor.ExpiresAt,
			},
			RPC: c.RPC, RegistrationSourceVersion: source.UTC(),
		},
		Target: vaultkv.Target{
			AccountID: c.Target.AccountID, ProjectID: c.Target.ProjectID, ApplicationID: c.Target.ApplicationID,
			EnvironmentID: c.Target.EnvironmentID, Kind: c.Target.Kind, ResourceID: c.Target.ResourceID, Version: version,
			RetireOperationID: c.Target.RetireOperationID,
		},
		Endpoint: profile.endpoint, AttemptID: c.JTI, StartedAt: started.UTC(), Deadline: deadline.UTC(),
		Purpose: c.Purpose, Operation: c.Operation,
	}
	if c.Intent != nil {
		expected, ok := protectedVersion(c.Intent.ExpectedVersion)
		if !ok || expected < 0 {
			return vaultkv.GrantRequest{}, false
		}
		request.Access.IntentID, request.Access.ExpectedVersion, request.MarkerDigest = c.Intent.ID, expected, c.Intent.MarkerDigest
	}
	var client vaultkv.Client
	path, err := client.Path(request.Target)
	request.Path = path
	return request, err == nil
}

func (c protectedCredential) matches(token ProtectedToken) bool {
	_, subject, ok := strings.Cut(token.Actor.SubjectID, ":")
	return ok && c.Issuer == token.Issuer && c.Subject == subject && c.SubjectID == token.Actor.SubjectID &&
		c.Audience == token.Audience && c.AccountID == token.Actor.AccountID && c.VaultClientID == token.Actor.ClientID &&
		hmac.Equal([]byte(c.TokenDigest), []byte("sha256:"+hex.EncodeToString(token.Digest[:])))
}

func (c protectedProofClaims) matchesWrite(profile *protectedProofProfile, operation vaultkv.ProtectedOperation) bool {
	if operation.Request.Operation != vaultkv.OperationCASCreate {
		return c.Write == nil
	}
	return c.Write != nil && c.Write.CAS == 0 && c.Write.KeyID == profile.bodyKeyID &&
		hmac.Equal([]byte(c.Write.MAC), []byte(profile.bodyMAC(operation.Request.AttemptID, operation.Body)))
}

func fromProtectedRoute(route vaultkv.Route) protectedRoute {
	return protectedRoute{Method: route.Method, Path: route.Path, RawQuery: route.RawQuery}
}

func validProtectedWindow(started, issued, deadline, now time.Time) bool {
	return validProtectedTime(started) && validProtectedTime(issued) && validProtectedTime(deadline) &&
		!issued.Before(started) && !issued.After(now) && now.Before(deadline) &&
		deadline.Sub(started) <= vaultkv.MaxOperationTime
}

func validProtectedTime(value time.Time) bool {
	epoch := value.UnixMilli()
	return epoch > 0 && epoch <= jwsv1.MaxSafeEpoch && value.Equal(value.Truncate(time.Millisecond))
}

func protectedVersion(value string) (int64, bool) {
	number, err := strconv.ParseInt(value, 10, 64)
	return number, err == nil && decimal(number) == value
}
