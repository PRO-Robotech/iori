// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
)

// DatabaseMigrationPreview identifies the saved Job and its exact database
// registration. Revision is a decimal string to preserve all int64 values.
type DatabaseMigrationPreview struct {
	EnvironmentID         string `json:"environmentId"`
	ComponentID           string `json:"componentId"`
	RunKey                string `json:"runKey"`
	Revision              string `json:"revision"`
	SpecDigest            string `json:"specDigest"`
	ImageDigest           string `json:"imageDigest"`
	DatabaseEnvironmentID string `json:"databaseEnvironmentId"`
	RequestID             string `json:"requestId"`
	SourceID              string `json:"sourceId"`
	RegisteredVersion     string `json:"registeredVersion"`
	TargetDigest          string `json:"targetDigest"`
}

// DatabaseMigrationApproval is the public receipt for one human decision.
// IssuedAt and ExpiresAt preserve the server's UTC RFC3339 seconds exactly.
type DatabaseMigrationApproval struct {
	EnvironmentID string `json:"environmentId"`
	TargetDigest  string `json:"targetDigest"`
	DecisionID    string `json:"decisionId"`
	IssuedAt      string `json:"issuedAt"`
	ExpiresAt     string `json:"expiresAt"`
}

// GetDatabaseMigration reads one exact Job environment's migration preview.
func (c *Client) GetDatabaseMigration(ctx context.Context, id string) (DatabaseMigrationPreview, ResponseMeta, error) {
	var result DatabaseMigrationPreview
	if !environmentID.MatchString(id) {
		return result, ResponseMeta{}, inputError("invalid Iori migration Job environment ID")
	}
	raw, meta, err := c.do(ctx, http.MethodGet, environmentsPath+id+"/databaseMigration", nil, nil, "")
	if err != nil {
		return result, meta, err
	}
	if !decodeDatabaseMigration(raw, map[string]*string{
		"environmentId": &result.EnvironmentID, "componentId": &result.ComponentID, "runKey": &result.RunKey,
		"revision": &result.Revision, "specDigest": &result.SpecDigest, "imageDigest": &result.ImageDigest,
		"databaseEnvironmentId": &result.DatabaseEnvironmentID, "requestId": &result.RequestID,
		"sourceId": &result.SourceID, "registeredVersion": &result.RegisteredVersion, "targetDigest": &result.TargetDigest,
	}) || !result.matches(id) {
		return DatabaseMigrationPreview{}, meta, protocolError("invalid Iori database migration preview")
	}
	return result, meta, nil
}

func (p DatabaseMigrationPreview) matches(id string) bool {
	revision, err := strconv.ParseInt(p.Revision, 10, 64)
	_, registered := databaseidentity.RegistrationTime(p.RegisteredVersion)
	return p.EnvironmentID == id && p.DatabaseEnvironmentID != id && environmentID.MatchString(p.DatabaseEnvironmentID) &&
		spec.ValidComponentID(p.ComponentID) && jwsv1.ValidID(p.RunKey) &&
		err == nil && revision > 0 && strconv.FormatInt(revision, 10) == p.Revision &&
		databaseidentity.ValidRequestID(p.RequestID) && databaseidentity.ValidSourceID(p.SourceID) && registered &&
		specDigest.MatchString(p.SpecDigest) && specDigest.MatchString(p.ImageDigest) && specDigest.MatchString(p.TargetDigest)
}

// Keep the longer default isolated to approval. An explicit timeout is
// always honored and the shared client is never changed during a request.
func (c *Client) migrationClient() *Client {
	if c.migrationTimeout == 0 || c.migrationTimeout == c.timeout {
		return c
	}
	copy := *c
	copy.timeout = c.migrationTimeout
	return &copy
}

// ApproveDatabaseMigration sends exactly one request for an explicitly chosen
// target. Repeating a decision uses the same body and Idempotency-Key.
func (c *Client) ApproveDatabaseMigration(ctx context.Context, id, targetDigest, decisionID string) (DatabaseMigrationApproval, ResponseMeta, error) {
	var result DatabaseMigrationApproval
	if !environmentID.MatchString(id) || !specDigest.MatchString(targetDigest) || !jwsv1.ValidJTI(decisionID) {
		return result, ResponseMeta{}, inputError("invalid Iori database migration decision")
	}
	input, err := json.Marshal(struct {
		TargetDigest string `json:"targetDigest"`
		DecisionID   string `json:"decisionId"`
	}{TargetDigest: targetDigest, DecisionID: decisionID})
	if err != nil {
		return result, ResponseMeta{}, inputError("cannot encode the Iori database migration decision")
	}
	raw, meta, err := c.migrationClient().do(ctx, http.MethodPost, environmentsPath+id+"/databaseMigration:approve", nil, input, decisionID)
	if err != nil {
		return result, meta, err
	}
	if !decodeDatabaseMigration(raw, map[string]*string{
		"environmentId": &result.EnvironmentID, "targetDigest": &result.TargetDigest, "decisionId": &result.DecisionID,
		"issuedAt": &result.IssuedAt, "expiresAt": &result.ExpiresAt,
	}) || result.EnvironmentID != id || result.TargetDigest != targetDigest || result.DecisionID != decisionID || !result.validWindow() {
		return DatabaseMigrationApproval{}, meta, &requestError{message: "invalid Iori database migration approval receipt", code: 10, ambiguous: true}
	}
	return result, meta, nil
}

func (r DatabaseMigrationApproval) validWindow() bool {
	issued, issuedErr := time.Parse(time.RFC3339, r.IssuedAt)
	expires, expiresErr := time.Parse(time.RFC3339, r.ExpiresAt)
	return issuedErr == nil && expiresErr == nil && !issued.IsZero() && expires.After(issued) &&
		issued.UTC().Format(time.RFC3339) == r.IssuedAt && expires.UTC().Format(time.RFC3339) == r.ExpiresAt
}

// All keys are required exactly once. The wire format accepts no alternate
// spelling, unknown field, null, or trailing JSON value.
func decodeDatabaseMigration(raw []byte, fields map[string]*string) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	for decoder.More() {
		key, err := decoder.Token()
		name, named := key.(string)
		if err != nil || !named {
			return false
		}
		value, known := fields[name]
		if !known || decoder.Decode(value) != nil || *value == "" {
			return false
		}
		delete(fields, name)
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || len(fields) != 0 {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}
