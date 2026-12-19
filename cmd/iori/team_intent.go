// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

// Hash the concrete instruction, including the authenticated actor and both
// origins. Never persist an email, a bearer token or an upstream response.
type teamIntentRecord struct {
	Key                string `json:"requestSHA256"`
	OperationID        string `json:"operationId,omitempty"`
	ResourceID         string `json:"resourceId,omitempty"`
	RelatedID          string `json:"relatedId,omitempty"`
	Exit               int    `json:"exit,omitempty"`
	ObserverRevocation string `json:"observerRevocation,omitempty"`
}

type teamIntent struct {
	path   string
	record teamIntentRecord
	fresh  bool
}

var errTeamIntent = errors.New("cannot verify this private Iori intent. Keep the original file and check the operation before sending a new request")

func openTeamIntent(ctx context.Context, cmd command, catalog *projectCatalog, inputs ...string) (*teamIntent, error) {
	values := []string{"iori-cli.v1", cmd.name, cmd.profile, catalog.primary.APIURL, catalog.registrationOrigin, catalog.userID}
	encoded, err := json.Marshal(append(values, inputs...))
	if err != nil {
		return nil, errTeamIntent
	}
	key := fmt.Sprintf("%x", sha256.Sum256(encoded))
	path := cmd.intentFile
	if path == "" {
		root, err := ioriStateDir()
		if err != nil {
			return nil, errTeamIntent
		}
		path = filepath.Join(root, "team-"+key+".json")
		if workspace := adminTunnelWorkspace(ctx); workspace != "" {
			path = attachedProjectIntent(workspace, path)
		}
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, errTeamIntent
	}
	marker := teamIntentRecord{Key: key}
	raw, err := json.Marshal(marker)
	if err != nil {
		return nil, errTeamIntent
	}
	if err := trustedfile.CreatePrivate(path, raw); err == nil {
		return &teamIntent{path: path, record: marker, fresh: true}, nil
	} else if !errors.Is(err, trustedfile.ErrExists) {
		return nil, errTeamIntent
	}
	current, err := trustedfile.Read(path, 2048, true)
	info, statErr := os.Lstat(path)
	var record teamIntentRecord
	if err != nil || statErr != nil || info.Mode() != 0600 || json.Unmarshal(current, &record) != nil || record.Key != key {
		return nil, errTeamIntent
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(current, canonical) || !record.valid(cmd.name) {
		return nil, errTeamIntent
	}
	return &teamIntent{path: path, record: record}, nil
}

func (r teamIntentRecord) valid(action string) bool {
	if r.ObserverRevocation != "" {
		fingerprint, err := hex.DecodeString(r.ObserverRevocation)
		if action != "grant revoke" || r.OperationID == "" || err != nil || len(fingerprint) != sha256.Size ||
			strings.ToLower(r.ObserverRevocation) != r.ObserverRevocation {
			return false
		}
	}
	if r.RelatedID != "" && (action != "account create" || r.OperationID == "") {
		return false
	}
	if r.OperationID == "" {
		return r.ResourceID == "" && (r.Exit == 0 || validProjectCreateRejection(r.Exit) || r.Exit == 9 || r.Exit == 130)
	}
	if r.Exit != 0 || !ids.IsValid(r.OperationID, "iop") {
		return false
	}
	switch action {
	case "member invite":
		return r.ResourceID == ""
	case "account create":
		return ids.IsValid(r.ResourceID, "acc") && ids.IsValid(r.RelatedID, "prj")
	case "grant create", "grant revoke":
		return ids.IsValid(r.ResourceID, "acb")
	}
	return false
}

// Only the invocation that created the dispatch marker can complete it.
// Never turn an interrupted save into permission to resubmit the request.
func (t *teamIntent) recordOutcome(action, op, resource, related string, exit int) error {
	return t.recordTeamOutcome(action, teamIntentRecord{OperationID: op, ResourceID: resource, RelatedID: related, Exit: exit})
}

func (t *teamIntent) recordTeamOutcome(action string, next teamIntentRecord) error {
	if !t.fresh {
		return errTeamIntent
	}
	t.fresh = false
	next.Key = t.record.Key
	if !next.valid(action) || (next.OperationID == "" && next.Exit == 0) {
		return errTeamIntent
	}
	marker, err := json.Marshal(t.record)
	if err != nil {
		return errTeamIntent
	}
	current, err := trustedfile.Read(t.path, 2048, true)
	if err != nil || !bytes.Equal(current, marker) {
		return errTeamIntent
	}
	raw, err := json.Marshal(next)
	if err != nil || trustedfile.WritePrivate(t.path, raw) != nil {
		return errTeamIntent
	}
	t.record = next
	return nil
}
