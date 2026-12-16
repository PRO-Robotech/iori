// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"crypto/tls"
	"net/http"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

// NativeWorkloadHistoryPath serves the installed runtime's key history.
const NativeWorkloadHistoryPath = "/v1/read-native-workload-key-history"

// NativeWorkloadKey names one historical enrollment. Retired records a
// confirmed runtime decision for this exact key.
type NativeWorkloadKey struct {
	AccountID        string `json:"accountId"`
	ProjectID        string `json:"projectId"`
	ApplicationID    string `json:"applicationId"`
	SubjectID        string `json:"subjectId"`
	ClientID         string `json:"clientId"`
	SelectedClientID string `json:"selectedClientId"`
	Generation       int64  `json:"generation,string"`
	Retired          bool   `json:"retired"`
}

// NativeWorkloadKeyPage orders entries by SOC. NextClientID, when present,
// identifies the last entry as an exclusive cursor for the next page.
type NativeWorkloadKeyPage struct {
	Entries      []NativeWorkloadKey `json:"entries"`
	NextClientID string              `json:"nextClientId,omitempty"`
}

func (p NativeWorkloadKeyPage) valid(afterClientID string) bool {
	if p.Entries == nil || len(p.Entries) > store.MaxWorkloadEnrollmentHistoryPage {
		return false
	}
	lastClientID := afterClientID
	for _, key := range p.Entries {
		if !validNativeWorkloadKey(key.AccountID, key.SubjectID, key.ClientID) ||
			!ids.IsValid(key.ProjectID, "prj") || !jwsv1.ValidApplicationID(key.ApplicationID) ||
			(key.SelectedClientID != "" && !ids.IsValid(key.SelectedClientID, "soc")) ||
			key.Retired == (key.ClientID == key.SelectedClientID) ||
			key.ClientID <= lastClientID || key.Generation < 1 {
			return false
		}
		lastClientID = key.ClientID
	}
	return p.NextClientID == "" || (len(p.Entries) > 0 && p.NextClientID == lastClientID)
}

type nativeWorkloadHistoryRequest struct {
	Version            int    `json:"version"`
	InstallationID     string `json:"installationId"`
	VaultProfileDigest string `json:"vaultProfileDigest"`
	AttemptID          string `json:"attemptId"`
	AfterClientID      string `json:"afterClientId,omitempty"`
}

type nativeWorkloadHistoryReply struct {
	Version       int    `json:"version"`
	AttemptID     string `json:"attemptId"`
	RequestDigest string `json:"requestDigest"`
	NativeWorkloadKeyPage
}

func (h *projectionAuthorityHandler) serveNativeWorkloadHistory(ctx context.Context, w http.ResponseWriter, state *tls.ConnectionState, raw []byte) {
	var request nativeWorkloadHistoryRequest
	if !jwsv1.DecodeCanonical(raw, &request) || request.Version != projectionAuthorityVersion || !jwsv1.ValidJTI(request.AttemptID) ||
		(request.AfterClientID != "" && !ids.IsValid(request.AfterClientID, "soc")) {
		projectionAuthorityError(w, http.StatusBadRequest)
		return
	}
	if request.InstallationID != h.authority.profile.InstallationID || request.VaultProfileDigest != h.authority.profile.VaultProfileDigest {
		projectionAuthorityError(w, http.StatusForbidden)
		return
	}
	if ctx.Err() != nil {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	page, err := h.nativeWorkloads.History(ctx, request.AfterClientID)
	if page.Entries == nil {
		page.Entries = []NativeWorkloadKey{}
	}
	if err != nil || ctx.Err() != nil || !page.valid(request.AfterClientID) {
		projectionAuthorityError(w, http.StatusServiceUnavailable)
		return
	}
	h.writeReply(ctx, w, state, nativeWorkloadHistoryReply{
		Version: request.Version, AttemptID: request.AttemptID, RequestDigest: taggedSHA256(raw), NativeWorkloadKeyPage: page,
	}, maxNativeWorkloadCatalogResponse)
}

// ReadNativeWorkloadKeys reads one fresh challenge-bound key history page.
func (c *NativeWorkloadCatalogClient) ReadNativeWorkloadKeys(ctx context.Context, afterClientID string) (NativeWorkloadKeyPage, error) {
	if c == nil || c.history == nil || ctx == nil || ctx.Err() != nil {
		return NativeWorkloadKeyPage{}, vaultkv.ErrUnavailable
	}
	if afterClientID != "" && !ids.IsValid(afterClientID, "soc") {
		return NativeWorkloadKeyPage{}, vaultkv.ErrInvalid
	}
	attempt, err := uuid.NewRandom()
	if err != nil {
		return NativeWorkloadKeyPage{}, vaultkv.ErrUnavailable
	}
	request := nativeWorkloadHistoryRequest{Version: projectionAuthorityVersion, InstallationID: c.installation,
		VaultProfileDigest: c.vaultProfileDigest, AttemptID: attempt.String(), AfterClientID: afterClientID}
	body, err := projectionAuthorityJSON(request)
	if err != nil {
		return NativeWorkloadKeyPage{}, vaultkv.ErrUnavailable
	}
	raw, err := c.history.Post(ctx, body)
	var reply nativeWorkloadHistoryReply
	if err != nil || !jwsv1.DecodeCanonical(raw, &reply) || reply.Version != request.Version || reply.AttemptID != request.AttemptID ||
		reply.RequestDigest != taggedSHA256(body) || ctx.Err() != nil || !reply.NativeWorkloadKeyPage.valid(afterClientID) {
		return NativeWorkloadKeyPage{}, vaultkv.ErrUnavailable
	}
	return reply.NativeWorkloadKeyPage, nil
}
