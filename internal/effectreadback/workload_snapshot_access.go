// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

type workloadProject struct{ accountID, projectID string }

type workloadAccess struct {
	installation, callerURI string
	projects                map[workloadProject]map[string]struct{}
	installationReaders     []string
	targetID                string
	allowsAddress           func(store.Address) bool
}

func compileWorkloadAccess(config WorkloadOwnerConfig) (*workloadAccess, error) {
	if !wireIDPattern.MatchString(config.InstallationID) || !validOwnerPeerURI(config.CallerURI) ||
		config.Timeout <= 0 || config.Timeout > 3*time.Second || len(config.Scopes) == 0 {
		return nil, errOwnerConfig
	}
	allowed := make(map[workloadProject]map[string]struct{}, len(config.Scopes))
	for _, scope := range config.Scopes {
		project := workloadProject{scope.AccountID, scope.ProjectID}
		if _, duplicated := allowed[project]; duplicated || !referencePattern.MatchString(scope.AccountID) ||
			!referencePattern.MatchString(scope.ProjectID) || len(scope.TargetIDs) == 0 {
			return nil, errOwnerConfig
		}
		targets := make(map[string]struct{}, len(scope.TargetIDs))
		for _, target := range scope.TargetIDs {
			if _, duplicated := targets[target]; duplicated || !referencePattern.MatchString(target) {
				return nil, errOwnerConfig
			}
			targets[target] = struct{}{}
		}
		allowed[project] = targets
	}
	return &workloadAccess{installation: config.InstallationID, callerURI: config.CallerURI, projects: allowed}, nil
}

func (access *workloadAccess) allows(scope wireScope, target string) bool {
	if scope.InstallationID != access.installation {
		return false
	}
	if access.allowsAddress != nil {
		address := scope.Address
		return target == access.targetID && access.allowsAddress(store.Address(address))
	}
	_, permitted := access.projects[workloadProject{scope.Address.AccountID, scope.Address.ProjectID}][target]
	return permitted
}

func (access *workloadAccess) authenticated(request *http.Request) bool {
	state := request.TLS
	if state == nil || !ownerhttp.PeerValidAt(*state, time.Now()) {
		return false
	}
	peer := state.PeerCertificates[0]
	if len(access.installationReaders) == 0 {
		return matchesOwnerPeer(peer, access.callerURI)
	}
	return slices.ContainsFunc(access.installationReaders, func(uri string) bool {
		return matchesOwnerPeer(peer, uri)
	})
}

func workloadJSONRequest(request *http.Request) bool {
	if len(request.Header.Values("Content-Type")) != 1 || len(request.Header.Values("Content-Encoding")) != 0 {
		return false
	}
	media, parameters, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	charset, hasCharset := parameters["charset"]
	return err == nil && media == "application/json" && (!hasCharset || strings.EqualFold(charset, "utf-8"))
}
