// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const ContainerExecPath = "/v1/container-exec:read"

var execSHA256 = regexp.MustCompile(`^[a-f0-9]{64}$`)

// ContainerExec records two successful execs of the same host process for one
// recorded CREATE attempt. Quoted boot-time nanoseconds retain int64 precision
// in canonical JSON.
type ContainerExec struct {
	Key                   ManifestBirthKey `json:"key"`
	HostPID               uint32           `json:"hostPid"`
	BootID                string           `json:"bootId"`
	LauncherSHA256        string           `json:"launcherSha256"`
	ApplicationSHA256     string           `json:"applicationSha256"`
	ProcessStartBootNS    int64            `json:"processStartBootNs,string"`
	LauncherExecBootNS    int64            `json:"launcherExecBootNs,string"`
	ApplicationExecBootNS int64            `json:"applicationExecBootNs,string"`
}

// ContainerExecHistory returns a completed observation from the current runtime
// and journal epoch. Discontinuity or a retired epoch makes the fact unavailable.
type ContainerExecHistory interface {
	ReadContainerExec(context.Context, ManifestBirthKey) (ContainerExec, error)
}

// ContainerExecClient pins the authority and runtime lifetime for exec read-back.
type ContainerExecClient struct {
	scope ManifestBirthScope
	owner *ownerhttp.Client
}

type containerExecResponse struct {
	Version   int           `json:"version"`
	RequestID string        `json:"requestId"`
	Exec      ContainerExec `json:"exec"`
	ReadAt    time.Time     `json:"readAt"`
}

func NewContainerExecClient(scope ManifestBirthScope, config ownerhttp.Config) (*ContainerExecClient, error) {
	if !scope.valid() || config.Timeout <= 0 || config.Timeout > maxTimeout {
		return nil, ErrRuntimeConfig
	}
	config.Path = ContainerExecPath
	config.MinTLSVersion = tls.VersionTLS13
	config.RequestLimit, config.ResponseLimit = maxBirthMessage, maxBirthMessage
	owner, err := ownerhttp.New(config)
	if err != nil {
		return nil, ErrRuntimeConfig
	}
	return &ContainerExecClient{scope: scope, owner: owner}, nil
}

func (c *ContainerExecClient) ReadContainerExec(ctx context.Context, key ManifestBirthKey) (ContainerExec, error) {
	if c == nil || c.owner == nil || key.Scope != c.scope || !key.valid() {
		return ContainerExec{}, ErrRuntimeConfig
	}
	request := manifestBirthRequest{Version: 1, RequestID: uuid.NewString(), Key: key}
	raw, err := json.Marshal(request)
	if err != nil {
		return ContainerExec{}, ErrRuntimeConfig
	}
	payload, err := jcs.Transform(raw)
	if err != nil {
		return ContainerExec{}, ErrRuntimeConfig
	}
	start := time.Now()
	reply, err := c.owner.Post(ctx, payload)
	var response containerExecResponse
	if err != nil || !jwsv1.DecodeCanonical(reply, &response) || response.Version != request.Version ||
		response.RequestID != request.RequestID || response.Exec.Key != key || !response.Exec.valid() ||
		response.ReadAt.Before(start.Add(-birthClockSkew)) || response.ReadAt.After(time.Now().Add(birthClockSkew)) || ctx.Err() != nil {
		return ContainerExec{}, ErrRuntimeUnavailable
	}
	return response.Exec, nil
}

func (f ContainerExec) valid() bool {
	boot, _, _ := strings.Cut(f.Key.Scope.RuntimeIncarnation, ".")
	return f.Key.valid() && f.HostPID > 1 && f.BootID == boot && boot != uuid.Nil.String() &&
		execSHA256.MatchString(f.LauncherSHA256) && execSHA256.MatchString(f.ApplicationSHA256) &&
		f.ProcessStartBootNS > 0 && f.ProcessStartBootNS <= f.LauncherExecBootNS && f.LauncherExecBootNS < f.ApplicationExecBootNS
}
