// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeadmission

import (
	"context"
	"errors"
	"net/http"
	"sync"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

// MaterialCreatePath shares the authenticated kube-apiserver listener.
const MaterialCreatePath = "/validate/native-material-create"

type MaterialCreateConfig struct {
	ClusterID      string
	InstallationID string
	WriterUsername string
	WriterPodName  string
	WriterPodUID   string
	CheckLive      func(context.Context, kubeobserve.PreparedDeliveryMaterialCreate) error
}

// MaterialCreateRegistry authorizes the controller's own outstanding POST.
// Publication succeeds only after the writer performs the immutable readback.
type MaterialCreateRegistry struct {
	config MaterialCreateConfig
	mu     sync.Mutex
	active map[materialCreateKey]*materialCreateAttempt
}

type materialCreateKey struct{ namespace, name string }

type materialCreateAttempt struct {
	prepared  kubeobserve.PreparedDeliveryMaterialCreate
	ctx       context.Context
	authorize func(context.Context) error
}

func NewMaterialCreateRegistry(config MaterialCreateConfig) (*MaterialCreateRegistry, error) {
	if !jwsv1.ValidID(config.ClusterID) || !jwsv1.ValidID(config.InstallationID) ||
		len(config.WriterUsername) > len("system:serviceaccount:")+63+1+253 || !nativeWriter.MatchString(config.WriterUsername) ||
		!jwsv1.ValidID(config.WriterPodName) || !jwsv1.ValidJTI(config.WriterPodUID) || config.CheckLive == nil {
		return nil, errors.New("invalid workload material CREATE admission installation")
	}
	return &MaterialCreateRegistry{config: config, active: make(map[materialCreateKey]*materialCreateAttempt)}, nil
}

func (r *MaterialCreateRegistry) Begin(ctx context.Context, prepared kubeobserve.PreparedDeliveryMaterialCreate) (func(), error) {
	if r == nil || prepared.JobRunKey != "" {
		return nil, kubeobserve.ErrInvalidConfig
	}
	return r.begin(ctx, prepared, func(ctx context.Context) error { return r.config.CheckLive(ctx, prepared) })
}

// BeginJob admits material for a current run before the native Job exists.
// An installed run authority is scoped in-process to this exact preparation.
func (r *MaterialCreateRegistry) BeginJob(ctx context.Context, prepared kubeobserve.PreparedDeliveryMaterialCreate,
	authorize func(context.Context) error,
) (func(), error) {
	if prepared.JobRunKey == "" || authorize == nil {
		return nil, kubeobserve.ErrInvalidConfig
	}
	return r.begin(ctx, prepared, authorize)
}

func (r *MaterialCreateRegistry) begin(ctx context.Context, prepared kubeobserve.PreparedDeliveryMaterialCreate,
	authorize func(context.Context) error,
) (func(), error) {
	if r == nil || ctx == nil || ctx.Err() != nil {
		return nil, kubeobserve.ErrUnavailable
	}
	config, actor := r.config, prepared.Actor
	if !prepared.Valid() || prepared.Scope.ClusterID != config.ClusterID || prepared.Scope.InstallationID != config.InstallationID ||
		actor.Username != config.WriterUsername || actor.PodName != config.WriterPodName || actor.PodUID != config.WriterPodUID {
		return nil, kubeobserve.ErrInvalidConfig
	}
	key := materialCreateKey{namespace: prepared.Scope.AccountID, name: prepared.Name}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.active[key] != nil || ctx.Err() != nil {
		return nil, kubeobserve.ErrUnavailable
	}
	attempt := &materialCreateAttempt{prepared: prepared, ctx: ctx, authorize: authorize}
	r.active[key] = attempt
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.active[key] == attempt {
			delete(r.active, key)
		}
	}, nil
}

func (r *MaterialCreateRegistry) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	serveNativeReview(w, request, MaterialCreatePath, r.evaluate, materialCreateUnavailable)
}

func (r *MaterialCreateRegistry) evaluate(ctx context.Context, request nativeCreateRequest) response {
	out := response{UID: request.UID}
	if !request.validCreate() || request.DryRun || request.Kind != (groupVersionKind{Version: "v1", Kind: "ConfigMap"}) ||
		request.Resource != (groupVersionResource{Version: "v1", Resource: "configmaps"}) {
		out.Status = &status{Code: http.StatusBadRequest, Reason: "BadRequest", Message: "unsupported workload material CREATE"}
		return out
	}
	if request.User.Username != r.config.WriterUsername {
		out.Status = denied("workload material CREATE requires the installed writer")
		return out
	}
	key := materialCreateKey{namespace: request.Namespace, name: request.Name}
	attempt := r.current(ctx, key)
	if attempt == nil {
		out.Status = denied("workload material CREATE requires an active preparation")
		return out
	}
	prepared := attempt.prepared
	object, err := nativecreate.Final(request.Object)
	if err != nil || !request.User.matches(prepared.Actor) || !prepared.MatchesObject(object) {
		out.Status = denied("workload material CREATE differs from its preparation")
		return out
	}
	if deadline, ok := attempt.ctx.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	if attempt.authorize(ctx) != nil || r.current(ctx, key) != attempt {
		out.Status = materialCreateUnavailable()
		return out
	}
	out.Allowed = true
	return out
}

func (r *MaterialCreateRegistry) current(ctx context.Context, key materialCreateKey) *materialCreateAttempt {
	r.mu.Lock()
	defer r.mu.Unlock()
	attempt := r.active[key]
	if attempt == nil || attempt.ctx.Err() != nil || ctx.Err() != nil {
		return nil
	}
	return attempt
}

func materialCreateUnavailable() *status {
	return &status{Code: http.StatusServiceUnavailable, Reason: "ServiceUnavailable", Message: "workload material CREATE authority is unavailable"}
}
