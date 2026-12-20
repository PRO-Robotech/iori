// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobadmission

import (
	"context"
	"net/http"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

type InstalledJobAdmissionConfig struct {
	Writer, StatusWriter Identity
	Resolve              func(context.Context, jobledger.Slot) (Config, error)
	RetainNamespace      func(context.Context, string, string) (bool, error)
}

// NewInstalledJobAdmission dispatches the stock retained Job policy using
// its exact persisted reservation and the independent Namespace lifetime.
func NewInstalledJobAdmission(cfg InstalledJobAdmissionConfig) (http.Handler, error) {
	if !validIdentity(cfg.Writer) || cfg.Writer.UID == "" || cfg.StatusWriter.Username != kubeobserve.NativeJobPodCreator ||
		!jwsv1.ValidJTI(cfg.StatusWriter.UID) || cfg.Writer.Username == cfg.StatusWriter.Username || cfg.Writer.UID == cfg.StatusWriter.UID ||
		cfg.Resolve == nil || cfg.RetainNamespace == nil {
		return nil, jobledger.ErrInvalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveReview(w, r, cfg.evaluate)
	}), nil
}

func (cfg InstalledJobAdmissionConfig) evaluate(ctx context.Context, req request) (map[string]string, *status) {
	switch {
	case req.converted():
		return nil, badRequest("converted admission operation")
	case req.Kind == (groupVersionKind{"", "v1", "Namespace"}) && req.Resource == (groupVersionResource{"", "v1", "namespaces"}):
		old, ok := decodeObject(req.OldObject, "v1", "Namespace", "", req.Name)
		if !ok || !ids.IsValid(old.Metadata.Name, "acc") || !jwsv1.ValidJTI(old.Metadata.UID) {
			return nil, badRequest("invalid native Job Namespace")
		}
		retained, err := cfg.RetainNamespace(ctx, old.Metadata.Name, old.Metadata.UID)
		if err != nil {
			return nil, checkEvidence(err, "the installed Job Namespace lifetime")
		}
		var scoped handler
		if retained {
			scoped.cfg.Namespace, scoped.cfg.NamespaceUID = old.Metadata.Name, old.Metadata.UID
		}
		return scoped.evaluate(ctx, req)
	case req.Kind == (groupVersionKind{"batch", "v1", "Job"}) && req.Resource == (groupVersionResource{"batch", "v1", "jobs"}):
		raw := req.Object
		if req.Operation == "DELETE" {
			raw = req.OldObject
		}
		job, ok := decodeObject(raw, "batch/v1", "Job", req.Namespace, req.Name)
		if !ok || !ids.IsValid(req.Namespace, "acc") {
			return nil, badRequest("invalid native Job")
		}
		if !strings.HasPrefix(job.Metadata.Name, reservedPrefix) {
			return (&handler{cfg: Config{Namespace: req.Namespace, Writer: cfg.Writer}}).evaluate(ctx, req)
		}
		if req.Operation == "CREATE" && (req.User != cfg.Writer || req.DryRun) {
			return nil, forbidden("the reserved Job requires a live request from its writer")
		}
		namespaceUID := job.Metadata.Annotations[kubeobserve.JobNamespaceUIDAnnotation]
		if !protectedName.MatchString(job.Metadata.Name) || !jwsv1.ValidJTI(namespaceUID) {
			return nil, forbidden("reserved Job lacks the expected Namespace lifetime")
		}
		slot := jobledger.Slot{ClusterID: "iori-kind", Namespace: req.Namespace, NamespaceUID: namespaceUID, Name: job.Metadata.Name}
		scope, err := cfg.Resolve(ctx, slot)
		if err != nil {
			return nil, checkEvidence(err, "the native Job reservation")
		}
		if scope.InstallationID != "iori-mvp" || scope.ClusterID != slot.ClusterID || scope.Namespace != slot.Namespace ||
			scope.NamespaceUID != slot.NamespaceUID || !scope.ProtectedLaunch || scope.Writer != cfg.Writer || scope.StatusWriter != cfg.StatusWriter {
			return nil, forbidden("reserved Job admission scope changed")
		}
		verifier, err := newHandler(scope)
		if err != nil {
			return nil, checkEvidence(err, "the native Job reservation")
		}
		return verifier.evaluate(ctx, req)
	default:
		return nil, badRequest("unsupported admission resource")
	}
}
