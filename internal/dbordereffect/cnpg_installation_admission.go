// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"net/http"
	"sync"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// CNPGInstallationAdmission serves a fail-closed webhook before the first
// database order is acquired and between acquisitions. Serve it on the native
// server-TLS listener with the installed fail-closed webhook configuration.
type CNPGInstallationAdmission struct {
	closed handler
	mu     sync.RWMutex
	active *handler
}

// NewCNPGInstallationAdmission pins the installation, cluster, namespace
// lifetime and writer identity. The tenant address is provided by the scoped
// native owner only when it is active.
func NewCNPGInstallationAdmission(namespace NamespaceTarget, writer WriterIdentity) (*CNPGInstallationAdmission, error) {
	if !jwsv1.ValidID(namespace.Scope.InstallationID) || !jwsv1.ValidID(namespace.ClusterID) ||
		!dnsLabel.MatchString(namespace.Namespace) || !jwsv1.ValidJTI(namespace.NamespaceUID) ||
		!principal.MatchString(writer.Username) || !jwsv1.ValidJTI(writer.UID) {
		return nil, dborderowner.ErrInvalid
	}
	return &CNPGInstallationAdmission{
		closed: handler{cfg: Config{Namespace: cnpgInstallationNamespace(namespace), Writer: writer}, closed: true},
	}, nil
}

// Activate sets the server-only admission handler of the order acquired by
// the controller. Its frozen plan and local writer dispatch still govern all
// authorizations. Call release before closing the scoped owner. Release
// waits for its in-flight reviews before restoring the closed handler.
func (a *CNPGInstallationAdmission) Activate(candidate http.Handler) (release func(), err error) {
	h, ok := candidate.(*handler)
	if a == nil || !ok || h == nil || h.cfg.dispatches == nil {
		return nil, dborderowner.ErrInvalid
	}
	if cnpgInstallationNamespace(h.cfg.Namespace) != a.closed.cfg.Namespace || h.cfg.Writer != a.closed.cfg.Writer {
		return nil, dborderowner.ErrDenied
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.active != nil {
		return nil, dborderowner.ErrConflict
	}
	a.active = h
	return sync.OnceFunc(func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.active = nil
	}), nil
}

func (a *CNPGInstallationAdmission) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.active != nil {
		a.active.ServeHTTP(w, r)
		return
	}
	a.closed.ServeHTTP(w, r)
}

func cnpgInstallationNamespace(namespace NamespaceTarget) NamespaceTarget {
	namespace.Scope = dborderowner.Scope{InstallationID: namespace.Scope.InstallationID}
	return namespace
}
