// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// CNPGCreateItemReaderConfig enrolls a separate read-only ServiceAccount.
// It needs GET on the infrastructure namespace and the CNPG objects, and
// permission to authenticate itself using SelfSubjectReview.
type CNPGCreateItemReaderConfig struct {
	Guard       *CNPGWriterGuard
	Writer      CNPGCreateClientConfig
	WebhookName string
	Reader      WriterIdentity
	Credentials func(context.Context) (string, error)
	Timeout     time.Duration
}

// NewCNPGCreateItemReader binds current item readback to the same direct API
// server and namespace lifetime as the writer. The auditor supplies the UID
// from the CREATE response. This reader confirms the surviving native object.
func NewCNPGCreateItemReader(cfg CNPGCreateItemReaderConfig) (ReadCNPGCreateItem, error) {
	namespace, writer, reader := cfg.Writer.Namespace, cfg.Writer.Writer, cfg.Reader
	if !cfg.Guard.CoversWriter(cfg.Writer, cfg.WebhookName) || !observedNamespaceValid(namespace) ||
		!qualifiedCNPGActor(reader, namespace.Namespace) || strings.HasSuffix(reader.Username, ":default") ||
		reader.UID == namespace.NamespaceUID || reader.Username == writer.Username || reader.UID == writer.UID ||
		reader.Username == cfg.Guard.cfg.Qualifier.Username || reader.UID == cfg.Guard.cfg.Qualifier.UID ||
		cfg.Writer.CAFile == "" || cfg.Credentials == nil || cfg.Timeout <= 0 || cfg.Timeout > cnpgWriterGuardMaxExchange {
		return nil, dborderowner.ErrInvalid
	}
	server := cfg.Guard.APIServer()
	client, err := cnpgWriterGuardClient(server, cfg.Writer.CAFile, cfg.Writer.RootCAs)
	if err != nil {
		return nil, err
	}
	kube := cnpgReadClient{origin: server.Origin, client: client}
	credentials, timeout := cfg.Credentials, cfg.Timeout
	return func(ctx context.Context, query CNPGCreateItemQuery) (CNPGCreateItemRead, error) {
		var empty CNPGCreateItemRead
		target := query.Target
		if target.NamespaceTarget != namespace || !validCNPGNativeAuditTarget(target) ||
			!jwsv1.ValidJTI(query.UID) || query.UID == namespace.NamespaceUID {
			return empty, dborderowner.ErrDenied
		}
		if ctx == nil || ctx.Err() != nil {
			return empty, dborderowner.ErrUnavailable
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		token, err := credentials(ctx)
		if err != nil || ctx.Err() != nil || len(token) > maxCNPGWriterBearerBytes || !cnpgWriterBearer.MatchString(token) ||
			!kube.confirmsIdentity(ctx, token, reader) || !kube.confirmsNamespace(ctx, token, namespace) {
			return empty, ErrUnresolvedCNPGCreate
		}
		path := cnpgNativeAuditNamespacePath(namespace.Namespace) + target.Resource + "/" + target.Name
		raw := kube.exchange(ctx, token, http.MethodGet, path, nil, http.StatusOK)
		uid, _, ok := nativeCNPGObject(jsonObject(raw), target)
		if !ok || uid != query.UID || !kube.confirmsNamespace(ctx, token, namespace) {
			return empty, ErrUnresolvedCNPGCreate
		}
		return CNPGCreateItemRead{Target: target, Object: raw, MeasuredAt: time.Now().UTC()}, nil
	}, nil
}
