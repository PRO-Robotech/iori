// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/x509"
	"net/url"
	"strings"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

// DatabaseV2RuntimeKubernetes reads the physical identities of the fixed
// service accounts used by the independent OpenBao runtime authorities.
type DatabaseV2RuntimeKubernetes struct {
	Origin    string `json:"origin"`
	CAFile    string `json:"caFile"`
	TokenFile string `json:"tokenFile"`
}

const (
	DatabaseV2BrokerClientPin  = "iori-controller-to-proxy-client.spki.sha256"
	DatabaseV2DirectoryPin     = "iori-controller-database-provider-server.spki.sha256"
	databaseV2EnrollmentAPIPin = "target-server.spki.sha256"
)

func (k DatabaseV2RuntimeKubernetes) RoleUID(ctx context.Context, purpose DatabaseCurrentBindingPurpose) (string, error) {
	profile, ok := databaseCurrentBindingProfileFor(purpose)
	if !ok {
		return "", dborderowner.ErrInvalid
	}
	return k.lookup(ctx, profile.identity)
}

func (k DatabaseV2RuntimeKubernetes) WriterUID(ctx context.Context) (string, error) {
	return k.lookup(ctx, databaseOfferReaderIdentity())
}

func (k DatabaseV2RuntimeKubernetes) certManagerUID(ctx context.Context) (string, error) {
	return k.lookup(ctx, FoundationRole{Namespace: databaseCertificateRequesterNamespace, ServiceAccount: databaseCertificateRequesterAccount})
}

// IoriPin reads an exact public pin published by the Iori certificate
// verifier. A record must be immutable before it can be used.
func (k DatabaseV2RuntimeKubernetes) IoriPin(ctx context.Context, key string) (string, error) {
	var name string
	switch key {
	case DatabaseV2BrokerClientPin:
		name = ioriPublicMap
	case DatabaseV2DirectoryPin:
		name = d5CertificatePublicMap
	case databaseV2EnrollmentAPIPin:
		name = cnpgCaptureClientsMap
	default:
		return "", dborderowner.ErrInvalid
	}
	return k.read(ctx, func(ctx context.Context, api kubernetesAPI) (string, error) {
		cm, err := api.readPublicTrust(ctx, name)
		if err != nil || !cm.Immutable || !validSPKIHash(cm.Data[key]) {
			return "", dborderowner.ErrUnavailable
		}
		return cm.Data[key], nil
	})
}

func (k DatabaseV2RuntimeKubernetes) Valid() bool {
	origin, err := ioriclient.NormalizeOrigin(k.Origin)
	return err == nil && origin == k.Origin && databaseOfferMaterialPaths(k.CAFile, k.TokenFile)
}

func (k DatabaseV2RuntimeKubernetes) lookup(ctx context.Context, role FoundationRole) (string, error) {
	return k.read(ctx, func(ctx context.Context, api kubernetesAPI) (string, error) {
		return readDatabasePhysicalServiceAccount(ctx, api, role.Namespace, role.ServiceAccount)
	})
}

func (k DatabaseV2RuntimeKubernetes) read(ctx context.Context, run func(context.Context, kubernetesAPI) (string, error)) (string, error) {
	if ctx == nil || ctx.Err() != nil || !k.Valid() {
		return "", dborderowner.ErrInvalid
	}
	ca, err := readProjected(k.CAFile)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return "", dborderowner.ErrUnavailable
	}
	token, err := readProjected(k.TokenFile)
	defer clear(token)
	bearer := strings.TrimSpace(string(token))
	if err != nil || bearer == "" || strings.ContainsFunc(bearer, func(r rune) bool { return r < '!' || r > '~' }) {
		return "", dborderowner.ErrUnavailable
	}
	endpoint, err := url.Parse(k.Origin)
	if err != nil {
		return "", dborderowner.ErrInvalid
	}
	client := newAPIClient(roots, endpoint.Hostname())
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, dborderowner.DatabaseProviderProbeLifetime)
	defer cancel()
	return run(ctx, kubernetesAPI{client: client, origin: *endpoint, token: bearer})
}
