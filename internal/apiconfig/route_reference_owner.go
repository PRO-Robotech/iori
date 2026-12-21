// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/store"
)

type routeReferenceConfiguration struct {
	Version        int                                 `json:"version"`
	InstallationID string                              `json:"installationId"`
	Listen         ControllerListener                  `json:"listen"`
	Caller         routeReferenceCaller                `json:"caller"`
	Timeout        Duration                            `json:"timeout"`
	Kubernetes     samplerKubernetes                   `json:"kubernetes"`
	Kaname         KanameScopedPeer                    `json:"kaname"`
	Bindings       []kubeobserve.RouteReferenceBinding `json:"bindings"`
}

type routeReferenceCaller struct {
	URI        string `json:"uri"`
	SPKISHA256 string `json:"spkiSha256"`
}

type routeReferenceKey struct {
	address                            store.Address
	componentID, routeID, routeVersion string
}

// OpenRouteReferenceController runs the D5 read-only controller. Only this
// standalone role owns a ServiceAccount with access to the published routes.
func OpenRouteReferenceController(ctx context.Context, path string) (*http.Server, func(), error) {
	if ctx == nil || ctx.Err() != nil || proxyWorkloadRegistry(ctx) != nil {
		return nil, nil, errors.New("route references require a standalone controller")
	}
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, nil, errors.New("could not read trusted route reference configuration")
	}
	defer clear(raw)
	var cfg routeReferenceConfiguration
	if err := decodeStrictJSON(raw, &cfg, "route reference configuration"); err != nil {
		return nil, nil, err
	}
	timeout := cfg.Timeout.Value()
	if cfg.Version != 1 || timeout <= 0 || timeout > 3*time.Second || !validMaterialPath(cfg.Kubernetes.TokenFile) {
		return nil, nil, errors.New("route reference configuration requires version 1, a Kubernetes token file and a timeout up to 3s")
	}
	bindings, err := cfg.indexBindings()
	if err != nil {
		return nil, nil, err
	}
	server, caller, err := cfg.openListener(timeout)
	if err != nil {
		return nil, nil, err
	}
	kaname, kanameLeaf, kanameURI, err := cfg.Kaname.load()
	if err != nil {
		return nil, nil, err
	}
	if reusesKanameIdentity(server.TLSConfig.Certificates, kanameLeaf, kanameURI) ||
		kanameURI == caller.URI || sha256.Sum256(kanameLeaf.RawSubjectPublicKeyInfo) == caller.SPKISHA256 {
		return nil, nil, errors.New("route reference Kaname client requires a separate identity")
	}
	roots, err := LoadRoots(cfg.Kubernetes.CAFile)
	if err != nil {
		return nil, nil, err
	}
	reader, err := kubeobserve.NewRouteReferenceReader(kubeobserve.RouteReferenceReaderConfig{
		Origin: cfg.Kubernetes.Origin, RootCAs: roots, Timeout: timeout,
		Credentials: effectTokenFile(cfg.Kubernetes.TokenFile, true),
	})
	if err != nil {
		return nil, nil, err
	}
	iam, err := kanameauthority.OpenEffectReader(kaname)
	if err != nil {
		_ = reader.Close()
		return nil, nil, err
	}
	probe, stop := startRouteReferenceController(ctx, cfg.InstallationID, routeReferenceProbe(bindings, reader.Check))
	closeOwner := func() {
		stop()
		_ = reader.Close()
		_ = iam.Close()
	}
	server.Handler, err = referencemeta.NewRouteOwnerHandler(referencemeta.RouteOwnerConfig{
		InstallationID: cfg.InstallationID, Peers: []referencemeta.RouteOwnerPeer{caller},
		Timeout: timeout, AuthorizeSubject: iam.CheckSubject,
		Probe: probe,
	})
	if err != nil {
		closeOwner()
		return nil, nil, err
	}
	return server, closeOwner, nil
}

func (c routeReferenceConfiguration) indexBindings() (map[routeReferenceKey]kubeobserve.RouteReferenceBinding, error) {
	if len(c.Bindings) == 0 || len(c.Bindings) > 64 {
		return nil, errors.New("route reference owner requires between 1 and 64 published bindings")
	}
	account := c.Bindings[0].Address.AccountID
	byKey := make(map[routeReferenceKey]kubeobserve.RouteReferenceBinding, len(c.Bindings))
	byRoute := make(map[string]struct{}, len(c.Bindings))
	for _, binding := range c.Bindings {
		if !binding.Valid() || binding.InstallationID != c.InstallationID || binding.Address.AccountID != account {
			return nil, errors.New("invalid route reference binding for this installation and account")
		}
		address := binding.Address
		key := routeReferenceKey{address: store.Address{
			AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
		}, componentID: binding.ComponentID, routeID: binding.RouteID, routeVersion: binding.RouteVersion}
		_, exists := byKey[key]
		_, used := byRoute[binding.HTTPRoute.Name]
		if exists || used {
			return nil, errors.New("duplicate logical or Kubernetes route reference binding")
		}
		byKey[key] = binding
		byRoute[binding.HTTPRoute.Name] = struct{}{}
	}
	return byKey, nil
}

func (c routeReferenceConfiguration) openListener(timeout time.Duration) (*http.Server, referencemeta.RouteOwnerPeer, error) {
	var peer referencemeta.RouteOwnerPeer
	fingerprint, err := ownerFingerprint(c.Caller.SPKISHA256)
	if err != nil || fingerprint == ([sha256.Size]byte{}) || !ownerhttp.ValidPeerURI(c.Caller.URI) {
		return nil, peer, errors.New("route reference owner requires the exact API caller URI and SPKI fingerprint")
	}
	server, err := ownerListener(c.Listen, "route reference", timeout)
	if err != nil {
		return nil, peer, err
	}
	leaf := server.TLSConfig.Certificates[0].Leaf
	if leaf == nil || len(leaf.URIs) != 1 || leaf.URIs[0] == nil || !ownerhttp.ValidPeerURI(leaf.URIs[0].String()) ||
		leaf.URIs[0].String() == c.Caller.URI || sha256.Sum256(leaf.RawSubjectPublicKeyInfo) == fingerprint {
		return nil, peer, errors.New("route reference server requires its own SPIFFE URI and key")
	}
	peer = referencemeta.RouteOwnerPeer{URI: c.Caller.URI, SPKISHA256: fingerprint}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	server.TLSConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || !ownerhttp.MatchesPeerURI(state.PeerCertificates[0], peer.URI) ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != peer.SPKISHA256 {
			return errors.New("route reference peer does not match the installed API identity")
		}
		return nil
	}
	return server, peer, nil
}

func routeReferenceProbe(bindings map[routeReferenceKey]kubeobserve.RouteReferenceBinding,
	check func(context.Context, []kubeobserve.RouteReferenceBinding) ([]kubeobserve.RouteReferenceState, error),
) referencemeta.RouteProbe {
	return func(ctx context.Context, request referencemeta.RouteRequest) ([]referencemeta.RouteProbeResult, error) {
		results := make([]referencemeta.RouteProbeResult, len(request.Queries))
		active := make([]kubeobserve.RouteReferenceBinding, 0, len(results))
		positions := make([]int, 0, len(results))
		for i, query := range request.Queries {
			results[i] = referencemeta.RouteProbeResult{Query: query, State: referencemeta.RouteRejected}
			key := routeReferenceKey{address: query.Address, componentID: query.ComponentID, routeID: query.RouteID, routeVersion: query.RouteVersion}
			if binding, found := bindings[key]; found {
				active = append(active, binding)
				positions = append(positions, i)
			}
		}
		if len(active) == 0 {
			return results, nil
		}
		observed, err := check(ctx, active)
		if err != nil || len(observed) != len(active) {
			return nil, errors.New("Kubernetes route reference observation is unavailable")
		}
		for i, observation := range observed {
			switch observation {
			case kubeobserve.RouteReferenceConfirmed:
				results[positions[i]].State = referencemeta.RouteAdmitted
			case kubeobserve.RouteReferenceMismatch:
				results[positions[i]].State = referencemeta.RouteRejected
			default:
				results[positions[i]].State = referencemeta.RouteUnknown
			}
		}
		return results, nil
	}
}
