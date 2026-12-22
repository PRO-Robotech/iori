// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	kindKanameAPIEdgeURI = "spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-api-edge"
	kindKanameServerURI  = "spiffe://kaname.local/ns/prt-kaname/sa/kaname"
	kindKanameInternal   = "kaname-internal.prt-kaname.svc.cluster.local"
)

// VaultProjectionAuthorityConfig declares the Iori reader used by the external
// projector identities and explicitly installed Account and Project scopes.
type VaultProjectionAuthorityConfig struct {
	ACL                  *apiruntime.ACLFederation                  `json:"aclFederation,omitempty"`
	ControllerProof      bool                                       `json:"controllerProof,omitempty"`
	Listen               ControllerListener                         `json:"listen"`
	CallerURIs           []string                                   `json:"callerUris"`
	Projects             []vaultgrant.RoleProject                   `json:"projects"`
	Timeout              Duration                                   `json:"timeout"`
	Kaname               KanameScopedPeer                           `json:"kaname"`
	ReconcilerURIs       []string                                   `json:"reconcilerUris,omitempty"`
	PendingEnrollments   []vaultgrant.ProjectionIntentEnrollment    `json:"pendingEnrollments,omitempty"`
	PublishedEnrollments []vaultgrant.PublishedProjectionEnrollment `json:"publishedEnrollments,omitempty"`
	ProjectEnrollments   []vaultgrant.ProjectProjectionEnrollment   `json:"projectEnrollments"`
	HumanProjection      *vaultgrant.HumanProjectionEnrollment      `json:"humanProjection,omitempty"`
	WorkloadEnrollments  []vaultgrant.RuntimeBindingEnrollment      `json:"workloadEnrollments,omitempty"`
	NativeWorkloads      *nativeVaultWorkloads                      `json:"nativeWorkloads,omitempty"`
}

type nativeVaultWorkloads struct {
	CallerURI               string    `json:"callerUri"`
	ProofCallerURI          string    `json:"proofCallerUri,omitempty"`
	RuntimeCallerURI        string    `json:"runtimeCallerUri,omitempty"`
	QualificationCallerURI  string    `json:"qualificationCallerUri,omitempty"`
	ControllerHomeAccountID string    `json:"controllerHomeAccountId"`
	ControllerSubjectID     string    `json:"controllerSubjectId"`
	TargetID                string    `json:"targetId"`
	JobTargetID             string    `json:"jobTargetId,omitempty"`
	ComponentID             string    `json:"componentId"`
	ProfileID               string    `json:"profileId"`
	ProfileDigest           string    `json:"profileDigest"`
	Fence                   ReadOwner `json:"fence"`
}

func (c Config) loadVaultProjectionAuthority(loaded apiruntime.Config) (*apiruntime.VaultProjectionAuthorityConfig, kanameauthority.Peer, error) {
	profile := c.VaultProjectionAuthority
	if profile == nil {
		return nil, kanameauthority.Peer{}, nil
	}
	if loaded.Vault.Protected == nil || loaded.Vault.Transport.AuthMode != vaultkv.AuthProtectedOAuth ||
		profile.Timeout.Value() <= 0 || profile.Timeout.Value() > vaultkv.MaxOperationTime ||
		len(profile.CallerURIs) == 0 || profile.Projects == nil {
		return nil, kanameauthority.Peer{}, errors.New("Vault projection authority requires protected Vault OAuth, pinned projectors, explicit projects and timeout up to 3s")
	}
	address := profile.Listen.Address
	if address == loaded.Listeners.PublicAddress || address == loaded.Listeners.PrivateAddress || address == loaded.Listeners.OpsAddress ||
		(loaded.Maintenance != nil && loaded.Maintenance.Listener != nil && address == loaded.Maintenance.Listener.Addr) {
		return nil, kanameauthority.Peer{}, errors.New("Vault projection authority requires a separate listener address")
	}
	listener, err := ownerListener(profile.Listen, "Vault projection authority", profile.Timeout.Value())
	if err != nil {
		return nil, kanameauthority.Peer{}, err
	}
	listener.TLSConfig.MinVersion = tls.VersionTLS13
	leaf := listener.TLSConfig.Certificates[0].Leaf
	if leaf == nil || len(leaf.URIs) != 1 {
		return nil, kanameauthority.Peer{}, errors.New("Vault projection authority server requires an exact SPIFFE identity")
	}
	uri := leaf.URIs[0].String()
	if !ownerhttp.ValidPeerURI(uri) || !ownerhttp.MatchesPeerURI(leaf, uri) || slices.Contains(profile.CallerURIs, uri) {
		return nil, kanameauthority.Peer{}, errors.New("Vault projection authority requires separate server and projector identities")
	}
	otherServers := []tls.Certificate{loaded.Listeners.PublicCertificate, loaded.Listeners.PrivateCertificate}
	if loaded.Maintenance != nil && loaded.Maintenance.Listener != nil && loaded.Maintenance.Listener.TLSConfig != nil {
		otherServers = append(otherServers, loaded.Maintenance.Listener.TLSConfig.Certificates...)
	}
	if reusesKanameIdentity(otherServers, leaf, uri) && !installedAPIServer(leaf, otherServers) {
		return nil, kanameauthority.Peer{}, errors.New("Vault projection authority requires a separate server identity")
	}
	peer, effectLeaf, effectURI, err := c.loadVaultProjectionKaname(profile.Kaname)
	if err != nil {
		return nil, kanameauthority.Peer{}, fmt.Errorf("load Vault projection IAM TLS: %w", err)
	}
	if slices.Contains(profile.CallerURIs, effectURI) || reusesKanameIdentity(listener.TLSConfig.Certificates, effectLeaf, effectURI) ||
		reusesKanameIdentity(otherServers, effectLeaf, effectURI) {
		return nil, kanameauthority.Peer{}, errors.New("Vault projection IAM requires a separate client identity")
	}
	for _, admission := range []access.KanameConfig{
		loaded.PublicKaname, loaded.PrivateKaname, loaded.Vault.Protected.Admission,
	} {
		if err := checkEffectAdmissionIdentity(peer, effectLeaf, effectURI, admission); err != nil {
			return nil, kanameauthority.Peer{}, err
		}
	}
	var native *apiruntime.NativeWorkloadProjectionConfig
	if configured := profile.NativeWorkloads; configured != nil {
		if loaded.WorkloadEnrollment == nil || !slices.Contains(profile.CallerURIs, configured.CallerURI) ||
			configured.Fence.PeerURI == uri || configured.Fence.PeerURI == configured.CallerURI || configured.Fence.PeerURI == effectURI ||
			(configured.ProofCallerURI != "" && (!slices.Contains(profile.CallerURIs, configured.ProofCallerURI) ||
				configured.CallerURI == configured.ProofCallerURI || configured.Fence.PeerURI == configured.ProofCallerURI)) {
			return nil, kanameauthority.Peer{}, errors.New("native Vault workloads require the installed enrollment, ACL caller and separate Kubernetes fence reader")
		}
		reserved := append(slices.Clone(profile.CallerURIs), uri, effectURI)
		if runtime := configured.RuntimeCallerURI; runtime != "" {
			if !ownerhttp.ValidPeerURI(runtime) || slices.Contains(reserved, runtime) || configured.Fence.PeerURI == runtime {
				return nil, kanameauthority.Peer{}, errors.New("native workload target requires a separate read-only runtime caller")
			}
			reserved = append(reserved, runtime)
		}
		if capture := configured.QualificationCallerURI; capture != "" {
			if configured.RuntimeCallerURI == "" || !ownerhttp.ValidPeerURI(capture) || slices.Contains(reserved, capture) || capture == configured.Fence.PeerURI {
				return nil, kanameauthority.Peer{}, errors.New("database qualification requires a separate target reader")
			}
			reserved = append(reserved, capture)
		}
		if configured.JobTargetID != "" && (vaultgrant.NativeJobTargetPeer(configured.RuntimeCallerURI, configured.ProofCallerURI) == "" ||
			c.Platform.Placement.InitialWorkload == nil ||
			c.Platform.Placement.InitialWorkload.JobTargetID != configured.JobTargetID) {
			return nil, kanameauthority.Peer{}, errors.New("native Job projection must match the installed Job placement target")
		}
		fenceTransport, err := loadWorkloadOwnerTransport(configured.Fence, profile.Timeout.Value(), reserved...)
		if err != nil {
			return nil, kanameauthority.Peer{}, fmt.Errorf("load native workload fence TLS: %w", err)
		}
		fence, err := effectreadback.NewWorkloadFenceClient(effectreadback.WorkloadPlanConfig{
			InstallationID: loaded.Vault.InstallationID, Target: store.FenceTarget{Kind: "workloads", TargetID: configured.TargetID},
			Owner: fenceTransport,
		})
		if err != nil {
			return nil, kanameauthority.Peer{}, fmt.Errorf("load native workload fence reader: %w", err)
		}
		native = &apiruntime.NativeWorkloadProjectionConfig{
			Installation: service.VaultWorkloadInstallation{ControllerHomeAccountID: configured.ControllerHomeAccountID,
				ControllerSubjectID: configured.ControllerSubjectID, TargetID: configured.TargetID},
			CallerURI: configured.CallerURI, ProofCallerURI: configured.ProofCallerURI, RuntimeCallerURI: configured.RuntimeCallerURI,
			QualificationCallerURI: configured.QualificationCallerURI,
			JobTargetID:            configured.JobTargetID,
			ComponentID:            configured.ComponentID, ProfileID: configured.ProfileID,
			ProfileDigest: configured.ProfileDigest, Fence: fence,
		}
	}
	human := profile.HumanProjection
	if human != nil {
		enrollment := *human
		if enrollment.PrimaryClientID == "" {
			enrollment.PrimaryClientID = loaded.PublicKaname.PortalClientID
		}
		if enrollment.PrimaryClientID == "" || loaded.Vault.Protected.ClientBindings[enrollment.PrimaryClientID] == "" {
			return nil, kanameauthority.Peer{}, errors.New("human Vault projection requires an installed OAuth client pair")
		}
		human = &enrollment
	}
	return &apiruntime.VaultProjectionAuthorityConfig{ACL: profile.ACL, Listener: listener, NativeWorkloads: native, Handler: vaultgrant.ProjectionAuthorityHandlerConfig{
		CallerURIs: profile.CallerURIs, Projects: profile.Projects, Timeout: profile.Timeout.Value(),
		ReconcilerURIs: profile.ReconcilerURIs, PendingEnrollments: profile.PendingEnrollments,
		PublishedEnrollments: profile.PublishedEnrollments, ProjectEnrollments: profile.ProjectEnrollments,
		WorkloadEnrollments: profile.WorkloadEnrollments, HumanProjection: human,
	}}, peer, nil
}

func (c Config) loadVaultProjectionKaname(profile KanameScopedPeer) (kanameauthority.Peer, *x509.Certificate, string, error) {
	if !c.protectedMetricsKaname() {
		return profile.load()
	}
	trust, _, err := loadSystemKanameTLS(profile.TLS, kindKanameAPIEdgeURI, time.Now())
	if err != nil {
		return kanameauthority.Peer{}, nil, "", err
	}
	return kanameauthority.Peer{Address: profile.Address, PeerURI: profile.PeerURI, TLS: trust},
		trust.Certificates[0].Leaf, kindKanameAPIEdgeURI, nil
}

func checkEffectAdmissionIdentity(peer kanameauthority.Peer, leaf *x509.Certificate, uri string, admission access.KanameConfig) error {
	if trust := admission.TLSConfig; trust != nil && reusesKanameIdentity(trust.Certificates, leaf, uri) &&
		!sharesKindKanameAPIEdge(peer, uri, admission) {
		return errors.New("Vault projection IAM identity must be separate from OAuth admission")
	}
	if trust := admission.RevocationTLSConfig; trust != nil && reusesKanameIdentity(trust.Certificates, leaf, uri) {
		return errors.New("Vault projection IAM identity must be separate from a dedicated revocation channel")
	}
	return nil
}

// Allow the projected Kind API leaf to authenticate both connections to the same Kaname.
func sharesKindKanameAPIEdge(peer kanameauthority.Peer, uri string, admission access.KanameConfig) bool {
	trust := admission.TLSConfig
	return uri == kindKanameAPIEdgeURI && peer.PeerURI == kindKanameServerURI && peer.Address == kindKanameInternal+":9091" &&
		admission.IAMAddress == peer.Address && admission.IntrospectionURL == "https://"+kindKanameInternal+":9097/internal/tokens/introspect" &&
		trust.RootCAs != nil && trust.RootCAs.Equal(peer.TLS.RootCAs) &&
		len(trust.Certificates) == 1 && trust.Certificates[0].Leaf != nil &&
		bytes.Equal(trust.Certificates[0].Leaf.Raw, peer.TLS.Certificates[0].Leaf.Raw)
}
