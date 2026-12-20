// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	kubeletSigner         = "kubernetes.io/kubelet-serving"
	kubeletApprovalReason = "IoriPinnedKindNode"
)

var (
	kindControlPlane   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,47}[a-z0-9])?-control-plane$`)
	kindServingRequest = regexp.MustCompile(`^csr-[a-z0-9]{5}$`)
)

// The name and UID come from Helm's Node lookup. The address is independently
// pinned by the default/kubernetes EndpointSlice in the one-node Kind profile.
type kindKubelet struct {
	name, uid, ip string
}

func (k kindKubelet) valid() bool {
	ip, err := netip.ParseAddr(k.ip)
	return err == nil && ip.Is4() && usableAPIAddress(ip) && ip.IsGlobalUnicast() &&
		kindControlPlane.MatchString(k.name) && jwsv1.ValidJTI(k.uid)
}

type kindServingMetadata struct {
	configMetadata
	CreationTimestamp time.Time
}

type kindServingNode struct {
	APIVersion, Kind string
	Metadata         kindServingMetadata
	Status           struct {
		Addresses       []struct{ Type, Address string }
		DaemonEndpoints struct{ KubeletEndpoint struct{ Port int } }
	}
}

func (k kindKubelet) matches(n kindServingNode) bool {
	m := n.Metadata
	_, control := m.Labels["node-role.kubernetes.io/control-plane"]
	if !k.valid() || n.APIVersion != "v1" || n.Kind != "Node" || !control ||
		m.Name != k.name || m.UID != k.uid || m.ResourceVersion == "" ||
		m.CreationTimestamp.IsZero() || m.DeletionTimestamp != nil || m.Namespace != "" ||
		m.Labels["kubernetes.io/hostname"] != k.name || n.Status.DaemonEndpoints.KubeletEndpoint.Port != 10250 ||
		len(n.Status.Addresses) != 2 {
		return false
	}
	var host, ip bool
	for _, addr := range n.Status.Addresses {
		host = host || addr.Type == "Hostname" && addr.Address == k.name
		ip = ip || addr.Type == "InternalIP" && addr.Address == k.ip
	}
	return host && ip
}

type kindServingCSR struct {
	APIVersion, Kind string
	Metadata         kindServingMetadata
	Spec             struct {
		Request              []byte
		SignerName, Username string
		Groups, Usages       []string
		ExpirationSeconds    *int32
	}
	Status struct {
		Conditions  []struct{ Type, Status, Reason string }
		Certificate []byte
	}
}

func (k kindKubelet) matchesCSR(c kindServingCSR, nodeCreated, now time.Time) bool {
	m, spec := c.Metadata, c.Spec
	if c.APIVersion != "certificates.k8s.io/v1" || c.Kind != "CertificateSigningRequest" ||
		!kindServingRequest.MatchString(m.Name) || m.Namespace != "" || !jwsv1.ValidJTI(m.UID) ||
		m.ResourceVersion == "" || m.DeletionTimestamp != nil || len(m.OwnerReferences) != 0 ||
		m.CreationTimestamp.Before(nodeCreated) || m.CreationTimestamp.After(now.Add(time.Minute)) ||
		now.Sub(m.CreationTimestamp) >= 15*time.Minute || spec.SignerName != kubeletSigner ||
		spec.Username != "system:node:"+k.name || len(spec.Groups) != 2 ||
		!slices.Contains(spec.Groups, "system:nodes") || !slices.Contains(spec.Groups, "system:authenticated") ||
		spec.ExpirationSeconds != nil || !slices.Equal(spec.Usages, []string{"digital signature", "server auth"}) {
		return false
	}
	csr, err := x509.ParseCertificateRequest(decodeKindPKIPEM(string(spec.Request), "CERTIFICATE REQUEST"))
	if err != nil || csr.Version != 0 || !kindPKIP256(csr.PublicKey) || csr.SignatureAlgorithm != x509.ECDSAWithSHA256 ||
		csr.CheckSignature() != nil || len(csr.Extensions) != 1 || csr.Extensions[0].Critical ||
		!csr.Extensions[0].Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) || len(csr.EmailAddresses) != 0 {
		return false
	}
	subject, err := asn1.Marshal(pkix.Name{CommonName: spec.Username, Organization: []string{"system:nodes"}}.ToRDNSequence())
	return err == nil && bytes.Equal(subject, csr.RawSubject) && exactKindSANs(&x509.Certificate{
		DNSNames: csr.DNSNames, IPAddresses: csr.IPAddresses, URIs: csr.URIs, Extensions: csr.Extensions,
	}, kindPKIRole{dns: []string{k.name}, ip: k.ip})
}

func (c *kindServingCSR) pending() bool {
	return len(c.Status.Conditions) == 0 && len(c.Status.Certificate) == 0
}

func (c *kindServingCSR) confirmed() bool {
	if len(c.Status.Conditions) != 1 {
		return false
	}
	condition := c.Status.Conditions[0]
	return condition.Type == "Approved" && condition.Status == "True" && condition.Reason == kubeletApprovalReason
}

func (c *kindServingCSR) approval() ([]byte, error) {
	return json.Marshal(map[string]any{
		"metadata": map[string]string{"uid": c.Metadata.UID, "resourceVersion": c.Metadata.ResourceVersion},
		"status": map[string]any{"conditions": []map[string]string{{
			"type": "Approved", "status": "True", "reason": kubeletApprovalReason,
			"message": "Validated the pinned Kind control-plane node and kubelet serving identity",
		}}},
	})
}
