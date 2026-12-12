// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"strings"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	cnpgAccountServerTrustAnnotation = "iori.pro-robotech.io/account-server-trust"
	cnpgAccountServerTLSSecretSuffix = "-server-tls"
)

// CNPGAccountCAEnrollment selects an operator-enrolled account root. DNS,
// namespace and the per-order server Secret come from the native target.
// RootDERSHA256 is sha256: followed by the digest of the root certificate DER.
// Each Secret has an independently enrolled Kubernetes writer identity.
type CNPGAccountCAEnrollment struct {
	AccountID       string
	RootDERSHA256   string
	CASecret        CNPGMaterialItem
	CASecretWriter  WriterIdentity
	TLSSecretWriter WriterIdentity
}

// CNPGAccountServerTrust is the authorization carried by an approved Cluster
// body. A zero value selects the existing CNPG-generated server CA.
type CNPGAccountServerTrust struct {
	CNPGAccountCAEnrollment
	ServerDNS string
	TLSSecret CNPGMaterialItem
}

func (e CNPGAccountCAEnrollment) valid(namespace NamespaceTarget) bool {
	sameWriterName := e.CASecretWriter.Username == e.TLSSecretWriter.Username
	sameWriterUID := e.CASecretWriter.UID == e.TLSSecretWriter.UID
	return e.AccountID == namespace.Scope.Address.AccountID && jwsv1.ValidID(e.AccountID) &&
		workloaddelivery.ValidMaterialDigest(e.RootDERSHA256) && objectName(e.CASecret.Name) &&
		jwsv1.ValidJTI(e.CASecret.UID) && e.CASecret.UID != namespace.NamespaceUID &&
		validCNPGAccountSecretWriter(e.CASecretWriter) && validCNPGAccountSecretWriter(e.TLSSecretWriter) &&
		sameWriterName == sameWriterUID
}

func validCNPGAccountSecretWriter(writer WriterIdentity) bool {
	account, ok := strings.CutPrefix(writer.Username, "system:serviceaccount:")
	namespace, name, _ := strings.Cut(account, ":")
	return ok && dnsLabel.MatchString(namespace) && objectName(name) &&
		principal.MatchString(writer.Username) && jwsv1.ValidJTI(writer.UID)
}

// CNPGAccountServerTrustCoordinates derives the external server-certificate
// coordinates for an exact order. The TLS Secret UID is set by qualification,
// based on independent readback from that namespace.
func CNPGAccountServerTrustCoordinates(profile CNPGOrderPlanProfile, order dborderowner.EffectOrder) (CNPGAccountServerTrust, error) {
	cluster, err := cnpgOrderPlanClusterName(profile.Namespace, order)
	if err != nil || !observedNamespaceValid(profile.Namespace) || !profile.AccountCA.valid(profile.Namespace) {
		return CNPGAccountServerTrust{}, dborderowner.ErrInvalid
	}
	trust := CNPGAccountServerTrust{
		CNPGAccountCAEnrollment: profile.AccountCA,
		ServerDNS:               cluster + "-rw." + profile.Namespace.Namespace + ".svc",
		TLSSecret:               CNPGMaterialItem{Name: cluster + cnpgAccountServerTLSSecretSuffix},
	}
	// Keep the external root distinct from the per-order TLS, client CA and
	// CNPG-generated credentials. The old CNPG CA name belongs to the client CA.
	if strings.HasPrefix(trust.CASecret.Name, cluster+"-") {
		return CNPGAccountServerTrust{}, dborderowner.ErrInvalid
	}
	return trust, nil
}

func (t CNPGAccountServerTrust) validTLSSecretUID(uid string, namespace NamespaceTarget) bool {
	return jwsv1.ValidJTI(uid) && uid != namespace.NamespaceUID && uid != t.CASecret.UID
}
