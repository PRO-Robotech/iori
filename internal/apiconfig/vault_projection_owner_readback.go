// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"regexp"
	"strings"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

const openBaoProjectionReadbackMount = "iori-projection-cert"

var (
	openBaoProjectionReadbackUUID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	openBaoProjectionJWTAccessor  = regexp.MustCompile(`^auth_jwt_[A-Za-z0-9_-]+$`)
	openBaoProjectionOAuthClient  = regexp.MustCompile(`^oic-[0-9a-hjkmnp-tv-z]{17}$`)
)

type openBaoProjectionReadback struct {
	Version                  int                                          `json:"version"`
	AuthMount                string                                       `json:"authMount"`
	ServerSPKISHA256         string                                       `json:"serverSpkiSha256"`
	InstallationID           string                                       `json:"installationId"`
	ProfileDigest            string                                       `json:"profileDigest"`
	JWTMountAccessor         string                                       `json:"jwtMountAccessor"`
	JWTWorkloadMountAccessor string                                       `json:"jwtWorkloadMountAccessor"`
	Subjects                 map[string]openBaoProjectionReadbackSubject  `json:"subjects"`
	Workloads                map[string]openBaoProjectionReadbackWorkload `json:"workloads"`
	HumanTokenPolicies       *vaultprojection.OpenBaoHumanTokenPolicies   `json:"humanTokenPolicies,omitempty"`
}

type openBaoProjectionReadbackSubject struct {
	JWTSub   string `json:"jwtSub"`
	Policy   string `json:"policy"`
	EntityID string `json:"entityId"`
	AliasID  string `json:"aliasId"`
}

type openBaoProjectionReadbackWorkload struct {
	Metadata    openBaoProjectionReadbackRole `json:"metadata"`
	ProfileRead openBaoProjectionReadbackRole `json:"profileRead"`
}

type openBaoProjectionReadbackRole struct {
	Role                  string  `json:"role"`
	Policy                string  `json:"policy"`
	Namespace             string  `json:"namespace,omitempty"`
	ServiceAccount        string  `json:"serviceAccount,omitempty"`
	Audience              string  `json:"audience,omitempty"`
	EntityID              string  `json:"entityId,omitempty"`
	CertificatePEMSHA256  *string `json:"certificatePemSha256,omitempty"`
	CertificateSPKISHA256 *string `json:"certificateSpkiSha256,omitempty"`
}

func (c *vaultProjectionOwnerConfig) loadOpenBaoReadback() error {
	vault := &c.Vault
	jwt := vault.OpenBao
	projectedJWKSCA := jwt != nil && (jwt.JWKSCAPEMFile != "" || jwt.JWKSCAPEMSHA256 != "")
	if vault.OpenBaoReadbackFile == "" {
		if vault.OpenBaoKubernetesAuth != nil {
			return errors.New("OpenBao Kubernetes authentication requires an installed public profile")
		}
		if projectedJWKSCA {
			return errors.New("projected OpenBao JWKS CA requires a v2 readback")
		}
		if vault.OpenBaoReadbackSubjects != nil {
			return errors.New("OpenBao readback subjects require a projected profile file")
		}
		if auth := vault.OpenBaoCertificateAuth; auth != nil && auth.IssuerCAFile != nil {
			return errors.New("OpenBao projection issuerCAFile requires a v2 readback")
		}
		return nil
	}
	auth := vault.OpenBaoCertificateAuth
	kube := vault.OpenBaoKubernetesAuth
	if jwt == nil || (auth == nil) == (kube == nil) || jwt.MountAccessor != "" || vault.SubjectEntityIDs != nil ||
		(auth != nil && (auth.AuthMount != "" || auth.ServerSPKISHA256 != "" || auth.Metadata.EntityID != "" || auth.ProfileRead.EntityID != "")) ||
		vault.MetadataTokenFile != "" || vault.ProfileReadTokenFile != "" {
		return errors.New("use one OpenBao projection identity source with separate role credentials")
	}
	raw, err := readMaterial(vault.OpenBaoReadbackFile, maxConfigSize, false)
	if err != nil {
		return errors.New("could not read the trusted OpenBao projection profile")
	}
	var readback openBaoProjectionReadback
	if err := decodeStrictJSON(raw, &readback, "OpenBao projection profile"); err != nil {
		return err
	}
	digest := vaultkv.OpenBaoProfileDigest(c.projectionConfig().Endpoint, jwt.AuthMount, jwt.Role, jwt.RevisionDigest)
	serverPin, pinErr := ownerFingerprint(readback.ServerSPKISHA256)
	mountOK := auth != nil && (readback.Version == 1 || readback.Version == 2) && readback.AuthMount == openBaoProjectionReadbackMount
	if kube != nil {
		mountOK = readback.Version == 3 && readback.AuthMount == "k8s-kind"
	}
	if !mountOK || !jwsv1.ValidID(c.InstallationID) || readback.InstallationID != c.InstallationID ||
		digest == "" || digest != vault.ProfileDigest || readback.ProfileDigest != digest ||
		jwt.AuthMount == readback.AuthMount ||
		!openBaoProjectionJWTAccessor.MatchString(readback.JWTMountAccessor) ||
		!openBaoProjectionJWTAccessor.MatchString(readback.JWTWorkloadMountAccessor) ||
		readback.JWTMountAccessor == readback.JWTWorkloadMountAccessor || pinErr != nil || serverPin == ([sha256.Size]byte{}) {
		return errors.New("OpenBao projection profile does not match the installed identity and JWT revision")
	}
	if auth != nil && ((readback.Version == 2) != (auth.IssuerCAFile != nil) ||
		(auth.IssuerCAFile != nil && !validMaterialPath(*auth.IssuerCAFile))) {
		return errors.New("OpenBao projection requires a trusted issuerCAFile exactly for a v2 readback")
	}

	ids := make(map[string]bool)
	entities, aliases, err := readback.subjectIdentities(vault.OpenBaoReadbackSubjects, ids)
	if err != nil {
		return err
	}
	mode := "reconcile"
	if c.Proof != nil {
		mode = "proof"
	}
	workload := readback.Workloads[mode]
	var pins map[string]string
	var credentials *vaultprojection.OpenBaoKubernetesAuth
	if kube != nil {
		credentials, err = readback.resolveKubernetesAuth(mode, kube, serverPin)
	} else {
		pins, err = readback.validateWorkloads(ids)
		if auth.Metadata.Role != workload.Metadata.Role || auth.Metadata.Policy != workload.Metadata.Policy ||
			auth.ProfileRead.Role != workload.ProfileRead.Role || auth.ProfileRead.Policy != workload.ProfileRead.Policy {
			return errors.New("OpenBao projection profile has different certificate roles for this owner")
		}
	}
	if err != nil {
		return err
	}
	human, observedHuman := jwt.HumanTokenPolicies, readback.HumanTokenPolicies
	switch {
	case human == nil:
		if observedHuman != nil {
			return errors.New("OpenBao projection receipt unexpectedly enables the human JWT profile")
		}
	case human.ClientID == "":
		if observedHuman == nil || human.InstallationID != c.InstallationID || observedHuman.InstallationID != c.InstallationID ||
			!openBaoProjectionOAuthClient.MatchString(observedHuman.ClientID) || len(entities) != 0 {
			return errors.New("OpenBao projection receipt lacks an exact enrolled human JWT client")
		}
		human = observedHuman
	case observedHuman != nil && *observedHuman != *human:
		return errors.New("OpenBao projection receipt differs from the pinned human JWT client")
	}
	if projectedJWKSCA {
		if readback.Version < 2 {
			return errors.New("projected OpenBao JWKS CA requires a v2 readback")
		}
		if err := loadProjectionJWKSCA(jwt, "/run/iori/vault-projection-"+mode+"/kaname-jwks-ca.crt"); err != nil {
			return err
		}
	}
	// All scope checks have passed. Keep the material paths from the trusted base
	// configuration and the identities and certificate hashes from its receipt.
	vault.SubjectEntityIDs, vault.subjectAliasIDs = entities, aliases
	jwt.MountAccessor = readback.JWTMountAccessor
	jwt.HumanTokenPolicies = human
	workloadJWT := *jwt
	workloadJWT.AuthMount = vaultprojection.OpenBaoWorkloadMount
	workloadJWT.MountAccessor = readback.JWTWorkloadMountAccessor
	workloadJWT.Audiences = []string{vault.Origin + "/workload"}
	workloadJWT.HumanTokenPolicies = nil
	clients, err := c.enrolledWorkloadClients(workloadJWT, entities)
	if err != nil {
		return err
	}
	vault.workloadOpenBao, vault.workloadClients = &workloadJWT, clients
	if kube != nil {
		kube.resolved = credentials
		return nil
	}
	auth.AuthMount, auth.ServerSPKISHA256 = readback.AuthMount, readback.ServerSPKISHA256
	auth.readbackVersion = readback.Version
	auth.Metadata.bindReadback(readback.Version, workload.Metadata.EntityID, pins[workload.Metadata.Role])
	auth.ProfileRead.bindReadback(readback.Version, workload.ProfileRead.EntityID, pins[workload.ProfileRead.Role])
	return nil
}

// loadProjectionJWKSCA hydrates only the CA at the caller's fixed system mount.
// Preserve the exact PEM bytes for the subsequent native OpenBao readback.
func loadProjectionJWKSCA(jwt *vaultprojection.OpenBaoJWTProfile, systemPath string) error {
	fingerprint, err := ownerFingerprint(jwt.JWKSCAPEMSHA256)
	if jwt.JWKSCAPEM != "" || jwt.JWKSCAPEMFile != systemPath || err != nil {
		return errors.New("OpenBao JWKS CA requires the fixed projected file and its SHA-256 without inline PEM")
	}
	raw, err := readMaterial(systemPath, maxCertificateSize, false)
	if err != nil || sha256.Sum256(raw) != fingerprint || !x509.NewCertPool().AppendCertsFromPEM(raw) {
		return errors.New("projected OpenBao JWKS CA does not match the installed PEM")
	}
	jwt.JWKSCAPEM = string(raw)
	jwt.JWKSCAPEMFile, jwt.JWKSCAPEMSHA256 = "", ""
	return nil
}

func (c vaultProjectionOwnerConfig) enrolledWorkloadClients(profile vaultprojection.OpenBaoJWTProfile, entities map[string]string) (map[string]string, error) {
	clients := make(map[string]string)
	applications := make(map[string]vaultprojection.WorkloadSlotConfig)
	for _, slot := range c.Workloads {
		if !profile.AllowsAudience(slot.VaultAudience) {
			continue
		}
		subject := "service_account:" + slot.ServiceAccountID
		if _, exists := entities[subject]; exists {
			return nil, errors.New("workload JWT subject cannot share a provisioned identity policy")
		}
		pin := slot.slotPin()
		prior, exists := applications[subject]
		if exists && (prior.ClientID != slot.ClientID || prior.ClusterID != slot.ClusterID ||
			prior.Address.AccountID != slot.AccountID || prior.Address.ProjectID != slot.ProjectID ||
			prior.Address.ApplicationID != slot.ApplicationID || prior.NamespaceUID != slot.NamespaceUID || prior.ServiceAccountUID != slot.ServiceAccountUID) {
			return nil, errors.New("workload JWT policy requires one enrolled key for the exact application and Kubernetes identity")
		}
		applications[subject] = pin
		clients[subject] = slot.ClientID
	}
	return clients, nil
}

func (r openBaoProjectionReadback) subjectIdentities(expected []string, ids map[string]bool) (map[string]string, map[string]string, error) {
	if expected == nil || r.Subjects == nil || len(r.Subjects) != len(expected) {
		return nil, nil, errors.New("OpenBao projection profile requires the exact declared subject inventory")
	}
	entities := make(map[string]string, len(expected))
	aliases := make(map[string]string, len(expected))
	subs := make(map[string]bool, len(expected))
	for _, subject := range expected {
		binding, found := r.Subjects[subject]
		_, sub, _ := strings.Cut(subject, ":")
		policy := vaultprojection.PolicyName(vaultprojection.ProjectionKey{
			InstallationID: r.InstallationID, ProfileDigest: r.ProfileDigest, SubjectID: subject,
		})
		if !found || policy == "" || binding.Policy != policy || binding.JWTSub != sub || subs[sub] ||
			!claimOpenBaoReadbackID(ids, binding.EntityID) || !claimOpenBaoReadbackID(ids, binding.AliasID) {
			return nil, nil, errors.New("OpenBao projection profile has an invalid subject, policy or identity binding")
		}
		entities[subject], aliases[subject], subs[sub] = binding.EntityID, binding.AliasID, true
	}
	return entities, aliases, nil
}

func (r openBaoProjectionReadback) validateWorkloads(ids map[string]bool) (map[string]string, error) {
	if len(r.Workloads) != 2 {
		return nil, errors.New("OpenBao projection profile requires proof and reconcile certificate roles")
	}
	fingerprints := make(map[string]bool, 4)
	pins := make(map[string]string, 4)
	for _, mode := range []string{"proof", "reconcile"} {
		workload := r.Workloads[mode]
		for i, role := range []openBaoProjectionReadbackRole{workload.Metadata, workload.ProfileRead} {
			purpose := [...]string{"metadata", "profile"}[i]
			expected := "iori-projection-" + mode + "-" + purpose
			fingerprint := role.CertificatePEMSHA256
			unexpected := role.CertificateSPKISHA256
			if r.Version == 2 {
				fingerprint, unexpected = unexpected, fingerprint
			}
			if fingerprint == nil || unexpected != nil || role.Namespace != "" || role.ServiceAccount != "" || role.Audience != "" {
				return nil, errors.New("OpenBao projection certificate pin must match the readback version")
			}
			pin, err := ownerFingerprint(*fingerprint)
			if role.Role != expected || role.Policy != expected || err != nil || pin == ([sha256.Size]byte{}) ||
				fingerprints[*fingerprint] || !claimOpenBaoReadbackID(ids, role.EntityID) {
				return nil, errors.New("OpenBao projection profile requires four distinct pinned certificate roles")
			}
			fingerprints[*fingerprint] = true
			pins[role.Role] = *fingerprint
		}
	}
	return pins, nil
}

func claimOpenBaoReadbackID(ids map[string]bool, id string) bool {
	if ids[id] || id == "00000000-0000-0000-0000-000000000000" || !openBaoProjectionReadbackUUID.MatchString(id) {
		return false
	}
	ids[id] = true
	return true
}
