// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package testworkload reads the opt-in native workload acceptance inputs.
package testworkload

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"path"
	"strings"
	"unicode"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	AuthorityEnv    = "IORI_TEST_NATIVE_GUARD_KANAME_AUTHORITY_FILE"
	IdentityEnv     = "IORI_TEST_NATIVE_GUARD_KANAME_IDENTITY_FILE"
	ProfileAudience = "urn:kaname:iori:workload"
)

var invalidHandoff = errors.New("invalid native workload Kaname handoff")

// Authority records the native Account and Project before Kubernetes setup.
type Authority struct {
	Version       int    `json:"version"`
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	KanameIssuer  string `json:"kanameIssuer"`
	JWKSURL       string `json:"jwksUrl"`
	JWKSCAFile    string `json:"jwksCAFile"`
}

// Identity is the native Kaname enrollment for this Kubernetes workload.
// Keep access tokens and signing keys outside this handoff.
type Identity struct {
	Version            int    `json:"version"`
	Issuer             string `json:"issuer"`
	FederationAudience string `json:"federationAudience"`
	VaultAudience      string `json:"vaultAudience"`
	SubjectID          string `json:"subjectId"`
	ServiceAccountID   string `json:"serviceAccountId"`
	OAuthClientID      string `json:"oauthClientId"`
	KeyID              string `json:"keyId"`
}

type OpenBaoProfile struct {
	Version          int    `json:"version"`
	Issuer           string `json:"issuer"`
	Audience         string `json:"audience"`
	JWKSURL          string `json:"jwksUrl"`
	JWKSCAFile       string `json:"jwksCAFile"`
	SigningAlgorithm string `json:"signingAlgorithm"`
	RevisionDigest   string `json:"revisionDigest"`
	KeyID            string `json:"keyId"`
	PKIXSHA256       string `json:"pkixSHA256"`
}

func ReadOpenBaoProfile(file string, authority Authority, identity Identity) (OpenBaoProfile, error) {
	var profile OpenBaoProfile
	if readEnvelope(file, &profile) != nil || profile.Version != 1 || profile.Issuer != identity.Issuer ||
		profile.Audience != identity.VaultAudience || profile.JWKSURL != authority.JWKSURL ||
		profile.JWKSCAFile != authority.JWKSCAFile || profile.KeyID != identity.KeyID || profile.SigningAlgorithm != "RS256" ||
		!workloaddelivery.ValidMaterialDigest(profile.RevisionDigest) || !workloaddelivery.ValidMaterialDigest(profile.PKIXSHA256) {
		return OpenBaoProfile{}, invalidHandoff
	}
	return profile, nil
}

func ReadKaname(authorityFile, identityFile string) (Authority, Identity, error) {
	var authority Authority
	var identity Identity
	if readEnvelope(authorityFile, &authority) != nil || readEnvelope(identityFile, &identity) != nil ||
		authority.Version != 1 || !ids.IsValid(authority.AccountID, "acc") || !ids.IsValid(authority.ProjectID, "prj") ||
		!jwsv1.ValidApplicationID(authority.ApplicationID) || !validIssuer(authority.KanameIssuer, authority.JWKSURL) ||
		identity.Version != 1 || identity.Issuer != authority.KanameIssuer || identity.FederationAudience != identity.Issuer ||
		identity.VaultAudience == identity.FederationAudience || identity.VaultAudience == ProfileAudience ||
		identity.VaultAudience == "" || len(identity.VaultAudience) > 1024 ||
		strings.ContainsFunc(identity.VaultAudience, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) ||
		!ids.IsValid(identity.ServiceAccountID, "sva") || !ids.IsValid(identity.OAuthClientID, "soc") ||
		identity.SubjectID != "service_account:"+identity.ServiceAccountID || !jwsv1.ValidID(identity.KeyID) {
		return Authority{}, Identity{}, invalidHandoff
	}
	return authority, identity, nil
}

func (a Authority) ReadJWKSCA() ([]byte, error) {
	ca, err := trustedfile.Read(a.JWKSCAFile, 64<<10, false)
	if err != nil {
		return nil, invalidHandoff
	}
	if _, err := workloaddelivery.DecodeProtectedOwnerRoots(ca); err != nil {
		return nil, invalidHandoff
	}
	return ca, nil
}

func readEnvelope(file string, destination any) error {
	raw, err := trustedfile.Read(file, 16<<10, true)
	if err != nil {
		return invalidHandoff
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil || decoder.Decode(new(any)) != io.EOF {
		return invalidHandoff
	}
	return nil
}

func validIssuer(issuer, jwksURL string) bool {
	canonical, err := ioriclient.NormalizeOrigin(issuer)
	if err != nil || canonical != issuer {
		return false
	}
	parsed, err := url.Parse(jwksURL)
	return err == nil && len(parsed.Path) > 1 && parsed.Path == path.Clean(parsed.Path) &&
		parsed.Path == parsed.EscapedPath() && jwksURL == issuer+parsed.Path
}
