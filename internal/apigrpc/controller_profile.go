// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
)

// ControllerProfile binds one verified TLS identity to a Kaname service account
// and its client. It does not grant access to an Environment.
type ControllerProfile struct {
	PeerURI              string `json:"peerUri"`
	SubjectID            string `json:"subjectId"`
	ClientID             string `json:"clientId"`
	AccountID            string `json:"accountId"`
	InstallationProjects bool   `json:"installationProjects,omitempty"`
}

// Valid reports whether the profile contains a usable exact URI and a complete
// service account, client and account binding.
func (p ControllerProfile) Valid() bool {
	if len(p.PeerURI) > maxControllerPeerSize {
		return false
	}
	uri, err := url.Parse(p.PeerURI)
	if err != nil || !validControllerURI(uri) || uri.String() != p.PeerURI {
		return false
	}
	subject, ok := strings.CutPrefix(p.SubjectID, "service_account:")
	return ok && controllerIdentityID.MatchString(subject) &&
		controllerIdentityID.MatchString(p.ClientID) && controllerIdentityID.MatchString(p.AccountID)
}

// ControllerProfileReader reads the current installation profile for an exact
// URI SAN. A missing profile is a definitive denial.
type ControllerProfileReader interface {
	ReadControllerProfile(context.Context, string) (ControllerProfile, bool, error)
}

// ControllerAudiences identifies the token audiences and the mTLS peers
// explicitly permitted to discover assigned Projects.
type ControllerAudiences struct {
	Public, Private string
	DiscoveryPeers  []string
}

type controllerAuthenticator interface {
	Authenticate(context.Context, string) (access.Actor, error)
	Audience() string
}

type boundControllerVerifier struct {
	credentials controllerAuthenticator
	profiles    ControllerProfileReader
	discovery   map[string]bool
}

// NewBoundControllerVerifier combines a private-audience Kaname authenticator
// and the installation's current controller profiles. The listener supplies a
// client leaf authenticated against its controller trust roots.
func NewBoundControllerVerifier(credentials controllerAuthenticator, profiles ControllerProfileReader, audiences ControllerAudiences) (ControllerVerifier, error) {
	if credentials == nil || profiles == nil {
		return nil, errors.New("controller admission requires credentials and a profile authority")
	}
	if audiences.Public == "" || audiences.Private == "" || audiences.Public == audiences.Private {
		return nil, errors.New("controller admission requires distinct public and private audiences")
	}
	if credentials.Audience() != audiences.Private {
		return nil, errors.New("controller authenticator must use the configured private audience")
	}
	discovery := make(map[string]bool, len(audiences.DiscoveryPeers))
	for _, peer := range audiences.DiscoveryPeers {
		uri, err := url.Parse(peer)
		if err != nil || !validControllerURI(uri) || uri.String() != peer || len(peer) > maxControllerPeerSize || discovery[peer] {
			return nil, errors.New("controller discovery requires unique exact mTLS peer URIs")
		}
		discovery[peer] = true
	}
	return &boundControllerVerifier{credentials: credentials, profiles: profiles, discovery: discovery}, nil
}

const maxControllerPeerSize = 2048

var (
	controllerIdentityID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	controllerSANOID     = asn1.ObjectIdentifier{2, 5, 29, 17}
)

func (v *boundControllerVerifier) VerifyController(ctx context.Context, leaf *x509.Certificate, bearer string) (access.Actor, error) {
	return v.verifyController(ctx, leaf, bearer, false)
}

func (v *boundControllerVerifier) VerifyAssignedProjectDiscovery(ctx context.Context, leaf *x509.Certificate, bearer string) (access.Actor, error) {
	return v.verifyController(ctx, leaf, bearer, true)
}

func (v *boundControllerVerifier) verifyController(ctx context.Context, leaf *x509.Certificate, bearer string, discovery bool) (access.Actor, error) {
	profile, err := v.currentControllerProfile(ctx, leaf)
	if err != nil {
		return access.Actor{}, err
	}
	actor, err := v.credentials.Authenticate(ctx, bearer)
	if err != nil {
		return access.Actor{}, err
	}
	if ctx.Err() != nil {
		return access.Actor{}, access.ErrUnavailable
	}
	if actor.SubjectID != profile.SubjectID || actor.ClientID != profile.ClientID || actor.AccountID != profile.AccountID || !actor.ExpiresAt.After(time.Now()) {
		return access.Actor{}, access.ErrUnauthenticated
	}
	if discovery && !v.discovery[profile.PeerURI] {
		return access.Actor{}, errControllerDiscoveryRefused
	}
	actor.InstallationController = profile.InstallationProjects
	return actor, nil
}

func (v *boundControllerVerifier) currentControllerProfile(ctx context.Context, leaf *x509.Certificate) (ControllerProfile, error) {
	peer, ok := controllerPeer(leaf, time.Now())
	if !ok {
		return ControllerProfile{}, access.ErrUnauthenticated
	}
	profile, found, err := v.profiles.ReadControllerProfile(ctx, peer)
	if err != nil || ctx.Err() != nil {
		return ControllerProfile{}, access.ErrUnavailable
	}
	if !found {
		return ControllerProfile{}, access.ErrUnauthenticated
	}
	if profile.PeerURI != peer || !profile.Valid() {
		return ControllerProfile{}, access.ErrUnavailable
	}
	return profile, nil
}

func (v *boundControllerVerifier) verifyScopedObservationProfile(ctx context.Context, leaf *x509.Certificate, expected ControllerProfile) error {
	current, err := v.currentControllerProfile(ctx, leaf)
	if err != nil {
		return err
	}
	// Scoped owners already pin an exact workload Account and proof address.
	// Compare the authenticated identity independently of discovery opt-in.
	current.InstallationProjects = expected.InstallationProjects
	if current != expected {
		return access.ErrUnauthenticated
	}
	return nil
}

func controllerPeer(leaf *x509.Certificate, now time.Time) (string, bool) {
	if leaf == nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		len(leaf.URIs) != 1 || !validControllerURI(leaf.URIs[0]) {
		return "", false
	}

	// Compare the encoded SAN because URL parsing can erase an empty fragment
	// or normalize scheme spelling.
	peer := leaf.URIs[0].String()
	if len(peer) > maxControllerPeerSize {
		return "", false
	}
	for _, extension := range leaf.Extensions {
		if !extension.Id.Equal(controllerSANOID) {
			continue
		}
		var names []asn1.RawValue
		remainder, err := asn1.Unmarshal(extension.Value, &names)
		if err != nil || len(remainder) != 0 {
			return "", false
		}
		for _, name := range names {
			if name.Class == asn1.ClassContextSpecific && name.Tag == 6 && !name.IsCompound &&
				string(name.Bytes) == peer {
				return peer, true
			}
		}
		break
	}
	return "", false
}

func validControllerURI(uri *url.URL) bool {
	return uri != nil && uri.IsAbs() && uri.Host != "" && uri.Path != "" && uri.Opaque == "" && uri.User == nil &&
		uri.RawQuery == "" && !uri.ForceQuery && uri.Fragment == "" && uri.RawFragment == ""
}
