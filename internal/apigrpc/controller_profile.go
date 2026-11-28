// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"context"
	"crypto/x509"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
)

// ControllerProfile binds one verified TLS identity to a Kaname service account
// and its client. It does not grant access to an Environment.
type ControllerProfile struct {
	PeerURI, SubjectID, ClientID, AccountID string
}

// ControllerProfileReader reads the current installation profile for an exact
// URI SAN. A missing profile is a definitive denial.
type ControllerProfileReader interface {
	ReadControllerProfile(context.Context, string) (ControllerProfile, bool, error)
}

// ControllerAudiences identifies the installation's public and private token audiences.
type ControllerAudiences struct {
	Public, Private string
}

type controllerAuthenticator interface {
	Authenticate(context.Context, string) (access.Actor, error)
	Audience() string
}

type boundControllerVerifier struct {
	credentials controllerAuthenticator
	profiles    ControllerProfileReader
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
	return &boundControllerVerifier{credentials: credentials, profiles: profiles}, nil
}

var controllerIdentityID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)

func (v *boundControllerVerifier) VerifyController(ctx context.Context, leaf *x509.Certificate, bearer string) (access.Actor, error) {
	peer, ok := controllerPeer(leaf, time.Now())
	if !ok {
		return access.Actor{}, access.ErrUnauthenticated
	}
	profile, found, err := v.profiles.ReadControllerProfile(ctx, peer)
	if err != nil || ctx.Err() != nil {
		return access.Actor{}, access.ErrUnavailable
	}
	if !found {
		return access.Actor{}, access.ErrUnauthenticated
	}
	subject, ok := strings.CutPrefix(profile.SubjectID, "service_account:")
	if profile.PeerURI != peer || !ok || !controllerIdentityID.MatchString(subject) ||
		!controllerIdentityID.MatchString(profile.ClientID) || !controllerIdentityID.MatchString(profile.AccountID) {
		return access.Actor{}, access.ErrUnavailable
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
	return actor, nil
}

func controllerPeer(leaf *x509.Certificate, now time.Time) (string, bool) {
	if leaf == nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || len(leaf.URIs) != 1 || leaf.URIs[0] == nil {
		return "", false
	}
	uri := leaf.URIs[0]
	if !uri.IsAbs() || uri.Host == "" || uri.Path == "" || uri.Opaque != "" || uri.User != nil ||
		uri.RawQuery != "" || uri.ForceQuery || uri.Fragment != "" || uri.RawFragment != "" {
		return "", false
	}
	return uri.String(), true
}
