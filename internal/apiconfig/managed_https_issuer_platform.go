// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"

	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const issuerPlatformReceipt = "managed-https-platform-v1.json"

var errIssuerPlatform = errors.New("managed HTTPS issuer platform lifetime is unavailable")

type managedIssuerPlatform struct {
	profile         kubeobserve.ManagedHTTPSProfile
	journal         *kindidentity.ManagedHTTPSIssuerJournal
	readClass       func(context.Context, kubeobserve.RouteReferenceObject) (kubeobserve.RouteReferenceObject, error)
	verifyAuthority func(context.Context, *kubeobserve.ManagedHTTPSRoute) error
}

func newManagedIssuerPlatform(profile kubeobserve.ManagedHTTPSProfile, journal *kindidentity.ManagedHTTPSIssuerJournal,
	readClass func(context.Context, kubeobserve.RouteReferenceObject) (kubeobserve.RouteReferenceObject, error),
	verifyAuthority func(context.Context, *kubeobserve.ManagedHTTPSRoute) error,
) *managedIssuerPlatform {
	return &managedIssuerPlatform{
		profile: profile, journal: journal,
		readClass: readClass, verifyAuthority: verifyAuthority,
	}
}

func (p *managedIssuerPlatform) observe(ctx context.Context) (kubeobserve.ManagedHTTPSProfile, error) {
	profile := p.profile
	class, err := p.readClass(ctx, profile.CertificateRequester)
	if err != nil {
		return kubeobserve.ManagedHTTPSProfile{}, err
	}
	profile.GatewayClass = class
	if class.Name != p.profile.GatewayClass.Name || !profile.Valid() || ctx.Err() != nil {
		return kubeobserve.ManagedHTTPSProfile{}, errIssuerPlatform
	}
	return profile, nil
}

func (p *managedIssuerPlatform) resolve(ctx context.Context) (kubeobserve.ManagedHTTPSProfile, error) {
	profile, err := p.observe(ctx)
	if err != nil {
		return kubeobserve.ManagedHTTPSProfile{}, err
	}
	if _, err := p.hasReceipt(profile); err != nil {
		return kubeobserve.ManagedHTTPSProfile{}, err
	}
	return profile, ctx.Err()
}

func (p *managedIssuerPlatform) confirm(ctx context.Context, route *kubeobserve.ManagedHTTPSRoute, enroll bool) error {
	want := route.IssuerProfile()
	current, err := p.observe(ctx)
	if err != nil || current != want {
		return errors.Join(errIssuerPlatform, err)
	}
	if present, err := p.hasReceipt(current); err != nil || present {
		return errors.Join(err, ctx.Err())
	}
	if !enroll {
		return errIssuerPlatform
	}
	// First enrollment follows a fresh central assignment permit. Validate
	// the owner and signing authority before recording the platform lifetime
	// in the durable volume.
	if err := p.verifyAuthority(ctx, route); err != nil {
		return err
	}
	if current, err = p.observe(ctx); err != nil || current != want {
		return errors.Join(errIssuerPlatform, err)
	}
	data, err := issuerPlatformReceiptBytes(current)
	if err != nil || ctx.Err() != nil {
		return errIssuerPlatform
	}
	if err := p.journal.Create(issuerPlatformReceipt, data); err != nil && !errors.Is(err, trustedfile.ErrExists) {
		return errIssuerPlatform
	}
	present, err := p.hasReceipt(current)
	if err != nil || !present {
		return errors.Join(errIssuerPlatform, err)
	}
	if current, err = p.observe(ctx); err != nil || current != want {
		return errors.Join(errIssuerPlatform, err)
	}
	return ctx.Err()
}

func (p *managedIssuerPlatform) hasReceipt(profile kubeobserve.ManagedHTTPSProfile) (bool, error) {
	raw, err := p.journal.Read(issuerPlatformReceipt, 4<<10)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, errIssuerPlatform
	}
	want, err := issuerPlatformReceiptBytes(profile)
	if err != nil {
		return false, errIssuerPlatform
	}
	if !bytes.Equal(raw, want) {
		return false, errIssuerPlatform
	}
	return true, nil
}

func issuerPlatformReceiptBytes(profile kubeobserve.ManagedHTTPSProfile) ([]byte, error) {
	return json.Marshal(struct {
		Version int                             `json:"version"`
		Profile kubeobserve.ManagedHTTPSProfile `json:"profile"`
	}{Version: 1, Profile: profile})
}
