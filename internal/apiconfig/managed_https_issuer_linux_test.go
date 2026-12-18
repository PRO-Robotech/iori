// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/x509"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/issuercontrol"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type testHTTPSIssuerOwner struct {
	effects atomic.Int32
	retired atomic.Int32
	result  string
}

func (o *testHTTPSIssuerOwner) Ensure(ctx context.Context, plan *kubeobserve.ManagedHTTPSRoute, check func(context.Context) error) (string, error) {
	for range 2 {
		if err := check(ctx); err != nil {
			return "", err
		}
		o.effects.Add(1)
	}
	return o.result, nil
}

func (o *testHTTPSIssuerOwner) Retire(ctx context.Context, plan *kubeobserve.ManagedHTTPSRoute, check func(context.Context) error) error {
	if err := check(ctx); err != nil {
		return err
	}
	o.retired.Add(1)
	return nil
}

func TestManagedHTTPSIssuerStreamRechecksBothSides(t *testing.T) {
	f := newManagedHTTPSRuntimeFixture(t)
	if _, err := f.workload.openNativeWorkloadAdmission(f.config, nil); err != nil {
		t.Fatal(err)
	}
	plan, err := f.workload.planManagedHTTPS(t.Context(), f.scope, "app", f.version)
	if err != nil {
		t.Fatal(err)
	}
	original := plan.IssuerTarget()
	clear(original.Selector)
	if len(plan.IssuerTarget().Selector) == 0 {
		t.Fatal("target accessor leaked mutable selector")
	}
	profile := f.workload.managedHTTPS().authority.profile
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	serving := effectTestCertificate(t, dir, ca, key, "issuer", managedIssuerURI, x509.ExtKeyUsageServerAuth, 2,
		"iori-managed-https-issuer-owner.prt-openbao.svc.cluster.local")
	caller := effectTestCertificate(t, dir, ca, key, "controller", managedControllerURI, x509.ExtKeyUsageClientAuth, 3)
	pair, err := caller.Load()
	if err != nil {
		t.Fatal(err)
	}
	cfg := assignmentControllerConfig{Timeout: Duration(4 * time.Second)}
	cfg.Iori.Connection.TLS = caller
	if _, err := cfg.managedIssuerClient(); err != nil {
		t.Fatal(err)
	}
	cfg.Iori.Connection.TLS = effectTestCertificate(t, dir, ca, key, "unrelated", managedControllerURI+"-other", x509.ExtKeyUsageClientAuth, 4)
	if _, err := cfg.managedIssuerClient(); err == nil {
		t.Fatal("accepted a different controller")
	}
	for _, tc := range []struct {
		phase     string
		failCheck int
		effects   int32
		retire    bool
		success   bool
	}{
		{phase: "ensure", effects: 2, success: true},
		{phase: "retire", retire: true, success: true},
		{phase: "wrong controller"},
		{phase: "unrelated caller certificate"},
		{phase: "wrong owner"},
		{phase: "other installed requester"},
		{phase: "other gateway lifetime"},
		{phase: "revoked before call", failCheck: 1},
		{phase: "revoked before owner", failCheck: 2},
		{phase: "revoked before first effect", failCheck: 3},
		{phase: "revoked after first effect", failCheck: 4, effects: 1},
		{phase: "revoked during retirement", failCheck: 3, retire: true},
		{phase: "last check refused", failCheck: 6, effects: 2},
		{phase: "stale live workload"},
		{phase: "no confirmed issuer", effects: 2},
	} {
		t.Run(tc.phase, func(t *testing.T) {
			installed := profile
			authority := managedControllerURI
			peer := managedIssuerURI
			owner := &testHTTPSIssuerOwner{result: managedHTTPSFixtureCert}
			switch tc.phase {
			case "wrong controller":
				authority += "-other"
			case "wrong owner":
				peer += "-other"
			case "other installed requester":
				installed.CertificateRequester.UID = managedHTTPSFixtureNS
			case "other gateway lifetime":
				installed.GatewayClass.UID = managedHTTPSFixtureNS
			case "no confirmed issuer":
				owner.result = ""
			}
			var observations atomic.Int32
			h, err := issuercontrol.NewHandler(issuercontrol.Config{
				Profile: installed, ControllerURI: authority, Timeout: 3 * time.Second,
				VerifyWorkload: func(ctx context.Context, p *kubeobserve.ManagedHTTPSRoute) error {
					observations.Add(1)
					if p.IssuerPlan() != plan.IssuerPlan() {
						t.Error("other plan reached the owner")
					}
					if tc.phase == "stale live workload" {
						return kubeobserve.ErrManagedHTTPSMismatch
					}
					return ctx.Err()
				},
			}, owner)
			if err != nil {
				t.Fatal(err)
			}
			listener := effectTestListener(t)
			s, err := managedIssuerServer(ControllerListener{
				Address: listener.Addr().String(), CertificateFile: serving.CertificateFile,
				KeyFile: serving.KeyFile, ClientCAFile: ca,
			}, 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			s.Handler = h
			effectTestServe(t, s, listener)
			clientPair := pair
			if tc.phase == "unrelated caller certificate" {
				clientPair, err = cfg.Iori.Connection.TLS.Load()
				if err != nil {
					t.Fatal(err)
				}
			}
			c, err := issuercontrol.NewClient(ownerhttp.Config{Origin: "https://" + listener.Addr().String(), PeerURI: peer, RootCAs: clientPair.RootCAs, ClientCertificate: clientPair.Certificates[0], Timeout: 4 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			checked := 0
			revoked := errors.New("no longer assigned")
			check := func(ctx context.Context) error {
				checked++
				if checked == tc.failCheck {
					return revoked
				}
				return ctx.Err()
			}
			var id string
			if tc.retire {
				err = c.Retire(t.Context(), plan, check)
			} else {
				id, err = c.Ensure(t.Context(), plan, check)
			}
			if tc.phase == "unrelated caller certificate" && (!errors.Is(err, ownerhttp.ErrUnavailable) || observations.Load() != 0) {
				t.Fatalf("unrelated certificate passed the listener: observations %d err %v", observations.Load(), err)
			}
			if (err == nil) != tc.success || owner.effects.Load() != tc.effects || (tc.failCheck > 0 && !errors.Is(err, revoked)) {
				t.Fatalf("checks %d live %d effects %d err %v", checked, observations.Load(), owner.effects.Load(), err)
			}
			if tc.retire {
				if tc.success != (owner.retired.Load() == 1) || observations.Load() != 0 {
					t.Fatal("invalid retirement checks")
				}
			} else if tc.success && (id != owner.result || observations.Load() != 4 || checked != 6) || !tc.success && id != "" {
				t.Fatalf("unconfirmed result after %d checks and %d observations", checked, observations.Load())
			}
		})
	}
}
