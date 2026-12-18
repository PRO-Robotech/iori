//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func qualificationInstallerFixture(t *testing.T) (databaseQualificationInstallerConfig, dborderowner.Scope) {
	t.Helper()
	var cfg databaseQualificationInstallerConfig
	if err := decodeStrictJSON([]byte(`{
		"installationId": "installation",
		"accountId": "tenant-account",
		"projectId": "tenant-project",
		"applicationId": "iap-00000000000000001",
		"environmentId": "ien-00000000000000001",
		"controllerHomeAccountId": "controller-home",
		"installationWorkload": {"targetId": "initial-workload", "componentId": "db-web", "requiredPlatforms": ["linux/amd64"]},
		"controller": {"id": "controller", "clientPeerUri": "spiffe://iori.test/install/controller", "privateAudience": "iori-private"}
	}`), &cfg, "qualification test configuration"); err != nil {
		t.Fatal(err)
	}
	return cfg, dborderowner.Scope{InstallationID: cfg.InstallationID, Address: store.Address{
		AccountID: cfg.AccountID, ProjectID: cfg.ProjectID, ApplicationID: cfg.ApplicationID, EnvironmentID: cfg.EnvironmentID,
	}}
}

func TestCNPGQualificationControllerBindingRequiresExplicitInstallationMode(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*databaseQualificationInstallerConfig)
		want string
	}{
		{"installation", func(*databaseQualificationInstallerConfig) {}, "controller-home"},
		{"same account", func(c *databaseQualificationInstallerConfig) {
			c.ControllerHomeAccountID, c.InstallationWorkload, c.Controller.ClientPeerURI = "", nil, ""
		}, "tenant-account"},
		{"only installation workload", func(c *databaseQualificationInstallerConfig) { c.ControllerHomeAccountID = "" }, ""},
		{"only home account", func(c *databaseQualificationInstallerConfig) { c.InstallationWorkload = nil }, ""},
		{"home equals tenant", func(c *databaseQualificationInstallerConfig) { c.ControllerHomeAccountID = c.AccountID }, ""},
		{"missing client peer pin", func(c *databaseQualificationInstallerConfig) { c.Controller.ClientPeerURI = "" }, ""},
		{"invalid client peer pin", func(c *databaseQualificationInstallerConfig) { c.Controller.ClientPeerURI = "https://iori.test" }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, scope := qualificationInstallerFixture(t)
			tc.edit(&cfg)
			account, workload, err := cfg.controllerBinding(scope)
			if tc.want == "" {
				if !errors.Is(err, dborderowner.ErrInvalid) || account != "" {
					t.Fatalf("unexpected invalid-mode result: %q, %v", account, err)
				}
				return
			}
			if err != nil || account != tc.want || scope.Address.AccountID != "tenant-account" {
				t.Fatalf("unexpected controller account: %q, %v", account, err)
			}
			if cfg.InstallationWorkload != nil && (workload.TargetID != "initial-workload" || workload.ComponentID != "db-web" ||
				!slices.Equal(workload.RequiredPlatforms, []string{"linux/amd64"})) {
				t.Fatalf("unexpected workload enrollment: %+v", workload)
			}
		})
	}
}

func TestCNPGQualificationRejectsEvidenceOutsideTenantBeforeOpeningOwners(t *testing.T) {
	cfg, tenant := qualificationInstallerFixture(t)
	for _, tc := range []struct {
		name string
		edit func(*dbordereffect.CNPGQualifiedOrderApproval)
	}{
		{"order in controller home", func(e *dbordereffect.CNPGQualifiedOrderApproval) {
			e.Approval.Order.Key.Scope.Address.AccountID = cfg.ControllerHomeAccountID
		}},
		{"neighboring admitted project", func(e *dbordereffect.CNPGQualifiedOrderApproval) {
			e.State.Accepted.Key.Scope.Address.ProjectID = "neighboring-project"
		}},
		{"neighboring declared application", func(e *dbordereffect.CNPGQualifiedOrderApproval) {
			e.State.Current.Key.Scope.Address.ApplicationID = "iap-00000000000000002"
		}},
		{"replacement native namespace", func(e *dbordereffect.CNPGQualifiedOrderApproval) {
			e.State.Namespace.NamespaceUID = "00000000-0000-4000-8000-000000000001"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			evidence := dbordereffect.CNPGQualifiedOrderApproval{}
			evidence.Approval.Order.Key.Scope, evidence.State.Accepted.Key.Scope, evidence.State.Current.Key.Scope = tenant, tenant, tenant
			evidence.State.Namespace.Scope = tenant
			tc.edit(&evidence)
			if err := cfg.install(t.Context(), evidence); !errors.Is(err, dborderowner.ErrDenied) {
				t.Fatalf("foreign evidence was accepted or reached unconfigured owners: %v", err)
			}
		})
	}
}

func TestCNPGQualificationControllerAuthenticatesHomeAndKeepsTenantAddress(t *testing.T) {
	cfg, scope := qualificationInstallerFixture(t)
	directory := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, directory)
	const serverPeer = "spiffe://iori.test/private-api"
	serverIdentity, err := effectTestCertificate(t, directory, ca, caKey, "api", serverPeer, x509.ExtKeyUsageServerAuth, 2).Load()
	if err != nil {
		t.Fatal(err)
	}
	client := effectTestCertificate(t, directory, ca, caKey, "controller", cfg.Controller.ClientPeerURI, x509.ExtKeyUsageClientAuth, 3)
	bearer := qualificationBearer(t, cfg.Controller.ID, cfg.ControllerHomeAccountID, cfg.Controller.PrivateAudience)
	cfg.Controller.BearerFile = writeFile(t, directory, "controller.token", []byte(bearer), 0600)
	address := &ioriv1.EnvironmentAddress{AccountId: cfg.AccountID, ProjectId: cfg.ProjectID,
		ApplicationId: cfg.ApplicationID, EnvironmentId: cfg.EnvironmentID}
	api := &accountDiscoveryFixture{target: &ioriv1.ControllerTarget{Target: &ioriv1.ControllerTargetSummary{Address: address}}}
	api.targetVisible.Store(true)
	listener := effectTestListener(t)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: serverIdentity.Certificates, ClientCAs: serverIdentity.RootCAs,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12,
	})), grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handle grpc.UnaryHandler) (any, error) {
		p, ok := peer.FromContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated, "missing TLS peer")
		}
		identity, ok := p.AuthInfo.(credentials.TLSInfo)
		md, _ := metadata.FromIncomingContext(ctx)
		if !ok || len(identity.State.PeerCertificates) != 1 || !ownerhttp.MatchesPeerURI(identity.State.PeerCertificates[0], cfg.Controller.ClientPeerURI) ||
			!slices.Equal(md.Get("authorization"), []string{"Bearer " + bearer}) {
			return nil, status.Error(codes.Unauthenticated, "incorrect controller material")
		}
		return handle(ctx, req)
	}))
	ioriv1.RegisterInternalControllerServiceServer(server, api)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	connection := ReadOwner{Origin: "https://" + listener.Addr().String(), PeerURI: serverPeer, TLS: client}
	transport, err := loadWorkloadOwnerTransport(connection, 2*time.Second, serverPeer)
	if err != nil {
		t.Fatal(err)
	}
	home, _, err := cfg.controllerBinding(scope)
	if err != nil {
		t.Fatal(err)
	}
	if target, err := cfg.Controller.openTarget(t.Context(), transport, scope.Address.AccountID); !errors.Is(err, dborderowner.ErrDenied) || target != nil {
		t.Fatalf("same-account mode accepted a home-account bearer: %v", err)
	}
	foreignPeer := cfg.Controller
	foreignPeer.ClientPeerURI = "spiffe://iori.test/other/controller"
	if target, err := foreignPeer.openTarget(t.Context(), transport, home); !errors.Is(err, dborderowner.ErrDenied) || target != nil {
		t.Fatalf("wrong enrolled client peer accepted: %v", err)
	}
	wrongAudience := cfg.Controller
	wrongAudience.PrivateAudience = "iori-public"
	if target, err := wrongAudience.openTarget(t.Context(), transport, home); !errors.Is(err, dborderowner.ErrDenied) || target != nil {
		t.Fatalf("wrong private audience accepted: %v", err)
	}
	target, err := cfg.Controller.openTarget(t.Context(), transport, home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = target.Close() })
	controller, account := target.BoundController()
	received, err := target.GetTarget(t.Context(), scope.Address.EnvironmentID)
	if err != nil || controller != cfg.Controller.ID || account != home || received.GetTarget().GetAddress().GetAccountId() != scope.Address.AccountID {
		t.Fatalf("unexpected target from installed credentials: %s %s %+v %v", controller, account, received, err)
	}
	otherCA, _ := writeTLSFiles(t, protectedFixtureDir(t))
	connection.TLS.CAFile = otherCA
	otherTrust, err := loadWorkloadOwnerTransport(connection, time.Second, serverPeer)
	if err != nil {
		t.Fatal(err)
	}
	untrusted, err := cfg.Controller.openTarget(t.Context(), otherTrust, home)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = untrusted.Close() })
	if _, err := untrusted.GetTarget(t.Context(), scope.Address.EnvironmentID); err == nil || api.exactReads.Load() != 1 {
		t.Fatalf("wrong private serving CA reached Iori: %v", err)
	}
	rotated := qualificationBearer(t, cfg.Controller.ID, cfg.AccountID, cfg.Controller.PrivateAudience)
	writeFile(t, directory, filepath.Base(cfg.Controller.BearerFile), []byte(rotated), 0600)
	if _, err := target.GetTarget(t.Context(), scope.Address.EnvironmentID); status.Code(err) != codes.Unauthenticated || api.exactReads.Load() != 1 {
		t.Fatalf("wrong account after file rotation reached Iori: %v", err)
	}
}

func qualificationBearer(t *testing.T, controller, account, audience string) string {
	t.Helper()
	claims, err := json.Marshal(map[string]any{"sub": controller, "aud": audience,
		"kaname_principal_id": controller, "kaname_principal_type": "service_account",
		"kaname_active_account": account, "kaname_account_id": account,
	})
	if err != nil {
		t.Fatal(err)
	}
	return "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".fixture"
}
