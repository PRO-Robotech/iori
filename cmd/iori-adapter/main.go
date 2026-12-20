// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/PRO-Robotech/iori/internal/adapterstage"
	"github.com/PRO-Robotech/iori/internal/apiconfig"
	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/kanamepublication"
	"github.com/PRO-Robotech/iori/internal/kindbaotls"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/kindzottrust"
	"github.com/PRO-Robotech/iori/internal/observationcollector"
	"github.com/PRO-Robotech/iori/internal/observationquery"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
	"github.com/PRO-Robotech/iori/internal/platformgateway"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const usage = "usage: iori-adapter <proxy|registry|kubernetes|route-reference|database-reference|cnpg-audit-cut|openbao-audit-projection|postgres-wal|vault-projection-proof|managed-https-issuer|openbao-binding-lease|openbao-binding-enrollment|openbao-user|openbao-workload|workload-delivery|portal-enroll|controller-enroll|kind-identity|kind-key-projection|kind-publisher> --config PATH | iori-adapter <install-openbao-hook|openbao-post-start|install-kaname-hook|kaname-migrate|public-gateway|gateway-oauth|observation-query|observation-collector> | iori-adapter <openbao-platform-controller|openbao-authorization-controller|wait-openbao-vault-enrollment|prepare-gateway> KUBERNETES_ORIGIN | iori-adapter openbao-tls prepare|maintain | iori-adapter kaname-publication-<database|catalog|receipt> PHASE | iori-adapter <wait-platform-key-consumer|initialize-platform-keys> NAMESPACE | iori-adapter verify-bao-certificates NAMESPACE [iori-base ROLE_SHA256] | iori-adapter kind-zot-trust sync|ready | iori-adapter kaname-serve serve | iori-adapter " + kindServiceCheckSyntax

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

type openListener func(context.Context, string) (*http.Server, func(), error)

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	mode := args[0]
	if mode == "observation-query" || mode == "observation-collector" {
		if len(args) != 1 {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		registry := observationregistry.NewProjected()
		if _, err := registry.Read(); err != nil {
			fmt.Fprintln(stderr, "observation registry is unavailable")
			return 1
		}
		serve := observationquery.Run
		if mode == "observation-collector" {
			serve = observationcollector.Run
		}
		if err := serve(ctx, registry.Read); err != nil {
			fmt.Fprintln(stderr, "observation service unavailable")
			return 1
		}
		return 0
	}
	if mode == "public-gateway" || mode == "prepare-gateway" || mode == "gateway-oauth" {
		if (mode == "prepare-gateway" && len(args) != 2) || (mode != "prepare-gateway" && len(args) != 1) {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		var err error
		switch mode {
		case "prepare-gateway":
			attempt, cancel := context.WithTimeout(ctx, 4*time.Minute)
			defer cancel()
			err = kindidentity.WaitForPlatformKeyConsumer(attempt, "prt-iori", &args[1])
			if err == nil {
				err = adapterstage.Install("/var/run/iori/hook")
			}
		case "gateway-oauth":
			err = apiconfig.BootstrapGatewayClients(ctx)
		case "public-gateway":
			err = platformgateway.Run(ctx)
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	if mode == "application-publisher" || mode == "install-application-publisher" || mode == "publish-application" {
		return runApplicationPublisher(ctx, args, stderr)
	}
	if mode == "openbao-tls" {
		return runOpenBaoTLS(ctx, args, stderr)
	}
	if mode == "kind-service-check" {
		return runKindServiceCheck(ctx, args[1:], stderr)
	}
	if mode == "kind-zot-trust" {
		if len(args) != 2 || (args[1] != "sync" && args[1] != "ready") {
			fmt.Fprintln(stderr, "usage: iori-adapter kind-zot-trust sync|ready")
			return 2
		}
		if err := kindzottrust.Run(ctx, args[1:]); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	if mode == "openbao-platform-controller" {
		if len(args) != 2 {
			fmt.Fprintln(stderr, "usage: iori-adapter openbao-platform-controller KUBERNETES_ORIGIN")
			return 2
		}
		if err := runWithOpenBaoV2Authority(ctx, kindidentity.DatabaseCurrentBindingAudit, func(ctx context.Context) error {
			return runBaoController(ctx, args[1], stderr)
		}); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	if mode == "initialize-d5-lease-key" {
		if len(args) != 5 {
			fmt.Fprintln(stderr, "usage: iori-adapter initialize-d5-lease-key INSTALLATION RELEASE PIN KUBERNETES_ORIGIN")
			return 2
		}
		attempt, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		if err := kindidentity.InitializeD5LeaseKey(attempt, args[1], args[2], args[3], args[4]); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	if mode == "verify-bao-certificates" || mode == "wait-platform-key-consumer" || mode == "initialize-platform-keys" {
		modeUsage := "usage: iori-adapter " + mode + " NAMESPACE"
		profile, rolesSHA256 := "", ""
		if mode == "verify-bao-certificates" {
			modeUsage += " [iori-base ROLE_SHA256]"
			if len(args) == 4 {
				profile, rolesSHA256 = args[2], args[3]
			}
		}
		var origin *string
		if mode == "wait-platform-key-consumer" {
			modeUsage += " [KUBERNETES_ORIGIN]"
			if len(args) == 3 {
				origin = &args[2]
			}
		}
		if len(args) != 2 && origin == nil && !(mode == "verify-bao-certificates" && len(args) == 4) {
			fmt.Fprintln(stderr, modeUsage)
			return 2
		}
		var err error
		attempt, cancel := context.WithTimeout(ctx, 4*time.Minute)
		defer cancel()
		switch mode {
		case "wait-platform-key-consumer":
			err = kindidentity.WaitForPlatformKeyConsumer(attempt, args[1], origin)
		case "initialize-platform-keys":
			err = kindidentity.InitializePlatformKeys(attempt, args[1])
		default:
			err = kindidentity.VerifyBaoCertificates(attempt, args[1], profile, rolesSHA256)
			if err == nil && args[1] == "prt-openbao" {
				err = kindbaotls.Verify(attempt)
			}
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	if mode == "wait-openbao-vault-enrollment" {
		if len(args) != 2 {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		if err := kindidentity.WaitOpenBaoVaultEnrollment(ctx, args[1]); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	if mode == "openbao-authorization-controller" {
		if len(args) != 2 {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		attempt, cancel := context.WithTimeout(ctx, 9*time.Minute)
		defer cancel()
		if err := kindidentity.AuthorizeOpenBaoApps(attempt, args[1]); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	if mode == "kaname-migrate" {
		if len(args) != 1 {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		if err := kanamepublication.RunMigration(ctx); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	if mode == "kaname-publication-database" || mode == "kaname-publication-catalog" || mode == "kaname-publication-receipt" {
		if len(args) != 2 {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		attempt, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		var err error
		switch mode {
		case "kaname-publication-database":
			err = kanamepublication.RunDatabase(attempt, args[1:])
		case "kaname-publication-catalog":
			err = kanamepublication.RunCatalog(attempt, args[1:])
		case "kaname-publication-receipt":
			err = kanamepublication.RunReceipt(attempt, args[1:])
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	if mode == "kaname-serve" {
		if len(args) != 2 || args[1] != "serve" {
			fmt.Fprintln(stderr, "usage: iori-adapter kaname-serve serve")
			return 2
		}
		if err := platformsecrets.ServeKaname(); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	if mode == "install-openbao-hook" || mode == "install-kaname-hook" || mode == "openbao-post-start" {
		if len(args) != 1 {
			fmt.Fprintln(stderr, usage)
			return 2
		}
		var err error
		if mode == "install-openbao-hook" || mode == "install-kaname-hook" {
			if mode == "install-openbao-hook" {
				err = kindidentity.PrepareOpenBaoAudit()
			}
			if err == nil {
				err = adapterstage.Install("/var/run/iori/hook")
			}
		} else {
			attempt, cancel := context.WithTimeout(ctx, 4*time.Minute)
			defer cancel()
			err = kindidentity.OpenBaoPostStart(attempt)
			if err != nil {
				// Kubelet does not include hook stderr in FailedPostStartHook.
				// The hook only returns fixed diagnostics without response bodies.
				_ = os.WriteFile("/dev/termination-log", []byte(err.Error()), 0o600)
			}
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	open := proxyMode(mode)
	if open == nil {
		switch mode {
		case "managed-https-issuer":
			open = proxyOpener(apiconfig.OpenManagedHTTPSIssuer)
		case "openbao-binding-lease":
			open = proxyOpener(apiconfig.OpenOpenBaoBindingLeaseOwner)
		case "openbao-audit-projection":
			open = apiconfig.OpenNativeOpenBaoAuditProjection
		case "proxy", "cnpg-audit-cut", "portal-enroll", "controller-enroll", "openbao-binding-enrollment", "kind-identity", "kind-key-projection", "kind-publisher":
		default:
			fmt.Fprintln(stderr, usage)
			return 2
		}
	}

	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "path to the protected configuration for this mode")
	modeUsage := "usage: iori-adapter " + mode + " --config PATH"
	var walController, walClients bool
	if mode == "proxy" {
		flags.BoolVar(&walController, "wal-controller", false, "reconcile a standalone Kind WAL installation")
		flags.BoolVar(&walClients, "wal-clients", false, "reconcile its database client policy")
		modeUsage += " [--wal-controller [--wal-clients]]"
	}
	var receiptFile string
	if mode == "portal-enroll" {
		flags.StringVar(&receiptFile, "receipt-file", "", "path to retain the confirmed client ID for readiness")
		modeUsage += " [--receipt-file PATH]"
	}
	if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, modeUsage)
		return 0
	} else if err != nil || *path == "" || flags.NArg() != 0 || walClients && !walController {
		fmt.Fprintln(stderr, modeUsage)
		return 2
	}

	if mode == "cnpg-audit-cut" {
		if err := apiconfig.RunNativeCNPGCutAuthority(ctx, *path); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	if mode == "proxy" {
		if err := runWithOpenBaoV2Authority(ctx, kindidentity.DatabaseCurrentBindingValues, func(ctx context.Context) error {
			if walController {
				return apiconfig.RunWithKindWALController(ctx, walClients, func(ctx context.Context) error {
					return runProxy(ctx, *path)
				})
			}
			return runProxy(ctx, *path)
		}); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	if mode == "kind-publisher" {
		if err := runKindPublisher(ctx, *path); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	if mode == "kind-key-projection" {
		if err := projectKindKeys(ctx, *path); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	if mode == "kind-identity" {
		if err := publishKindIdentity(ctx, *path); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, "Kind federation intent sealed")
		return 0
	}
	if mode == "portal-enroll" {
		attempt, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		if err := apiconfig.EnrollPortalClient(attempt, *path, receiptFile); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, "Kaname portal client enrollment verified")
		return 0
	}
	if mode == "controller-enroll" {
		if err := apiconfig.EnrollControllerCredential(ctx, *path); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, "Kaname controller credential enrollment verified")
		return 0
	}
	if mode == "openbao-binding-enrollment" {
		deadline, err := apiconfig.ManageOpenBaoBindingLease(ctx, *path)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if !deadline.IsZero() {
			fmt.Fprintln(stdout, deadline.Format(time.RFC3339Nano))
		}
		return 0
	}
	server, release, err := open(ctx, *path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if mode == "openbao-binding-lease" {
		err = runWithOpenBaoV2Authority(ctx, kindidentity.DatabaseCurrentBindingMetadata, func(ctx context.Context) error {
			return apiserver.ServeOwner(ctx, server, mode)
		})
	} else {
		err = apiserver.ServeOwner(ctx, server, mode)
	}
	if release != nil {
		err = errors.Join(err, release())
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func openRegistry(_ context.Context, path string) (*http.Server, func(), error) {
	return apiconfig.OpenRegistryOwner(path)
}
