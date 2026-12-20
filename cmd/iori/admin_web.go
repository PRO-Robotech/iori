// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/managedroute"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const adminWebUsage = "web check --env ENV_ID  Check the current app through its in-cluster HTTPS address."

type adminWebReader interface {
	GetEnvironment(context.Context, string) (*ioriv1.EnvironmentView, ioriclient.ResponseMeta, error)
	GetRevisionStatus(context.Context, string, *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error)
}

type adminWebResult struct {
	URL        string `json:"url"`
	Revision   int64  `json:"revision,string"`
	HTTPStatus int    `json:"httpStatus"`
}

func runAdminWeb(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (len(args) == 1 && (args[0] == "--help" || args[0] == "-h")) ||
		(len(args) == 2 && args[0] == "check" && (args[1] == "--help" || args[1] == "-h")) {
		fmt.Fprintln(stdout, adminWebUsage)
		return 0
	}
	if len(args) != 3 || args[0] != "check" || args[1] != "--env" || !validPromotionEnvironmentID(args[2]) {
		fmt.Fprintln(stderr, adminWebUsage)
		return 2
	}
	ca := os.Getenv("IORI_ADMIN_ROUTE_CA_FILE")
	if os.Getenv("IORI_ADMIN_CLUSTER_ID") != "iori-kind" || os.Getenv("IORI_ADMIN_INSTALLATION_ID") != "iori-mvp" || ca != "/etc/iori-admin/managed-https-root.crt" {
		fmt.Fprintln(stderr, "This console has no installed Kind HTTPS profile.")
		return 3
	}
	transport, err := ioriclient.NewSingleExchangeTransport(ca)
	if err != nil {
		fmt.Fprintln(stderr, "Could not open the installed application CA.")
		return 3
	}
	defer transport.CloseIdleConnections()
	session, code, err := profileClient(ctx, "default", boundReads)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return code
	}
	defer session.client.CloseIdleConnections()
	result, err := checkAdminWeb(ctx, session.client, transport, args[2])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ioriclient.ExitCode(err)
	}
	if json.NewEncoder(stdout).Encode(result) != nil {
		return 3
	}
	return 0
}

// A live user-side check is separate from the controller's route attestation.
// The API validates the whole address. The tenant contributes only a probe
// path, never an authority or a redirect. A second authorized read after the
// probe must still name this immutable revision as the current ready one.
func checkAdminWeb(ctx context.Context, client adminWebReader, transport *http.Transport, id string) (adminWebResult, error) {
	var zero adminWebResult
	view, _, err := client.GetEnvironment(ctx, id)
	if err != nil {
		return zero, err
	}
	env, snap := view.GetEnvironment(), view.GetCurrent()
	components := snap.GetSpec().GetComponents()
	if env.GetId() != id || env.GetRegistration() != "confirmed" || snap.GetRevision() <= 0 || len(components) != 1 {
		return zero, errors.New("A confirmed environment with one deployed web component is required. Use get env ENV_ID and status --env ENV_ID.")
	}
	app := components[0]
	path := app.GetReadinessProbe().GetPath()
	if app.GetKind() != "web" || app.GetComponentId() != "app" || app.GetRoute() != nil ||
		app.GetContainerPort() <= 0 || app.GetReadinessProbe().GetPort() != app.GetContainerPort() || !managedroute.ValidProbePath(path) {
		return zero, errors.New("Use a web component named app with a matching HTTP readiness probe and no explicit route.")
	}
	host := managedroute.Name("iori-mvp", "iori-kind", env.GetAccountId(), env.GetProjectId(), env.GetApplicationId(), id, app.GetComponentId()) + ".prt-envoy.svc.cluster.local"
	endpoint := url.URL{Scheme: "https", Host: host, Path: path}
	status, err := adminWebGET(ctx, transport, endpoint)
	if err != nil {
		return zero, err
	}
	revision := snap.GetRevision()
	current, _, err := client.GetRevisionStatus(ctx, id, &revision)
	if err != nil {
		return zero, err
	}
	address := current.GetAddress()
	if current.GetRevision() != revision || current.GetDesiredRevision() != revision || current.GetState() != "ready" || current.GetResult() != "ready" ||
		address.GetEnvironmentId() != id || address.GetApplicationId() != env.GetApplicationId() ||
		address.GetProjectId() != env.GetProjectId() || address.GetAccountId() != env.GetAccountId() {
		return zero, errors.New("The selected revision is no longer current and ready. Inspect status and retry web check.")
	}
	return adminWebResult{URL: endpoint.String(), Revision: revision, HTTPStatus: status}, nil
}

func adminWebGET(ctx context.Context, transport *http.Transport, endpoint url.URL) (int, error) {
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// RoundTrip uses a new credential-free request, without cookies, proxy
	// discovery, redirects, or the browser session's authorization headers.
	req := &http.Request{Method: http.MethodGet, URL: &endpoint, Header: make(http.Header), Close: true}
	resp, err := transport.RoundTrip(req.WithContext(probe))
	if err != nil {
		return 0, errors.New("Application DNS or TLS is not ready. Check status and retry web check after certificate issuance.")
	}
	defer resp.Body.Close()
	state := resp.TLS
	if state == nil || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return 0, errors.New("Application TLS trust is unavailable.")
	}
	leaf := state.PeerCertificates[0]
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != endpoint.Host || len(leaf.IPAddresses)+len(leaf.URIs)+len(leaf.EmailAddresses) != 0 {
		return 0, errors.New("The application certificate does not name only this route.")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("Application probe returned HTTP %d. Check readiness and logs.", resp.StatusCode)
	}
	// Never return application bytes or response headers to the console.
	const limit = 64 << 10
	if n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, limit+1)); err != nil || n > limit {
		return 0, errors.New("Application probe response was incomplete or exceeded 64 KiB.")
	}
	return resp.StatusCode, nil
}
