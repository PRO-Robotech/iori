// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/managedroute"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const adminWebUsage = `web check --env ENV_ID [--component COMPONENT_ID]
    Check the current web component through its in-cluster HTTPS address.
web check --env ENV_ID --component COMPONENT_ID --notes-token-file NAME
    Also create and read one example note using an app token from a private console file.
web check --env env/ENV_ID --component COMPONENT_ID --note-ref NOTE_REF
    Read a previous example note and verify its ID and content without writing or sending a token.
web check --env ENV_ID --component COMPONENT_ID --expect-marker PUBLIC_LABEL
    Compare the Notes /readyz marker with a short public label (up to 128 bytes).
    Use double quotes for a label with spaces.
    Add either --notes-token-file or --note-ref to check a note after the marker matches.`

const adminWebHostSuffix = ".prt-envoy.svc.cluster.local"

var errAdminWebReady = errors.New("The selected revision is no longer current and ready. Inspect status and retry web check.")

var errAdminWebCert = errors.New("The application certificate does not name only this route.")

type adminWebReader interface {
	GetEnvironment(context.Context, string) (*ioriv1.EnvironmentView, ioriclient.ResponseMeta, error)
	GetRevisionStatus(context.Context, string, *int64) (*ioriv1.RevisionStatus, ioriclient.ResponseMeta, error)
}

type adminWebOptions struct {
	envID, componentID, notesTokenFile, noteRef, expectMarker string
}

type adminWebResult struct {
	URL           string `json:"url"`
	Revision      int64  `json:"revision,string"`
	HTTPStatus    int    `json:"httpStatus"`
	NoteID        string `json:"noteId,omitempty"`
	NoteRef       string `json:"noteRef,omitempty"`
	MarkerMatched bool   `json:"markerMatched,omitempty"`
}

func runAdminWeb(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (len(args) == 1 && (args[0] == "--help" || args[0] == "-h")) ||
		(len(args) == 2 && args[0] == "check" && (args[1] == "--help" || args[1] == "-h")) {
		fmt.Fprintln(stdout, adminWebUsage)
		return 0
	}
	options, ok := parseAdminWeb(args)
	if !ok {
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
	result, err := checkAdminWeb(ctx, session.client, transport, options)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ioriclient.ExitCode(err)
	}
	if json.NewEncoder(stdout).Encode(result) != nil {
		return 3
	}
	return 0
}

func parseAdminWeb(args []string) (adminWebOptions, bool) {
	var options adminWebOptions
	if len(args) < 3 || len(args)%2 == 0 || args[0] != "check" {
		return options, false
	}
	for i := 1; i < len(args); i += 2 {
		value := args[i+1]
		switch args[i] {
		case "--env":
			value = resourceArgument("env", value)
			if options.envID != "" || !validPromotionEnvironmentID(value) {
				return options, false
			}
			options.envID = value
		case "--component":
			if options.componentID != "" || !spec.ValidComponentID(value) {
				return options, false
			}
			options.componentID = value
		case "--note-ref":
			if options.noteRef != "" || !adminWebNoteReference.MatchString(value) {
				return options, false
			}
			options.noteRef = value
		case "--notes-token-file":
			if options.notesTokenFile != "" || value == "iori" || !profileName.MatchString(value) {
				return options, false
			}
			options.notesTokenFile = value
		case "--expect-marker":
			if options.expectMarker != "" || !validAdminWebMarker(value) {
				return options, false
			}
			options.expectMarker = value
		default:
			return options, false
		}
	}
	needsComponent := options.notesTokenFile != "" || options.noteRef != "" || options.expectMarker != ""
	return options, options.envID != "" && (options.notesTokenFile == "" || options.noteRef == "") &&
		(!needsComponent || options.componentID != "")
}

func validAdminWebMarker(value string) bool {
	return len(value) <= 128 && utf8.ValidString(value) && strings.TrimSpace(value) != "" &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

// The rest of the console uses whitespace-delimited arguments. Accept a quoted
// string only where web check expects a public label.
func adminWebConsoleArgs(line string, args []string) ([]string, bool) {
	before, _, found := strings.Cut(line, `"`)
	if !found || strings.TrimRightFunc(before, unicode.IsSpace) == before {
		return args, true
	}
	head := strings.Fields(before)
	if len(head) > 0 && head[0] == "iori" {
		head = head[1:]
	}
	if len(head) < 3 || len(head)%2 == 0 || head[1] != "check" || head[len(head)-1] != "--expect-marker" {
		return args, true
	}
	label := line[len(before):]
	literal, err := strconv.QuotedPrefix(label)
	if err != nil || !utf8.ValidString(literal) {
		return nil, false
	}
	tail := label[len(literal):]
	if tail != "" && strings.TrimLeftFunc(tail, unicode.IsSpace) == tail {
		return nil, false
	}
	value, err := strconv.Unquote(literal)
	if err != nil {
		return nil, false
	}
	return append(append(head[1:], value), strings.Fields(tail)...), true
}

func checkAdminWeb(ctx context.Context, client adminWebReader, transport *http.Transport, options adminWebOptions) (adminWebResult, error) {
	var zero adminWebResult
	view, _, err := client.GetEnvironment(ctx, options.envID)
	if err != nil {
		return zero, err
	}
	env, snap := view.GetEnvironment(), view.GetCurrent()
	revision := snap.GetRevision()
	if env.GetId() != options.envID || env.GetRegistration() != "confirmed" || revision <= 0 {
		return zero, errors.New("A confirmed environment with a deployed revision is required. Use get env ENV_ID and status --env ENV_ID.")
	}
	components := snap.GetSpec().GetComponents()
	app, err := selectAdminWebComponent(components, options.componentID)
	if err != nil {
		return zero, err
	}
	probe := app.GetReadinessProbe()
	path, port := probe.GetPath(), app.GetContainerPort()
	if !spec.ValidComponentID(app.GetComponentId()) || port <= 0 || port > 65535 || probe.GetPort() != port || !managedroute.ValidProbePath(path) {
		return zero, errors.New("Use a web component with an HTTP readiness probe on its container port.")
	}
	if app.GetRoute() == nil && (app.GetComponentId() != "app" || len(components) != 1) {
		return zero, errors.New("Kind assigns an implicit HTTPS route only to a single web component named app. Inspect the selected component in describe env ENV_ID.")
	}
	matchMarker := options.expectMarker != ""
	if (options.notesTokenFile != "" || options.noteRef != "" || matchMarker) && path != "/readyz" {
		return zero, errors.New("The notes check requires the PostgreSQL example with readiness path /readyz.")
	}

	// Resolve the route under the caller's permissions before dialing and
	// require the same route and assignment to remain ready across the check.
	endpoint, generation, err := adminWebEndpoint(ctx, client, env, app, revision)
	if err != nil {
		return zero, err
	}
	confirm := func() error {
		current, currentGeneration, err := adminWebEndpoint(ctx, client, env, app, revision)
		if err != nil {
			return err
		}
		if current != endpoint || currentGeneration != generation {
			return errors.New("The selected HTTPS route or assignment changed. Inspect status and retry web check.")
		}
		return nil
	}

	// The certificate restriction is applied during the handshake, before
	// HTTP headers can be sent. This transport is dedicated to the app route.
	appTransport := transport.Clone()
	defer appTransport.CloseIdleConnections()
	appTransport.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
			return errAdminWebCert
		}
		leaf := state.PeerCertificates[0]
		if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != endpoint.Host || len(leaf.IPAddresses)+len(leaf.URIs)+len(leaf.EmailAddresses) != 0 {
			return errAdminWebCert
		}
		return nil
	}

	status, raw, err := adminWebRequest(ctx, appTransport, http.MethodGet, endpoint, nil, "", matchMarker)
	if err != nil {
		return zero, err
	}
	if err := confirm(); err != nil {
		return zero, err
	}
	result := adminWebResult{URL: endpoint.String(), Revision: revision, HTTPStatus: status}
	if matchMarker {
		var readiness struct {
			Status string `json:"status"`
			Marker string `json:"marker"`
		}
		if status != http.StatusOK || !decodePortalJSON(raw, &readiness, "status", "marker") ||
			readiness.Status != "ready" || !validAdminWebMarker(readiness.Marker) {
			return zero, errors.New("The application returned an invalid Notes /readyz response. Check readiness and logs.")
		}
		if readiness.Marker != options.expectMarker {
			return zero, errors.New("The application readiness marker does not match --expect-marker. Check the selected environment and revision.")
		}
		result.MarkerMatched = true
	}
	if options.notesTokenFile != "" || options.noteRef != "" {
		note, err := checkAdminWebNotes(ctx, appTransport, endpoint, options.notesTokenFile, options.noteRef)
		if err != nil {
			return zero, err
		}
		if err := confirm(); err != nil {
			if options.noteRef != "" {
				return zero, err
			}
			return zero, fmt.Errorf("A note was created before the final status check failed: %w", err)
		}
		result.NoteID, result.NoteRef = note.ID, note.reference()
	}
	return result, nil
}

func selectAdminWebComponent(components []*ioriv1.ComponentSpec, id string) (*ioriv1.ComponentSpec, error) {
	var selected *ioriv1.ComponentSpec
	for _, component := range components {
		if component.GetKind() != "web" || (id != "" && id != component.GetComponentId()) {
			continue
		}
		if selected != nil {
			return nil, errors.New("More than one web component matches. Use describe env ENV_ID and select one with --component COMPONENT_ID.")
		}
		selected = component
	}
	if selected == nil {
		return nil, errors.New("No matching web component. Use describe env ENV_ID to find a deployed web component ID.")
	}
	return selected, nil
}

func adminWebEndpoint(ctx context.Context, client adminWebReader, env *ioriv1.Environment, app *ioriv1.ComponentSpec, revision int64) (url.URL, int64, error) {
	status, _, err := client.GetRevisionStatus(ctx, env.GetId(), &revision)
	if err != nil {
		return url.URL{}, 0, err
	}
	address := status.GetAddress()
	if status.GetRevision() != revision || status.GetDesiredRevision() != revision || status.GetState() != "ready" || status.GetResult() != "ready" ||
		address.GetEnvironmentId() != env.GetId() || address.GetApplicationId() != env.GetApplicationId() ||
		address.GetProjectId() != env.GetProjectId() || address.GetAccountId() != env.GetAccountId() {
		return url.URL{}, 0, errAdminWebReady
	}
	generation := status.GetCurrentAssignmentGeneration()
	endpoint := url.URL{Scheme: "https", Path: app.GetReadinessProbe().GetPath()}
	if app.GetRoute() == nil {
		endpoint.Host = managedroute.Name("iori-mvp", "iori-kind", env.GetAccountId(), env.GetProjectId(), env.GetApplicationId(), env.GetId(), app.GetComponentId()) + adminWebHostSuffix
		return endpoint, generation, nil
	}

	// The explicit route must come from the effect owner's verified state
	// for the exact component and route reference. Only the Kind service
	// authority is accepted, and the readiness path comes from the spec.
	host, err := adminWebVerifiedHost(status, app)
	if err != nil {
		return url.URL{}, 0, err
	}
	endpoint.Host = host
	return endpoint, generation, nil
}

func adminWebVerifiedHost(status *ioriv1.RevisionStatus, app *ioriv1.ComponentSpec) (string, error) {
	unavailable := errors.New("The selected component has no unique current in-cluster HTTPS route. Inspect describe env ENV_ID and status --env ENV_ID.")
	ref := app.GetRoute()
	revision, generation := status.GetRevision(), status.GetCurrentAssignmentGeneration()
	if ref.GetId() == "" || ref.GetVersion() == "" || generation <= 0 {
		return "", unavailable
	}
	var matches int
	for _, route := range status.GetLatestServingObservations() {
		if route.GetRef().GetId() != ref.GetId() || route.GetRef().GetVersion() != ref.GetVersion() {
			continue
		}
		matches++
		if !route.GetFresh() || route.GetReportedRevision() != revision || route.GetAssignmentGeneration() != generation ||
			route.GetActiveDestinationCount() <= 0 || route.GetUnattributedDestinationCount() != 0 ||
			!slices.Equal(route.GetServingRevisions(), []int64{revision}) {
			return "", unavailable
		}
	}
	if matches != 1 {
		return "", unavailable
	}
	last := status.GetLastObservation()
	verified := status.GetLastVerified()
	endpoint := adminWebObservedEndpoint(last, app.GetComponentId(), revision, generation)
	if endpoint == "" || endpoint != adminWebObservedEndpoint(verified, app.GetComponentId(), revision, generation) {
		return "", unavailable
	}

	authority, https := strings.CutPrefix(endpoint, "https://")
	host, path, _ := strings.Cut(authority, "/")
	label, internal := strings.CutSuffix(host, adminWebHostSuffix)
	if !https || !internal || !spec.ValidComponentID(label) || (path != "" && "/"+path != app.GetReadinessProbe().GetPath()) {
		return "", errors.New("The verified HTTPS address does not match this Kind console's route profile.")
	}
	return host, nil
}

func adminWebObservedEndpoint(observation *ioriv1.UserObservation, id string, revision, generation int64) string {
	if observation.GetSpecRevision() != revision || observation.GetAssignmentGeneration() != generation {
		return ""
	}
	var selected *ioriv1.ComponentStatus
	for _, component := range observation.GetComponents() {
		if component.GetComponentId() != id {
			continue
		}
		if selected != nil {
			return ""
		}
		selected = component
	}
	route := selected.GetRoute()
	if selected.GetKind() != "web" || selected.GetState() != "ready" || route.GetState() != "current" ||
		!slices.Equal(route.GetServingRevisions(), []int64{revision}) {
		return ""
	}
	return selected.GetVerifiedEndpoint()
}

func adminWebRequest(ctx context.Context, transport *http.Transport, method string, endpoint url.URL, input io.Reader, token string, capture bool) (int, []byte, error) {
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(probe, method, endpoint.String(), input)
	if err != nil {
		return 0, nil, errors.New("Could not prepare the application request.")
	}
	req.Close = true
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	// RoundTrip issues a single request without redirect handling, discovery of
	// proxies, cookies or access to the Iori session's credentials.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		if errors.Is(err, errAdminWebCert) {
			return 0, nil, errAdminWebCert
		}
		return 0, nil, errors.New("Application DNS or TLS is not ready. Check status and retry web check after certificate issuance.")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, nil, fmt.Errorf("Application request returned HTTP %d. Check readiness and logs.", resp.StatusCode)
	}
	const limit = 64 << 10
	body := io.LimitReader(resp.Body, limit+1)
	if capture {
		raw, err := io.ReadAll(body)
		if err == nil && len(raw) <= limit {
			return resp.StatusCode, raw, nil
		}
	} else if n, err := io.Copy(io.Discard, body); err == nil && n <= limit {
		return resp.StatusCode, nil, nil
	}
	return 0, nil, errors.New("Application response was incomplete or exceeded 64 KiB.")
}
