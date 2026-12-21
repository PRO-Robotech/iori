// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadplans

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestApprovedWorkloadPlanAuthorityPostgresMTLS(t *testing.T) {
	const readerURI = "spiffe://workload-plan.test/caller/reader"
	const provisionerURI = "spiffe://workload-plan.test/caller/provisioner"
	const journalCallerURI = "spiffe://workload-plan.test/caller/journal-reader"
	admin, pg := planStoreFixture(t)
	wal := &planFixtureAuthority{}
	repo, err := OpenPostgresStore(t.Context(), pg, publishedPlanFixture(t, admin, wal))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)

	record := planFixture("frontend", "approved-profile")
	record.Data = bytes.Replace(record.Data, []byte(`"bindings":[],"render":[]`), []byte(`
		"bindings":[{"kind":"database","id":"provider","version":"v2","slot":"DATABASE_URL"}],
		"render":[{"slot":"DATABASE_URL","envName":"DATABASE_URL","vaultDataPath":"db/data/catalog/runtime",
		"vaultKvVersion":"17","key":"url","fileName":"db-url.json",
		"databaseBindingDigest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]`), 1)
	targets, digest, ok := store.CanonicalFenceTargets([]store.FenceTarget{record.Selection.Target})
	if !ok {
		t.Fatal("invalid test target inventory")
	}
	record.Selection.Scope.ProtectedTargetsDigest = digest
	selection := record.Selection
	fenceQuery := effectreadback.WorkloadFenceQuery{InstallationID: selection.InstallationID, Scope: selection.Scope, Target: selection.Target}
	scope := authorityScope(selection)
	readerScope := effectreadback.WorkloadOwnerScope{
		AccountID: scope.Address.AccountID, ProjectID: scope.Address.ProjectID, TargetIDs: []string{selection.Target.TargetID},
	}

	trust := newAuthorityTrust(t)
	readerCert := trust.issue(t, readerURI, x509.ExtKeyUsageClientAuth)
	provisionerCert := trust.issue(t, provisionerURI, x509.ExtKeyUsageClientAuth)
	journalCert := trust.issue(t, journalCallerURI, x509.ExtKeyUsageClientAuth)
	journal := &authorityJournal{scope: scope, target: selection.Target, callerURI: journalCallerURI, wal: wal,
		measuredAt: time.Now().UTC().Add(-time.Minute)}
	journalOwner := trust.endpoint(t, "journal", journalCert, journal)
	fence, err := effectreadback.NewWorkloadFenceClient(effectreadback.WorkloadPlanConfig{
		InstallationID: selection.InstallationID, Target: selection.Target, Owner: journalOwner,
	})
	if err != nil {
		t.Fatal(err)
	}
	readHandler, provisionHandler, err := effectreadback.NewWorkloadPlanOwner(effectreadback.WorkloadPlanOwnerConfig{
		InstallationID: selection.InstallationID,
		Readers:        []effectreadback.WorkloadPlanPeer{{PeerURI: readerURI, Scopes: []effectreadback.WorkloadOwnerScope{readerScope}}},
		Provisioners:   []effectreadback.WorkloadPlanPeer{{PeerURI: provisionerURI, Scopes: []effectreadback.WorkloadOwnerScope{readerScope}}},
		Fences:         map[string]effectreadback.WorkloadFenceReader{selection.Target.TargetID: fence},
	}, repo)
	if err != nil {
		t.Fatal(err)
	}
	readOwner := trust.endpoint(t, "plan-reader", readerCert, readHandler)
	provisionOwner := trust.endpoint(t, "plan-provisioner", provisionerCert, provisionHandler)
	planClientConfig := effectreadback.WorkloadPlanConfig{InstallationID: selection.InstallationID, Target: selection.Target, Owner: readOwner}
	reader, err := effectreadback.NewWorkloadPlanClient(planClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	query := effectreadback.WorkloadPlanQuery{Scope: selection.Scope, ProtectedTargets: targets, ComponentID: selection.ComponentID, ProfileID: selection.ProfileID}

	// Both certificates chain to the installed CA. Only the endpoint's role and
	// project may reach the journal or PostgreSQL.
	wrongWriter := provisionOwner
	wrongWriter.ClientCertificate = readerCert
	assertAuthorityPost(t, wrongWriter, "/v1/workload-plans", publicationOf(record), http.StatusForbidden)
	wrongReader := readOwner
	wrongReader.ClientCertificate = provisionerCert
	assertAuthorityPost(t, wrongReader, "/v1/readback", authorityRead{Version: 1, RequestID: "wrong-role", Scope: scope,
		Items: []authorityReadItem{{ItemID: "plan", Target: selection.Target, Kind: "workload_plan",
			Selector: json.RawMessage(`{"componentId":"frontend","profileId":"approved-profile"}`)}},
	}, http.StatusForbidden)
	foreignProject := record
	foreignProject.Selection.Scope.Address.ProjectID = "foreign-project"
	assertAuthorityPost(t, provisionOwner, "/v1/workload-plans", publicationOf(foreignProject), http.StatusForbidden)
	var count int
	if err := admin.QueryRow(t.Context(), `SELECT count(*) FROM iori_workload_plan.approved_plans`).Scan(&count); err != nil ||
		count != 0 || wal.confirms.Load() != 0 || journal.calls.Load() != 0 {
		t.Fatalf("forbidden request reached protected state: rows=%d WAL=%d journal=%d err=%v", count, wal.confirms.Load(), journal.calls.Load(), err)
	}

	publish := func(plan effectreadback.ApprovedWorkloadPlan, status int) {
		t.Helper()
		assertAuthorityPost(t, provisionOwner, "/v1/workload-plans", publicationOf(plan), status)
	}
	read := func(query effectreadback.WorkloadPlanQuery) *effectreadback.WorkloadPlan {
		t.Helper()
		plan, err := reader.ReadWorkloadPlan(t.Context(), query)
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	assertSameRead := func(first, next *effectreadback.WorkloadPlan) {
		t.Helper()
		if first == nil || next == nil || first.SnapshotID != next.SnapshotID || !first.MeasuredAt.Equal(next.MeasuredAt) {
			t.Fatalf("approval identity or time changed: first=%+v next=%+v", first, next)
		}
	}
	if plan := read(query); plan != nil {
		t.Fatal("plan found before publication")
	}
	unpinned := record
	unpinned.Data = bytes.Replace(record.Data, []byte(`"vaultKvVersion":"17",`), nil, 1)
	publish(unpinned, http.StatusBadRequest)
	for _, invalidVersion := range []string{`"017"`, `"-1"`, `17`} {
		invalid := record
		invalid.Data = bytes.Replace(record.Data, []byte(`"vaultKvVersion":"17"`), []byte(`"vaultKvVersion":`+invalidVersion), 1)
		publish(invalid, http.StatusBadRequest)
	}
	unsealed := record
	unsealed.Data = bytes.Replace(record.Data,
		[]byte(",\n\t\t\"databaseBindingDigest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""), nil, 1)
	if bytes.Equal(unsealed.Data, record.Data) {
		t.Fatal("fixture lost database binding digest")
	}
	publish(unsealed, http.StatusBadRequest)
	publish(record, http.StatusNoContent)
	first := read(query)
	if first == nil || first.ProfileID != query.ProfileID || first.ComponentID != query.ComponentID ||
		first.Scope != query.Scope || first.Target != selection.Target || first.ClusterID != "cluster-a" ||
		len(first.Render) != 1 || first.Render[0].VaultKVVersion != 17 || first.Render[0].DatabaseBindingDigest != planDigest("a") ||
		first.SnapshotID == "" || first.MeasuredAt.IsZero() || first.ReadAt.Before(first.MeasuredAt) {
		t.Fatalf("unexpected approved plan: %+v", first)
	}
	current := query
	current.ProfileID = ""
	assertSameRead(first, read(current))
	publish(record, http.StatusNoContent)
	assertSameRead(first, read(query))
	foreign := query
	foreign.ProfileID = "foreign-profile"
	if read(foreign) != nil {
		t.Fatal("foreign profile received an approval")
	}
	foreign = query
	foreign.Scope.SpecRevision++
	if read(foreign) != nil {
		t.Fatal("another revision received the original approval")
	}
	conflict := record
	conflict.Data = bytes.Replace(record.Data, []byte(`"vaultKvVersion":"17"`), []byte(`"vaultKvVersion":"18"`), 1)
	publish(conflict, http.StatusConflict)
	assertSameRead(first, read(query))

	proxy, err := effectreadback.NewWorkloadFenceClient(planClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := proxy.ReadWorkloadFence(t.Context(), fenceQuery)
	if native := journal.last.Load(); err != nil || native == nil || observed != *native {
		t.Fatalf("fence proxy changed journal metadata: observed=%+v native=%+v err=%v", observed, native, err)
	}

	for _, change := range []struct{ component, state, inventory string }{
		{component: "closed-fence", state: "closed", inventory: planDigest("c")},
		{component: "changed-inventory", state: "open", inventory: planDigest("d")},
	} {
		pending := record
		pending.Selection.ComponentID = change.component
		journal.change.Store(&authorityFenceChange{afterConfirmation: wal.confirms.Load() + 1, state: change.state, inventory: change.inventory})
		publish(pending, http.StatusServiceUnavailable)
		persisted, err := repo.FindApprovedWorkloadPlan(t.Context(), pending.Selection)
		if err != nil || persisted == nil || persisted.ApprovedAt.IsZero() {
			t.Fatalf("post-commit fence transition lost the durable local approval: err=%v", err)
		}
		pendingQuery := query
		pendingQuery.ComponentID = change.component
		if change.state == "closed" {
			if plan, err := reader.ReadWorkloadPlan(t.Context(), pendingQuery); err == nil || plan != nil {
				t.Fatalf("closed fence exposed the local approval: plan=%v err=%v", plan, err)
			}
		}
		journal.change.Store(nil)
		publish(pending, http.StatusNoContent)
		if plan := read(pendingQuery); plan == nil || !plan.MeasuredAt.Equal(persisted.ApprovedAt) {
			t.Fatalf("stable-fence retry changed the original approval: %+v", plan)
		}
	}
}

type authorityWireScope struct {
	InstallationID string `json:"installationId"`
	Address        struct {
		AccountID     string `json:"accountId"`
		ProjectID     string `json:"projectId"`
		ApplicationID string `json:"applicationId"`
		EnvironmentID string `json:"environmentId"`
	} `json:"address"`
	AssignmentGeneration   string `json:"assignmentGeneration"`
	SpecRevision           string `json:"specRevision"`
	ProtectedTargetsDigest string `json:"protectedTargetsDigest"`
}

func authorityScope(selection effectreadback.WorkloadProfileQuery) authorityWireScope {
	scope := authorityWireScope{InstallationID: selection.InstallationID,
		AssignmentGeneration:   strconv.FormatInt(selection.Scope.AssignmentGeneration, 10),
		SpecRevision:           strconv.FormatInt(selection.Scope.SpecRevision, 10),
		ProtectedTargetsDigest: selection.Scope.ProtectedTargetsDigest}
	address := selection.Scope.Address
	scope.Address.AccountID, scope.Address.ProjectID = address.AccountID, address.ProjectID
	scope.Address.ApplicationID, scope.Address.EnvironmentID = address.ApplicationID, address.EnvironmentID
	return scope
}

func publicationOf(plan effectreadback.ApprovedWorkloadPlan) any {
	return map[string]any{"version": 1, "scope": authorityScope(plan.Selection), "target": plan.Selection.Target,
		"componentId": plan.Selection.ComponentID, "profileId": plan.Selection.ProfileID, "data": plan.Data}
}

type authorityRead struct {
	Version   int                 `json:"version"`
	RequestID string              `json:"requestId"`
	Scope     authorityWireScope  `json:"scope"`
	Items     []authorityReadItem `json:"items"`
}

type authorityReadItem struct {
	ItemID   string            `json:"itemId"`
	Target   store.FenceTarget `json:"target"`
	Kind     string            `json:"kind"`
	Selector json.RawMessage   `json:"selector"`
}

type authorityFenceChange struct {
	afterConfirmation uint64
	state, inventory  string
}

type authorityJournal struct {
	scope      authorityWireScope
	target     store.FenceTarget
	callerURI  string
	wal        *planFixtureAuthority
	measuredAt time.Time
	calls      atomic.Uint64
	change     atomic.Pointer[authorityFenceChange]
	last       atomic.Pointer[effectreadback.WorkloadFenceObservation]
}

func (j *authorityJournal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	const wireTime = "2006-01-02T15:04:05.000000000Z"
	j.calls.Add(1)
	if r.Method != http.MethodPost || r.URL.Path != "/v1/readback" ||
		!ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], j.callerURI) {
		http.Error(w, "journal access denied", http.StatusForbidden)
		return
	}
	var request authorityRead
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.Version != 1 || request.RequestID == "" || len(request.Items) != 1 {
		http.Error(w, "invalid journal request", http.StatusBadRequest)
		return
	}
	item := request.Items[0]
	next := j.scope
	next.SpecRevision = "10"
	if (request.Scope != j.scope && request.Scope != next) || item.Target != j.target || item.Kind != "fence" || string(item.Selector) != "{}" {
		http.Error(w, "unexpected journal query", http.StatusForbidden)
		return
	}
	state, inventory := "open", planDigest("c")
	if change := j.change.Load(); change != nil && j.wal.confirms.Load() >= change.afterConfirmation {
		state, inventory = change.state, change.inventory
	}
	observation := effectreadback.WorkloadFenceObservation{SnapshotID: "journal-" + request.RequestID,
		InventoryDigest: inventory, MeasuredAt: j.measuredAt, ReadAt: time.Now().UTC().Add(-time.Second)}
	j.last.Store(&observation)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"version": 1, "requestId": request.RequestID, "scope": request.Scope,
		"results": []any{map[string]any{
			"itemId": item.ItemID, "target": item.Target, "kind": item.Kind, "result": statusevidence.Confirmed,
			"value": map[string]any{
				"snapshotId": observation.SnapshotID, "measuredAt": observation.MeasuredAt.Format(wireTime), "readAt": observation.ReadAt.Format(wireTime),
				"data": map[string]any{"installedFence": map[string]string{
					"generation": request.Scope.AssignmentGeneration, "revision": request.Scope.SpecRevision,
				}, "state": state, "inventoryDigest": inventory, "unresolvedCount": 0},
			},
		}},
	})
}

type authorityTrust struct {
	root   tls.Certificate
	roots  *x509.CertPool
	serial int64
}

func newAuthorityTrust(t *testing.T) *authorityTrust {
	t.Helper()
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	trust := &authorityTrust{root: authorityCertificate(t, root, root, nil), roots: x509.NewCertPool(), serial: 1}
	trust.roots.AddCert(trust.root.Leaf)
	return trust
}

func (a *authorityTrust) issue(t *testing.T, identity string, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	uri, err := url.Parse(identity)
	if err != nil {
		t.Fatal(err)
	}
	a.serial++
	leaf := &x509.Certificate{SerialNumber: big.NewInt(a.serial), NotBefore: a.root.Leaf.NotBefore, NotAfter: a.root.Leaf.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, URIs: []*url.URL{uri}}
	return authorityCertificate(t, leaf, a.root.Leaf, a.root.PrivateKey)
}

func authorityCertificate(t *testing.T, template, issuer *x509.Certificate, signingKey any) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if signingKey == nil {
		signingKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, &key.PublicKey, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, Leaf: leaf, PrivateKey: key}
}

func (a *authorityTrust) endpoint(t *testing.T, name string, client tls.Certificate, handler http.Handler) ownerhttp.Config {
	t.Helper()
	identity := "spiffe://workload-plan.test/owner/" + name
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: a.roots, Certificates: []tls.Certificate{a.issue(t, identity, x509.ExtKeyUsageServerAuth)}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return ownerhttp.Config{Origin: server.URL, PeerURI: identity, RootCAs: a.roots, ClientCertificate: client}
}

func assertAuthorityPost(t *testing.T, endpoint ownerhttp.Config, path string, packet any, want int) {
	t.Helper()
	body, err := json.Marshal(packet)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, RootCAs: endpoint.RootCAs, Certificates: []tls.Certificate{endpoint.ClientCertificate},
		VerifyConnection: func(state tls.ConnectionState) error {
			if !ownerhttp.MatchesPeerURI(state.PeerCertificates[0], endpoint.PeerURI) {
				return ownerhttp.ErrUnavailable
			}
			return nil
		},
	}}
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint.Origin+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	reply, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer reply.Body.Close()
	response, err := io.ReadAll(reply.Body)
	if err != nil || reply.StatusCode != want || (want == http.StatusNoContent && len(response) != 0) {
		t.Fatalf("POST %s returned status=%d body=%q err=%v, want status=%d", path, reply.StatusCode, response, err, want)
	}
}
