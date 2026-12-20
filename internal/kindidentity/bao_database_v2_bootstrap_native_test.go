// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

func TestOpenBaoNativeDatabaseV2BootstrapMaterials(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	config := filepath.Join(dir, "audit.hcl")
	audit := fmt.Sprintf("audit \"file\" %q {\n options {\n file_path = %q\n mode = \"0600\"\n }\n}\n",
		databaseBindingAuditDevice, filepath.Join(dir, "audit.jsonl"))
	if err := os.WriteFile(config, []byte(audit), 0o600); err != nil {
		t.Fatal(err)
	}
	bao, root, _ := startDatabaseEnrollmentBaoWithCA(t, "-config="+config)
	reviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
	reviews := new(atomic.Int64)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	credentials := make(map[string]databaseDataProbeReviewCredential)
	for i, owner := range databaseV2MaterialReaders {
		role, uid := owner.role, kindPKITestID(100+i)
		jwt := databaseOfferFixtureJWT(t, key, time.Now(), role, role.Audience(), func(claims map[string]any) {
			claims["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = uid
		})
		credentials[role.Audience()] = databaseDataProbeReviewCredential{
			jwt: jwt, role: role, uid: uid,
		}
	}
	kube := httptest.NewTLSServer(databaseDataProbeTokenReview(credentials, reviewer, reviews))
	defer kube.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})
	writes := []foundationWrite{
		{"sys/mounts/" + platformsecrets.Mount, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}},
		{FoundationKVConfigPath, map[string]bool{"cas_required": true}},
		{"sys/auth/" + FoundationAuthMount, map[string]string{"type": "kubernetes"}},
		{FoundationKubernetesConfigPath, map[string]any{"kubernetes_host": kube.URL, "kubernetes_ca_cert": string(ca),
			"token_reviewer_jwt": reviewer, "disable_local_ca_jwt": true, "disable_iss_validation": true}},
	}
	for _, write := range append(writes, databaseV2FoundationMaterials(false)...) {
		body, err := json.Marshal(write.data)
		if err != nil {
			t.Fatal(err)
		}
		if err := bao.call(ctx, http.MethodPost, write.path, root, body, nil); err != nil {
			t.Fatal(err)
		}
	}
	published, err := bao.initializeDatabaseV2Materials(ctx, root)
	if err != nil || len(published) != 12 || len(published["auditEpochHmac"]) != 76 {
		t.Fatalf("bootstrap did not publish the expected public materials: %v", err)
	}
	repeated, err := bao.initializeDatabaseV2Materials(ctx, root)
	if err != nil || !maps.Equal(published, repeated) {
		t.Fatalf("retry changed database key identities or the audit epoch: %v", err)
	}
	records := []string{"close-seed/v1", "audit-epoch/v1"}
	for _, actor := range databaseV2MaterialReaders {
		records = append(records, actor.records...)
	}
	for _, actor := range databaseV2MaterialReaders {
		role := actor.role
		body, err := json.Marshal(map[string]string{"role": role.Name, "jwt": credentials[role.Audience()].jwt})
		if err != nil {
			t.Fatal(err)
		}
		var login struct {
			Auth struct {
				Token string `json:"client_token"`
			} `json:"auth"`
		}
		if err := bao.call(ctx, http.MethodPost, "auth/"+FoundationAuthMount+"/login", "", body, &login); err != nil || login.Auth.Token == "" {
			t.Fatalf("the %s material role could not authenticate: %v", role.Name, err)
		}
		clear(body)
		allowed := make(map[string]bool, len(actor.records))
		for _, name := range actor.records {
			allowed[name] = true
		}
		for _, name := range records {
			err := bao.call(ctx, http.MethodGet, databaseV2MountPath+name, login.Auth.Token, nil, nil)
			if allowed[name] && err != nil || !allowed[name] && (err == nil || !strings.HasSuffix(err.Error(), "HTTP 403")) {
				t.Fatalf("unexpected access for %s on %s: %v", role.Name, name, err)
			}
		}
	}
	if got := reviews.Load(); got != int64(len(databaseV2MaterialReaders)) {
		t.Fatalf("OpenBao performed %d Kubernetes TokenReviews", got)
	}
}
