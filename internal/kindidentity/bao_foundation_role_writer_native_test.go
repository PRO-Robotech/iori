// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOpenBaoPlatformFoundationRoleWriter(t *testing.T) {
	ctx := t.Context()
	bao, root, _ := startDatabaseEnrollmentBaoWithCA(t)
	actor := foundationRoleWriter()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwt := databaseOfferFixtureJWT(t, key, time.Now(), actor, actor.Audience(), nil)
	credentials := map[string]databaseDataProbeReviewCredential{
		actor.Audience(): {jwt: jwt, role: actor, uid: databaseTokenTestSAUID},
	}
	reviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
	reviews := new(atomic.Int64)
	kube := httptest.NewTLSServer(databaseDataProbeTokenReview(credentials, reviewer, reviews))
	defer kube.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})
	policy, err := foundationRoleWriterPolicy(actor, databaseKindPKIProfile)
	if err != nil {
		t.Fatal(err)
	}
	for _, write := range []foundationWrite{
		{"sys/auth/" + FoundationAuthMount, map[string]string{"type": "kubernetes"}},
		{FoundationKubernetesConfigPath, map[string]any{"kubernetes_host": kube.URL, "kubernetes_ca_cert": string(ca),
			"token_reviewer_jwt": reviewer, "disable_local_ca_jwt": true, "disable_iss_validation": true}},
		policy, foundationAuthRoleWrite(actor),
	} {
		body, err := json.Marshal(write.data)
		if err != nil {
			t.Fatal(err)
		}
		err = bao.call(ctx, http.MethodPost, write.path, root, body, nil)
		clear(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "token")
	writeDatabaseTokenFixture(t, path, jwt)
	open := func() (baoClient, error) { return bao, nil }
	writer := platformFoundationRoleWriter(databaseKindPKIProfile, path, databaseTokenTestPod, databaseTokenTestPodUID, open)
	role := foundationConsumerRoles()[0]
	exact := foundationRoleCreateParameters(role)
	wrong := maps.Clone(exact)
	wrong["audience"] = actor.Audience()
	if writer(ctx, role.Path(), wrong) == nil || writer(ctx, databaseV2MountPath+"grant-seed/v1", exact) == nil || reviews.Load() != 0 {
		t.Fatal("unexpected request reached OpenBao role writer authentication")
	}
	if wrongPod := platformFoundationRoleWriter(databaseKindPKIProfile, path, databaseTokenTestPod, kindPKITestID(495), open); wrongPod(ctx, role.Path(), exact) == nil || reviews.Load() != 0 {
		t.Fatal("foreign Pod token reached OpenBao role writer authentication")
	}
	if err := writer(ctx, role.Path(), exact); err != nil {
		t.Fatal(err)
	}
	if err := writer(ctx, role.Path(), exact); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") || reviews.Load() != 2 {
		t.Fatal("existing OpenBao role could be updated by its create-only writer")
	}
	if err := bao.call(ctx, http.MethodGet, role.Path(), root, nil, nil); err != nil {
		t.Fatal("the exact Kubernetes role was not installed")
	}
}
