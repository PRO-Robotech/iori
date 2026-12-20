// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

func TestOpenBaoPlatformKeyWriterAndPublicReadback(t *testing.T) {
	ctx := t.Context()
	bao, root, _ := startDatabaseEnrollmentBaoWithCA(t)
	writer, auditor, kaname := foundationPlatformKeyWriter(), FoundationAuditor(), foundationKanameSigning()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	roles := []FoundationRole{writer, auditor, kaname}
	credentials := make(map[string]databaseDataProbeReviewCredential, len(roles))
	for _, actor := range roles {
		uid := databaseTokenTestSAUID
		if actor == kaname {
			uid = kindPKITestID(506)
		}
		jwt := databaseOfferFixtureJWT(t, key, time.Now(), actor, actor.Audience(), func(claims map[string]any) {
			claims["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = uid
		})
		credentials[actor.Audience()] = databaseDataProbeReviewCredential{jwt: jwt, role: actor, uid: uid}
	}
	reviewer := databaseEnrollmentFixtureJWT(t, "fixture.kubernetes")
	reviews := new(atomic.Int64)
	kube := httptest.NewTLSServer(databaseDataProbeTokenReview(credentials, reviewer, reviews))
	defer kube.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})
	plan, err := installationFoundationPlan(string(ca), databaseKindPKIProfile, false)
	if err != nil {
		t.Fatal(err)
	}
	kubernetes, err := json.Marshal(map[string]any{"kubernetes_host": kube.URL, "kubernetes_ca_cert": string(ca),
		"token_reviewer_jwt": reviewer, "disable_local_ca_jwt": true, "disable_iss_validation": true})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(kubernetes)
	for i := range plan {
		if plan[i].Path == FoundationKubernetesConfigPath {
			plan[i].Data = kubernetes
		}
	}
	if err := bao.configure(ctx, plan, root); err != nil {
		t.Fatal(err)
	}
	store := func(role FoundationRole) platformsecrets.Store {
		t.Helper()
		identity := credentials[role.Audience()]
		token, _, err := bao.loginKubernetesBatch(ctx, "auth/"+FoundationAuthMount+"/login", identity.jwt,
			identity.uid, role, FoundationTokenTTLSeconds*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return platformsecrets.NewHTTPStore(bao.http, bao.origin, token)
	}
	credential := credentials[auditor.Audience()]
	auditToken, until, err := bao.loginKubernetesBatch(ctx, "auth/"+FoundationAuthMount+"/login", credential.jwt,
		credential.uid, auditor, FoundationTokenTTLSeconds*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	audit := platformKubernetesSession{bao: bao, token: auditToken, until: until}
	for range 2 {
		config, err := readBaoAudit(ctx, audit, FoundationKVConfigPath)
		if err != nil || config["cas_required"] != true {
			t.Fatalf("direct foundation CAS audit: %v", err)
		}
	}
	if err := bao.call(ctx, http.MethodPost, FoundationKVConfigPath, auditToken, []byte("{\"cas_required\":true}"), nil); err == nil || !strings.HasSuffix(err.Error(), "HTTP 403") {
		t.Fatal("read-only auditor was not denied a KV configuration write")
	}
	authoritative := platformsecrets.NewHTTPStore(bao.http, bao.origin, auditToken)
	path := filepath.Join(t.TempDir(), "platform-key-jwt")
	writeDatabaseTokenFixture(t, path, credentials[writer.Audience()].jwt)
	put := newPlatformKeyWriter(path, databaseTokenTestPod, databaseTokenTestPodUID, func() (baoClient, error) { return bao, nil })
	ensure := ensurePublicPlatformKey(authoritative.Metadata, put)
	for _, consumer := range FoundationConsumers() {
		for _, key := range consumer.Keys {
			if err := ensure(ctx, key, platformsecrets.ModeBootstrap); err != nil {
				t.Fatal(err)
			}
			if err := ensure(ctx, key, platformsecrets.ModeVerify); err != nil {
				t.Fatal(err)
			}
			if record, err := authoritative.Read(ctx, key); err == nil {
				clear(record.Value)
				t.Fatal("the auditor could read private platform key data")
			}
		}
	}
	limited := store(writer)
	if _, err := limited.Metadata(ctx, platformsecrets.IoriPreconditions); err == nil {
		t.Fatal("the platform key writer could read metadata")
	}
	if _, err := limited.Read(ctx, platformsecrets.KanameJWKSEncryption); err == nil {
		t.Fatal("the platform key writer could read a seed")
	}
	value, err := platformsecrets.Generate(platformsecrets.IoriPreconditions)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(value)
	if err := limited.Create(ctx, platformsecrets.IoriPreconditions, value); err == nil {
		t.Fatal("the platform key writer could recreate an existing key")
	}
	if err := limited.Create(ctx, platformsecrets.IoriD5LeaseSeed, value); err == nil {
		t.Fatal("the platform key writer could create the D5 signing seed")
	}
	consumer := store(kaname)
	for _, key := range []platformsecrets.Key{platformsecrets.KanameJWKSEncryption, platformsecrets.KanameSecondFactorEncryption, platformsecrets.KanameMailCodes} {
		if record, err := consumer.Read(ctx, key); err != nil || record.Version != 1 {
			t.Fatal("the existing Kaname Agent could not read its exact versioned key")
		} else {
			clear(record.Value)
		}
	}
	if _, err := consumer.Read(ctx, platformsecrets.IoriCursors); err == nil {
		t.Fatal("the Kaname Agent could read an Iori key")
	}
	want, err := platformsecrets.EnsureD5LeaseKey(ctx, platformsecrets.NewHTTPStore(bao.http, bao.origin, root), platformsecrets.ModeBootstrap)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := readD5LeasePublic(ctx, authoritative); err != nil || got != want {
		t.Fatal("independent D5 public readback did not confirm the commissioned key")
	}
	if record, err := authoritative.Read(ctx, platformsecrets.IoriD5LeaseSeed); err == nil {
		clear(record.Value)
		t.Fatal("the auditor could read the D5 seed")
	}
	public, _ := platformsecrets.IoriD5LeasePublic.Path()
	if err := bao.call(ctx, http.MethodDelete, platformsecrets.Mount+"/metadata/"+public, root, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := readD5LeasePublic(ctx, authoritative); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatal("an incomplete D5 pair was accepted after losing the public record")
	}
	if _, err := authoritative.Metadata(ctx, platformsecrets.IoriD5LeasePublic); !errors.Is(err, platformsecrets.ErrNotFound) {
		t.Fatal("D5 verification recreated the missing public record")
	}
}
