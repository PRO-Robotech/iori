// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package controllertransport

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestCredentialCandidateReaderPinsPrivateAudienceAndIdentity(t *testing.T) {
	const claims = `{"sub":"controller-a","kaname_principal_id":"controller-a","kaname_principal_type":"service_account","kaname_account_id":"account-a","kaname_active_account":"account-a","aud":"private-iori"}`
	original := "header." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".signature"
	var token = original
	source := func(ctx context.Context) (string, error) {
		incoming, _ := metadata.FromIncomingContext(ctx)
		outgoing, _ := metadata.FromOutgoingContext(ctx)
		if len(incoming) != 0 || len(outgoing) != 0 {
			t.Fatal("credential source received caller authorization metadata")
		}
		return token, nil
	}
	reader, err := NewCredentialCandidateReader("controller-a", "account-a", "private-iori", source)
	if err != nil {
		t.Fatal(err)
	}
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", "unrelated-incoming"))
	ctx = metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "unrelated-outgoing"))
	if got, err := reader(ctx); err != nil || got != original {
		t.Fatalf("original private candidate rejected: %v", err)
	}
	for _, changed := range []string{
		strings.Replace(claims, `"aud":"private-iori"`, `"aud":"public-iori"`, 1),
		strings.Replace(claims, `"kaname_active_account":"account-a"`, `"kaname_active_account":"account-b"`, 1),
		strings.Replace(claims, `"sub":"controller-a"`, `"sub":"controller-b"`, 1),
		strings.Replace(claims, `"aud":"private-iori"`, `"aud":"public-iori","aud":"private-iori"`, 1),
	} {
		token = "header." + base64.RawURLEncoding.EncodeToString([]byte(changed)) + ".signature"
		if got, err := reader(ctx); got != "" || status.Code(err) != codes.Unauthenticated {
			t.Fatalf("untrusted candidate was accepted: %v", err)
		}
	}
	if _, err := NewCredentialCandidateReader("controller-a", "account-a", "", source); err == nil {
		t.Fatal("credential reader accepted an unpinned audience")
	}
}
