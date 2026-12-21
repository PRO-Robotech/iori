// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"testing"
)

func TestJobInstallationProxyBinding(t *testing.T) {
	const creator = "20000000-0000-4000-8000-000000000001"
	source := &jobInstallationAPI{creator: creator, observe: func(context.Context, []byte) ([]byte, error) { return nil, nil }}
	pin := sha256.Sum256([]byte("proxy"))
	for _, deliveryFirst := range []bool{true, false} {
		ctx := WithProxyAPIs(t.Context())
		if err := ValidateProxyAPIs(ctx); err != nil {
			t.Fatal(err)
		}
		register := func(api *jobInstallationAPI) *proxyJobFacts {
			h, err := bindProxyJobFacts(ctx, creator, pin, api)
			if err != nil {
				t.Fatal(err)
			}
			return h
		}
		var delivery *proxyJobFacts
		if deliveryFirst {
			delivery = register(nil)
			if ValidateProxyAPIs(ctx) == nil || delivery.reader() != nil {
				t.Fatal("incomplete installation exposed Job admission")
			}
			register(source)
		} else {
			register(source)
			delivery = register(nil)
		}
		if err := ValidateProxyAPIs(ctx); err != nil || delivery.reader() != source || register(nil).reader() != source {
			t.Fatalf("assembly %v", err)
		}
		if _, err := bindProxyJobFacts(ctx, creator, pin, source); err == nil {
			t.Fatal("duplicate publisher")
		}
		if _, err := bindProxyJobFacts(ctx, "20000000-0000-4000-8000-000000000002", pin, nil); err == nil {
			t.Fatal("cross-creator")
		}
		if _, err := bindProxyJobFacts(ctx, creator, sha256.Sum256([]byte("other")), nil); err == nil {
			t.Fatal("cross-server")
		}
		other, err := bindProxyJobFacts(WithProxyAPIs(t.Context()), creator, pin, nil)
		if err != nil || other.reader() != nil || delivery.reader() != source {
			t.Fatal("cross-instance binding")
		}
	}
}
