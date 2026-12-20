// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func TestCNPGKindItemReaderOnlyAcceptsTheEnrolledNodeAndAccount(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	reader := assignmentDatabaseOrderItemReader{Username: cnpgItemReaderUsername, UID: "00000000-0000-4000-8000-0000000000c2",
		KindNode: cnpgKindNode{Name: "test-control-plane", UID: "00000000-0000-4000-8000-0000000000c1"}}
	for _, change := range []string{"", "node", "reader", "namespace", "audience", "user", "ttl", "expired", "bind", "audiences", "extra"} {
		t.Run(change, func(t *testing.T) {
			identity := map[string]any{"namespace": "prt-cnpg", "node": reader.KindNode, "serviceaccount": cnpgKindNode{Name: cnpgItemReaderSA, UID: reader.UID}}
			until := now.Add(600 * time.Second)
			claims := map[string]any{"iss": cnpgItemAudience, "aud": []string{cnpgItemAudience}, "sub": reader.Username, "iat": now.Unix(), "exp": until.Unix(), "kubernetes.io": identity}
			spec := reader.expectedSpec()
			var request any = spec
			switch change {
			case "node":
				identity["node"] = cnpgKindNode{Name: reader.KindNode.Name, UID: reader.UID}
			case "reader":
				identity["serviceaccount"] = reader.KindNode
			case "namespace":
				identity["namespace"] = "prt-iori"
			case "audience":
				claims["aud"] = []string{cnpgItemAudience, "secondary"}
			case "user":
				claims["sub"] = "system:serviceaccount:prt-iori:iori-controller"
			case "ttl":
				claims["iat"] = now.Add(-time.Second).Unix()
			case "expired":
				until = now
			case "bind":
				spec.BoundObjectRef.Kind = "Pod"
				request = spec
			case "audiences":
				request = map[string]any{"audiences": []string{cnpgItemAudience, cnpgItemAudience}, "expirationSeconds": 600, "boundObjectRef": spec.BoundObjectRef}
			case "extra":
				identity["secret"] = map[string]string{"name": "unrelated"}
			}
			raw, _ := json.Marshal(claims)
			token := "synthetic." + base64.RawURLEncoding.EncodeToString(raw) + ".test"
			reply, _ := json.Marshal(map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": request,
				"status": map[string]any{"token": token, "expirationTimestamp": until}})
			got, err := reader.checkedToken(reply, now)
			if change == "" {
				if err != nil || got != token {
					t.Fatalf("rejected exact reader identity: %v", err)
				}
			} else if err == nil || got != "" {
				t.Fatal("accepted an unrelated credential")
			}
		})
	}
}
