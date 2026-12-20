// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobadmission

import (
	"context"
	"testing"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

func TestNativeJobAdmissionUsesOnlyTheReservedScope(t *testing.T) {
	const account = "acc0123456789abcdefg"
	const uid = "954ef1be-be92-43bf-b3e8-01d3c198ac26"
	name := testTicket().Slot.Name
	writer := Identity{Username: "system:serviceaccount:prt-iori:iori-controller", UID: "7d4f1393-8baf-4609-8f1e-11ce17ff8266"}
	jobController := Identity{Username: kubeobserve.NativeJobPodCreator, UID: "babacbf3-2f91-4202-be67-48a5ea00a307"}
	var retained bool
	calls := 0
	handler, err := NewInstalledJobAdmission(InstalledJobAdmissionConfig{Writer: writer, StatusWriter: jobController,
		Resolve: func(_ context.Context, slot jobledger.Slot) (Config, error) {
			calls++
			if slot != (jobledger.Slot{ClusterID: "iori-kind", Namespace: account, NamespaceUID: uid, Name: name}) {
				t.Fatalf("resolved a foreign physical slot: %+v", slot)
			}
			return Config{}, jobledger.ErrUnavailable
		},
		RetainNamespace: func(_ context.Context, namespace, namespaceUID string) (bool, error) {
			return retained && namespace == account && namespaceUID == uid, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	job := nativeJob(false)
	objectAt(job, "metadata")["namespace"] = account
	objectAt(job, "metadata", "annotations")[kubeobserve.JobNamespaceUIDAnnotation] = uid
	request := jobRequest("CREATE", "", jobController, job, nil)
	request["namespace"] = account
	checkReview(t, handler, request, false, 403)
	request["userInfo"], request["dryRun"] = writer, true
	checkReview(t, handler, request, false, 403)
	request["dryRun"] = false
	checkReview(t, handler, request, false, 503)
	request["name"] = "unreserved"
	objectAt(job, "metadata")["name"] = "unreserved"
	checkReview(t, handler, request, false, 403)
	request["userInfo"] = jobController
	checkReview(t, handler, request, true, 0)
	if calls != 1 {
		t.Fatalf("admission resolved %d reservations, want one", calls)
	}
	namespace := nativeNamespace(account)
	objectAt(namespace, "metadata")["uid"] = uid
	deletion := namespaceRequest(account, "DELETE", "", nil, namespace)
	checkReview(t, handler, deletion, true, 0)
	retained = true
	checkReview(t, handler, deletion, false, 403)
}
