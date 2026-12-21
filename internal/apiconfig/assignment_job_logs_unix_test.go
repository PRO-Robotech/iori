//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/observationregistry"
)

type jobLogTestStore struct {
	uid      kubeobserve.UID
	data     string
	attempts int
	conflict bool
}

func (s *jobLogTestStore) Read(context.Context) (kubeobserve.ObservationRegistryRecord, error) {
	return kubeobserve.ObservationRegistryRecord{UID: s.uid, JSON: s.data, ResourceVersion: kubeobserve.ResourceVersion(strconv.Itoa(s.attempts + 1))}, nil
}

func (s *jobLogTestStore) CompareAndSwap(_ context.Context, _ kubeobserve.ObservationRegistryRecord, data string) error {
	s.attempts++
	if s.conflict && s.attempts == 1 {
		return kubeobserve.ErrObservationRegistryConflict
	}
	s.data = data
	return nil
}

func TestJobLogCurrentRunRequiresExactActiveRevisionAndPhysicalJob(t *testing.T) {
	f := newInstalledJobMigrationFixture(t)
	q := f.query
	q.Key.InstallationID = "iori-mvp"
	q.Key.Address.AccountID = "acc00000000000000001"
	q.Gate.Scope.InstallationID, q.Gate.Scope.Address = q.Key.InstallationID, q.Key.Address
	identity := kubeobserve.ProfileIdentityQuery{ClusterID: "iori-kind", AccountID: q.Key.Address.AccountID,
		ApplicationID: q.Key.Address.ApplicationID, NamespaceUID: kubeobserve.UID(uuid.NewString()), ServiceAccountUID: kubeobserve.UID(uuid.NewString())}
	runtime := installedNativeJobRuntime{controller: q.Gate.ControllerID, home: "acc00000000000000002"}
	ticket := jobledger.Ticket{Scope: q.Gate.Scope, ControllerID: q.Gate.ControllerID, Pair: q.Gate.Pair, Key: q.Key,
		DefinitionDigest: q.DefinitionDigest, ImageDigest: f.approval.Target.Job.ImageDigest,
		Slot: jobledger.Slot{ClusterID: identity.ClusterID, Namespace: identity.AccountID, NamespaceUID: string(identity.NamespaceUID), Name: jobledger.JobName(q.Key)}}
	entry := jobledger.Entry{Ticket: ticket, State: jobledger.Created, Object: jobledger.Physical{Kind: jobledger.PhysicalRun, UID: uuid.NewString()}}
	if !runtime.currentJobLogRun(q, identity, entry) {
		t.Fatal("exact migration Job rejected")
	}
	for name, change := range map[string]func(*jobledger.Entry){
		"prior run": func(e *jobledger.Entry) {
			e.Ticket.Key.RunKey += ".old"
			e.Ticket.Slot.Name = jobledger.JobName(e.Ticket.Key)
		},
		"other revision":      func(e *jobledger.Entry) { e.Ticket.Pair.Revision++ },
		"other image":         func(e *jobledger.Entry) { e.Ticket.ImageDigest = "other" },
		"other definition":    func(e *jobledger.Entry) { e.Ticket.DefinitionDigest = "other" },
		"recreated namespace": func(e *jobledger.Entry) { e.Ticket.Slot.NamespaceUID = uuid.NewString() },
		"claimed fence":       func(e *jobledger.Entry) { e.FenceClaimed = true },
		"no physical run":     func(e *jobledger.Entry) { e.Object = jobledger.Physical{} },
	} {
		other := entry
		change(&other)
		if runtime.currentJobLogRun(q, identity, other) {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestJobLogOnlyPublishesPersistedAdmissionAndRechecksConflicts(t *testing.T) {
	for _, scenario := range []string{"completed", "failed", "pending", "other owner", "wrong creator", "wrong account", "retained history", "not admitted", "not persisted", "admission unavailable", "lost assignment", "fenced on retry", "retry"} {
		t.Run(scenario, func(t *testing.T) {
			addr := metadataDispatchScope("acc00000000000000001").Address
			key := jobledger.Key{InstallationID: "iori-mvp", Address: addr, ComponentID: "migrate", RunKey: "migration.1"}
			identity := kubeobserve.ProfileIdentityQuery{ClusterID: "iori-kind", AccountID: addr.AccountID, ApplicationID: addr.ApplicationID,
				NamespaceUID: kubeobserve.UID(uuid.NewString()), ServiceAccountUID: kubeobserve.UID(uuid.NewString())}
			ticket := jobledger.Ticket{Key: key, Scope: jobledger.Scope{InstallationID: key.InstallationID, Address: addr, OwnerID: "native-jobs", TargetID: "native-jobs"},
				Slot: jobledger.Slot{ClusterID: identity.ClusterID, Namespace: addr.AccountID, NamespaceUID: string(identity.NamespaceUID), Name: jobledger.JobName(key)},
				Pair: jobledger.Pair{Generation: 1, Revision: 3, TargetsDigest: "sha256:" + strings.Repeat("f", 64)}}
			s := jobLogSource{identity: identity, ticket: ticket, jobUID: uuid.NewString(), creatorUID: uuid.NewString()}
			owner := kubeobserve.OwnerReference{APIVersion: "batch/v1", Kind: "Job", Name: ticket.Slot.Name, UID: kubeobserve.UID(s.jobUID), Controller: true}
			pod := kubeobserve.Pod{Namespace: addr.AccountID, ServiceAccountName: addr.ApplicationID, Name: owner.Name + "-abc12", UID: kubeobserve.UID(uuid.NewString()),
				OwnerReferences: []kubeobserve.OwnerReference{owner}, Phase: kubeobserve.PodSucceeded}
			attempt := jobledger.PodAttemptCandidate{PodUID: string(pod.UID), PodName: pod.Name, AdmissionUID: uuid.NewString(), CreatorName: kubeobserve.NativeJobPodCreator, CreatorUID: s.creatorUID, ShapeDigest: "sha256:" + strings.Repeat("a", 64)}
			finished := time.Now().Add(-time.Second)
			pod.ContainerStatuses = []kubeobserve.ContainerStatus{{Name: "app", State: kubeobserve.ContainerTerminated,
				Termination: &kubeobserve.ContainerTermination{FinishedAt: &finished}}}
			switch scenario {
			case "failed":
				pod.Phase = kubeobserve.PodFailed
			case "pending":
				pod.Phase = kubeobserve.PodPending
			case "retained history":
				finished = finished.Add(-observationregistry.WorkloadProofLifetime)
			case "other owner":
				pod.OwnerReferences[0].UID = kubeobserve.UID(uuid.NewString())
			case "wrong account":
				pod.ServiceAccountName = "other"
			case "wrong creator":
				attempt.CreatorUID = uuid.NewString()
			}
			reads, confirmed := 0, 0
			s.admission = func(_ context.Context, got jobledger.Ticket, uid, name, podUID string) (*jobledger.PodAttemptCandidate, error) {
				if got != ticket || uid != s.jobUID || name != pod.Name || podUID != string(pod.UID) {
					t.Fatal("unexpected admission selector")
				}
				reads++
				if scenario == "admission unavailable" {
					return nil, jobledger.ErrUnavailable
				}
				if scenario == "not admitted" || scenario == "fenced on retry" && reads == 3 {
					return nil, nil
				}
				return &attempt, nil
			}
			s.persisted = func(_ context.Context, q kubeobserve.PodProvenanceQuery) (time.Time, error) {
				if q.Name != pod.Name || q.UID != pod.UID || q.ServiceAccountName != addr.ApplicationID || q.ServiceAccountUID != identity.ServiceAccountUID ||
					q.Owner != owner || q.FinalCreateDigest != attempt.ShapeDigest {
					t.Fatal("inexact Pod provenance query")
				}
				if scenario == "not persisted" {
					return time.Time{}, kubeobserve.ErrPodProvenanceMismatch
				}
				return time.Now().Add(-time.Minute), nil
			}
			data, err := observationregistry.New().Encode()
			if err != nil {
				t.Fatal(err)
			}
			store := &jobLogTestStore{uid: kubeobserve.UID(uuid.NewString()), data: string(data), conflict: scenario == "retry" || scenario == "fenced on retry"}
			err = s.publish(t.Context(), store, []kubeobserve.Pod{pod}, func(context.Context) error {
				confirmed++
				if scenario == "lost assignment" {
					return jobledger.ErrStale
				}
				return nil
			})
			if scenario == "retained history" && reads != 0 {
				t.Fatal("a retained terminal Job kept renewing its slot")
			}
			wantRead, wantCAS := 0, 0
			var wantErr error
			switch scenario {
			case "completed", "failed", "pending":
				wantRead, wantCAS = 1, 1
			case "retry":
				wantRead, wantCAS = 2, 2
			case "fenced on retry":
				wantRead, wantCAS, wantErr = 2, 1, jobledger.ErrStale
			case "lost assignment":
				wantRead, wantErr = 1, jobledger.ErrStale
			case "admission unavailable":
				wantErr = jobledger.ErrUnavailable
			}
			if !errors.Is(err, wantErr) || store.attempts != wantCAS || confirmed != wantRead {
				t.Fatalf("err=%v confirms=%d CAS=%d", err, confirmed, store.attempts)
			}
			r, err := observationregistry.Decode([]byte(store.data))
			if err != nil {
				t.Fatal(err)
			}
			routes := r.WorkloadRoutes(time.Now())
			if wantCAS == 0 || wantErr != nil {
				if len(routes) != 0 {
					t.Fatal("unconfirmed Pod exposed")
				}
				return
			}
			route := routes[string(pod.UID)]
			if len(routes) != 1 || route.EnvironmentID != addr.EnvironmentID || route.AccountID != addr.AccountID || route.ApplicationID != addr.ApplicationID {
				t.Fatal("absent or wrong Pod destination")
			}
		})
	}
}

func TestJobLogTerminalWindowCoversVectorReplayWithoutRetainingHistory(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	pod := kubeobserve.Pod{Phase: kubeobserve.PodSucceeded, ContainerStatuses: []kubeobserve.ContainerStatus{
		{Name: "app", State: kubeobserve.ContainerTerminated, Termination: new(kubeobserve.ContainerTermination)},
	}}
	if jobLogWindowOpen(pod, now) {
		t.Fatal("renewed without a completion time")
	}
	for age, want := range map[time.Duration]bool{
		-time.Second: false, 0: true, 90 * time.Second: true,
		observationregistry.WorkloadProofLifetime - time.Millisecond: true,
		observationregistry.WorkloadProofLifetime:                    false, 24 * time.Hour: false,
	} {
		finished := now.Add(-age)
		pod.ContainerStatuses[0].Termination.FinishedAt = &finished
		if jobLogWindowOpen(pod, now) != want {
			t.Errorf("age %s, want %t", age, want)
		}
	}
}
