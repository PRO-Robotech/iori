// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestNativeWorkloadProjectionUsesCurrentAssignmentEnrollmentAndKubernetes(t *testing.T) {
	const cluster = "kind-iori"
	const audience = "urn:iori:workload"
	address := store.Address{AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	application := address
	application.EnvironmentID = ""
	pin := service.VaultWorkloadInstallation{
		ControllerSubjectID: "sva00000000000000002", ControllerHomeAccountID: "acc00000000000000002", TargetID: "assigned-workloads",
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	candidate := service.VaultWorkloadCandidate{Address: address, Generation: 7, Revision: 15, TargetsDigest: digest}
	kube := workloadfence.WorkloadIdentity{ClusterID: cluster, NamespaceUID: "68f4a635-5506-4d6f-84d9-7d0f290638f4",
		ServiceAccountUID: "404baf6e-f2dc-4da7-afaf-762059235fab", DeploymentUID: "dc82d9d7-7284-4e25-8888-14193a610339"}
	now := time.Now().UTC().Truncate(time.Second)
	row := store.WorkloadEnrollment{Address: application, ClusterID: cluster, Audience: audience,
		ServiceAccountID: "sva00000000000000001", ClientID: "soc00000000000000001", ExpiresAt: now.Add(time.Hour), NativeSourceVersion: now}
	identity := vaultgrant.RuntimeBindingIdentity{AccountID: address.AccountID, ProjectID: address.ProjectID,
		ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID, ClusterID: cluster, ComponentID: "app",
		NamespaceUID: kube.NamespaceUID, ServiceAccountUID: kube.ServiceAccountUID, ProfileID: "profile", ProfileDigest: digest,
		SubjectID: "service_account:" + row.ServiceAccountID, ClientID: row.ClientID}

	for _, tc := range []struct {
		name      string
		change    func(*store.WorkloadEnrollment, *workloadfence.WorkloadIdentity)
		denied    bool
		absent    bool
		exact     bool
		pageCount int
		err       error
		readErr   error
	}{
		{name: "current", exact: true, pageCount: 1},
		{name: "enrollment absent", absent: true},
		{name: "expired key", change: func(row *store.WorkloadEnrollment, _ *workloadfence.WorkloadIdentity) {
			row.ExpiresAt = now.Add(-time.Second)
		}},
		{name: "rotated key", pageCount: 1, readErr: vaultkv.ErrUnavailable, change: func(row *store.WorkloadEnrollment, _ *workloadfence.WorkloadIdentity) {
			row.ClientID = "soc00000000000000003"
		}},
		{name: "recreated service account", pageCount: 1, readErr: vaultkv.ErrUnavailable, change: func(_ *store.WorkloadEnrollment, kube *workloadfence.WorkloadIdentity) {
			kube.ServiceAccountUID = "2739ad9f-9393-4cc7-99b8-ffc01e9c964a"
		}},
		{name: "renamed cluster result", err: vaultkv.ErrUnavailable, change: func(_ *store.WorkloadEnrollment, kube *workloadfence.WorkloadIdentity) {
			kube.ClusterID = "wrong-cluster"
		}},
		{name: "missing live UID", err: vaultkv.ErrUnavailable, change: func(_ *store.WorkloadEnrollment, kube *workloadfence.WorkloadIdentity) {
			kube.ServiceAccountUID = ""
		}},
		{name: "current IAM denies", denied: true, err: vaultkv.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected, observed := row, kube
			if tc.change != nil {
				tc.change(&selected, &observed)
			}
			resolver := nativeWorkloadProjection{
				installationID: "iori", cluster: cluster, audience: audience,
				config: NativeWorkloadProjectionConfig{Installation: pin, CallerURI: "spiffe://iori.test/acl-controller",
					ComponentID: "app", ProfileID: "profile", ProfileDigest: digest,
					Fence: nativeFenceReader(func(_ context.Context, q effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
						if q.InstallationID != "iori" || q.Target != (store.FenceTarget{Kind: "workloads", TargetID: pin.TargetID}) ||
							q.Scope.Address != address || q.Scope.AssignmentGeneration != candidate.Generation ||
							q.Scope.SpecRevision != candidate.Revision || q.Scope.ProtectedTargetsDigest != candidate.TargetsDigest {
							t.Errorf("wrong fence query: %+v", q)
						}
						return effectreadback.WorkloadFenceObservation{WorkloadIdentity: observed}, nil
					})},
				assignments: nativeAssignmentFixture{t: t, pin: pin, candidate: candidate},
				enrollments: nativeEnrollmentReader(func(_ context.Context, got store.Address, scope string) (*store.WorkloadEnrollment, error) {
					if got != application || scope != cluster {
						t.Errorf("wrong enrollment lookup: %+v %q", got, scope)
					}
					if tc.absent {
						return nil, nil
					}
					return &selected, nil
				}),
				subjects: nativeSubjectChecker(func(_ context.Context, subject, object, action string) (bool, error) {
					if subject != "service_account:"+pin.ControllerSubjectID || object != "iori_environment:"+address.EnvironmentID ||
						action != "v_readcontrollertarget" {
						t.Errorf("wrong IAM decision scope: %q %q %q", subject, object, action)
					}
					return !tc.denied, nil
				}),
			}
			routes, err := resolver.routes()
			if err != nil {
				t.Fatal(err)
			}
			page, err := routes.List(t.Context(), "")
			if err != nil || len(page.Candidates) != tc.pageCount || (len(page.UnavailableApplications) != 0) != (tc.err != nil) {
				t.Fatalf("list = %+v, %v", page, err)
			}
			if tc.pageCount != 0 && (page.Candidates[0].DeploymentUID != observed.DeploymentUID ||
				page.Candidates[0].Identity.ServiceAccountUID != observed.ServiceAccountUID || page.Candidates[0].Identity.ClientID != selected.ClientID) {
				t.Fatal("catalog did not return independently resolved coordinates")
			}
			scope := vaultgrant.NativeWorkloadApplication{AccountID: application.AccountID, ProjectID: application.ProjectID, ApplicationID: application.ApplicationID}
			scopedPage, err := routes.ListApplication(t.Context(), scope)
			if err != nil || len(scopedPage.Candidates) != tc.pageCount || scopedPage.NextProjectID != "" ||
				(len(scopedPage.UnavailableApplications) != 0) != (tc.err != nil) {
				t.Fatalf("scoped list = %+v, %v", scopedPage, err)
			}
			if len(scopedPage.UnavailableApplications) != 0 && scopedPage.UnavailableApplications[0] != scope {
				t.Fatalf("wrong unavailable application: %+v", scopedPage.UnavailableApplications)
			}
			target, err := routes.Read(t.Context(), identity)
			wantReadErr := tc.readErr
			if wantReadErr == nil {
				wantReadErr = tc.err
			}
			if (target != nil) != tc.exact || !errors.Is(err, wantReadErr) {
				t.Fatalf("read = %v, %v", target != nil, err)
			}
		})
	}
}

func TestScopedNativeWorkloadListRejectsSubstitutedOrIncompletePages(t *testing.T) {
	scope := vaultgrant.NativeWorkloadApplication{AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001",
		ApplicationID: "iap-00000000000000001"}
	address, _ := nativeWorkloadApplicationAddress(scope)
	address.EnvironmentID = "ien-00000000000000001"
	candidate := service.VaultWorkloadCandidate{Address: address, Generation: 7, Revision: 15, TargetsDigest: "sha256:" + strings.Repeat("a", 64)}
	for _, name := range []string{"other account", "other application", "unexpected cursor", "duplicate environment"} {
		t.Run(name, func(t *testing.T) {
			page := service.VaultWorkloadCandidatePage{Candidates: []service.VaultWorkloadCandidate{candidate}}
			switch name {
			case "other account":
				page.Candidates[0].Address.AccountID = "acc00000000000000002"
			case "other application":
				page.Candidates[0].Address.ApplicationID = "iap-00000000000000002"
			case "unexpected cursor":
				page.NextProjectID = scope.ProjectID
			case "duplicate environment":
				page.Candidates = append(page.Candidates, candidate)
			}
			resolver := nativeWorkloadProjection{
				assignments: scopedNativeAssignmentFixture{page: page},
				enrollments: nativeEnrollmentReader(func(context.Context, store.Address, string) (*store.WorkloadEnrollment, error) {
					t.Error("cross-scope or incomplete page reached enrollment authority")
					return nil, vaultkv.ErrUnavailable
				}),
			}
			got, err := resolver.listApplication(t.Context(), scope)
			if !errors.Is(err, vaultkv.ErrUnavailable) || len(got.Candidates) != 0 || len(got.UnavailableApplications) != 0 || got.NextProjectID != "" {
				t.Fatalf("invalid scoped page = %+v, %v", got, err)
			}
		})
	}
}

func TestNativeWorkloadProjectionJoinsCurrentIAMAndFence(t *testing.T) {
	failed := errors.New("backend unavailable")
	for _, tc := range []struct {
		name                        string
		iamErr, fenceErr, wantErr   error
		iamDenied, badFence, cancel bool
		expireBefore, expireDuring  bool
		wantCandidate               bool
	}{
		{name: "both checks succeed", wantCandidate: true},
		{name: "IAM denies", iamDenied: true, wantErr: vaultkv.ErrUnavailable},
		{name: "IAM unavailable", iamErr: failed, wantErr: vaultkv.ErrUnavailable},
		{name: "Effect unavailable", fenceErr: failed, wantErr: vaultkv.ErrUnavailable},
		{name: "Effect returns invalid identity", badFence: true, wantErr: vaultkv.ErrUnavailable},
		{name: "caller cancels", cancel: true, wantErr: vaultkv.ErrUnavailable},
		{name: "enrollment expired before checks", expireBefore: true},
		{name: "enrollment expires while checks run", expireDuring: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const cluster, audience = "kind-iori", "urn:iori:workload"
				address := store.Address{AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001",
					ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
				application := address
				application.EnvironmentID = ""
				digest := "sha256:" + strings.Repeat("a", 64)
				candidate := service.VaultWorkloadCandidate{Address: address, Generation: 7, Revision: 15, TargetsDigest: digest}
				now := time.Now().Truncate(time.Microsecond)
				selection := store.WorkloadEnrollment{Address: application, ClusterID: cluster, Audience: audience,
					ServiceAccountID: "sva00000000000000001", ClientID: "soc00000000000000001",
					NativeSourceVersion: now, ExpiresAt: now.Add(time.Second)}
				if tc.expireBefore {
					selection.ExpiresAt = now
				}
				identity := workloadfence.WorkloadIdentity{ClusterID: cluster, NamespaceUID: "68f4a635-5506-4d6f-84d9-7d0f290638f4",
					ServiceAccountUID: "404baf6e-f2dc-4da7-afaf-762059235fab", DeploymentUID: "dc82d9d7-7284-4e25-8888-14193a610339"}
				if tc.badFence {
					identity.DeploymentUID = ""
				}

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				enrollmentStarted, releaseEnrollment := make(chan struct{}), make(chan struct{})
				iamStarted, releaseIAM := make(chan struct{}), make(chan struct{})
				fenceStarted, releaseFence := make(chan struct{}), make(chan struct{})
				iamDone, fenceDone := make(chan error, 1), make(chan error, 1)
				wait := func(ctx context.Context, started, release chan struct{}) {
					close(started)
					select {
					case <-release:
					case <-ctx.Done():
					}
				}
				resolver := nativeWorkloadProjection{
					installationID: "iori", cluster: cluster, audience: audience,
					config: NativeWorkloadProjectionConfig{
						Installation: service.VaultWorkloadInstallation{ControllerSubjectID: "sva00000000000000002",
							ControllerHomeAccountID: "acc00000000000000002", TargetID: "assigned-workloads"},
						ComponentID: "app", ProfileID: "profile", ProfileDigest: digest,
						Fence: nativeFenceReader(func(ctx context.Context, _ effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
							wait(ctx, fenceStarted, releaseFence)
							fenceDone <- ctx.Err()
							return effectreadback.WorkloadFenceObservation{WorkloadIdentity: identity}, tc.fenceErr
						}),
					},
					enrollments: nativeEnrollmentReader(func(ctx context.Context, _ store.Address, _ string) (*store.WorkloadEnrollment, error) {
						wait(ctx, enrollmentStarted, releaseEnrollment)
						return &selection, nil
					}),
					subjects: nativeSubjectChecker(func(ctx context.Context, _, _, _ string) (bool, error) {
						wait(ctx, iamStarted, releaseIAM)
						iamDone <- ctx.Err()
						return !tc.iamDenied, tc.iamErr
					}),
				}
				type result struct {
					candidate *vaultgrant.NativeWorkloadCandidate
					err       error
				}
				results := make(chan result, 1)
				go func() {
					got, err := resolver.observe(ctx, candidate)
					results <- result{got, err}
				}()
				signaled := func(ch <-chan struct{}) bool {
					select {
					case <-ch:
						return true
					default:
						return false
					}
				}
				synctest.Wait()
				if !signaled(enrollmentStarted) || signaled(iamStarted) || signaled(fenceStarted) {
					t.Fatal("a live check started before enrollment returned")
				}
				close(releaseEnrollment)
				synctest.Wait()
				if signaled(iamStarted) != !tc.expireBefore || signaled(fenceStarted) != !tc.expireBefore {
					t.Fatal("both live checks must start together after a current enrollment")
				}

				switch {
				case tc.expireBefore:
				case tc.cancel:
					cancel()
				case tc.fenceErr != nil || tc.badFence:
					close(releaseFence)
				default:
					close(releaseIAM)
					if !tc.iamDenied && tc.iamErr == nil {
						synctest.Wait()
						if len(results) != 0 {
							t.Fatal("projection returned before the fence check completed")
						}
						if tc.expireDuring {
							time.Sleep(time.Until(selection.ExpiresAt))
						}
						close(releaseFence)
					}
				}
				synctest.Wait()
				select {
				case got := <-results:
					if (got.candidate != nil) != tc.wantCandidate || !errors.Is(got.err, tc.wantErr) {
						t.Fatalf("projection = %+v, %v", got.candidate, got.err)
					}
				default:
					t.Fatal("projection did not finish after the required checks resolved")
				}
				if !tc.expireBefore {
					if iamCanceled := <-iamDone; (iamCanceled != nil) != (tc.cancel || tc.fenceErr != nil || tc.badFence) {
						t.Errorf("IAM cancellation = %v", iamCanceled)
					}
					if fenceCanceled := <-fenceDone; (fenceCanceled != nil) != (tc.cancel || tc.iamDenied || tc.iamErr != nil) {
						t.Errorf("Effect cancellation = %v", fenceCanceled)
					}
				}
			})
		})
	}
}

type nativeAssignmentFixture struct {
	t         *testing.T
	pin       service.VaultWorkloadInstallation
	candidate service.VaultWorkloadCandidate
}

func (f nativeAssignmentFixture) ListApplicationVaultWorkloadCandidates(_ context.Context, pin service.VaultWorkloadInstallation, address store.Address) (service.VaultWorkloadCandidatePage, error) {
	application := f.candidate.Address
	application.EnvironmentID = ""
	if pin != f.pin || address != application {
		f.t.Fatalf("wrong application scope: %+v %+v", pin, address)
	}
	return service.VaultWorkloadCandidatePage{Candidates: []service.VaultWorkloadCandidate{f.candidate}}, nil
}

type scopedNativeAssignmentFixture struct {
	vaultWorkloadAssignmentReader
	page service.VaultWorkloadCandidatePage
}

func (f scopedNativeAssignmentFixture) ListApplicationVaultWorkloadCandidates(context.Context, service.VaultWorkloadInstallation, store.Address) (service.VaultWorkloadCandidatePage, error) {
	return f.page, nil
}

func (f nativeAssignmentFixture) ListVaultWorkloadCandidates(_ context.Context, pin service.VaultWorkloadInstallation, after string) (service.VaultWorkloadCandidatePage, error) {
	if pin != f.pin || after != "" {
		f.t.Fatalf("wrong list scope: %+v %q", pin, after)
	}
	return service.VaultWorkloadCandidatePage{Candidates: []service.VaultWorkloadCandidate{f.candidate}}, nil
}

func (f nativeAssignmentFixture) ReadInstallationVaultWorkloadTarget(_ context.Context, pin service.VaultWorkloadInstallation,
	address store.Address, component string,
) (*ioriv1.ControllerTarget, error) {
	if pin != f.pin || address != f.candidate.Address || component != "app" {
		f.t.Fatalf("wrong assignment scope: %+v %+v %q", pin, address, component)
	}
	return &ioriv1.ControllerTarget{
		Target: &ioriv1.ControllerTargetSummary{Address: &ioriv1.EnvironmentAddress{AccountId: address.AccountID,
			ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID},
			Mode: "active", Generation: f.candidate.Generation, Revision: &f.candidate.Revision},
		PlanState: "usable", Current: &ioriv1.SpecSnapshot{Revision: f.candidate.Revision},
		ProtectedTargets:       []*ioriv1.FenceTarget{{Kind: "workloads", TargetId: pin.TargetID}},
		ProtectedTargetsDigest: f.candidate.TargetsDigest,
	}, nil
}

type nativeFenceReader func(context.Context, effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error)

func (f nativeFenceReader) ReadWorkloadFence(ctx context.Context, query effectreadback.WorkloadFenceQuery) (effectreadback.WorkloadFenceObservation, error) {
	return f(ctx, query)
}

type nativeEnrollmentReader func(context.Context, store.Address, string) (*store.WorkloadEnrollment, error)

func (f nativeEnrollmentReader) ReadWorkloadEnrollment(ctx context.Context, address store.Address, cluster string) (*store.WorkloadEnrollment, error) {
	return f(ctx, address, cluster)
}

type nativeSubjectChecker func(context.Context, string, string, string) (bool, error)

func (f nativeSubjectChecker) CheckSubject(ctx context.Context, subject, object, action string) (bool, error) {
	return f(ctx, subject, object, action)
}
