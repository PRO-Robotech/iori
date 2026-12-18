// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestNativeInstallationRefreshDuringRevisionRediscovery(t *testing.T) {
	primaryFailure := errors.New("fixture primary LIST failed")
	for _, test := range []struct {
		name       string
		primaryErr error
	}{
		{name: "independent refresh continues while rediscovery waits"},
		{name: "primary listing failure stops dispatch", primaryErr: primaryFailure},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				f.owners, f.enrollment.Owners = f.owners[2:3], f.enrollment.Owners[2:3]
				f.owners[0].targetCount = 1
				f.enrollment.Owners[0].OrdinaryWorkloadComponentID = "worker"
				address := f.enrollment.Address
				template := f.enrollment
				template.Address = fenceproof.Address{AccountID: address.AccountID}
				template.Owners = slices.Clone(f.enrollment.Owners)
				template.Owners[0].Address = template.Address

				var started time.Time
				var observations sync.Mutex
				var workerReports []time.Duration
				template.ActiveRevision = func(_ context.Context, target *ioriv1.ControllerTarget, enrollment Enrollment) error {
					if enrollment.observeReady != nil {
						observed := time.Now()
						enrollment.observeReady(pair{
							Generation: target.GetTarget().GetGeneration(), Revision: target.GetTarget().GetRevision(),
							Digest: target.GetProtectedTargetsDigest(),
						}, observed)
						observations.Lock()
						workerReports = append(workerReports, observed.Sub(started))
						observations.Unlock()
					}
					return nil
				}
				f.enrollment = bindProjectTemplate(template, address)
				f.setTarget(pendingMode, 1, 1)
				f.live.Current.Spec = &ioriv1.ApplicationSpec{SchemaVersion: "1"}
				f.restart()
				f.poll(nil)
				stable := proto.CloneOf(f.live.GetTarget())

				changing := pollTestRow(2, 1)
				changing.Address.AccountId, changing.Address.ProjectId = "other-account", address.ProjectID
				conflict := apierror.Detail(codes.Aborted, "ASSIGNMENT_CONFLICT", "environment assignment base changed", "reread_target", false)
				var replayReads, changingReadsDuringReplay atomic.Int32
				reader := &installationDiscoveryFixture{controller: template.Owners[0].ControllerID, account: template.Address.AccountID}
				reader.listProjects = func(context.Context, *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
					return &ioriv1.ListAssignedProjectsResponse{ProjectIds: []string{address.ProjectID}}, nil
				}
				reader.list = func(ctx context.Context, req *ioriv1.ListTargetsRequest) (*ioriv1.ListTargetsResponse, error) {
					if req.GetPageToken() != "" || req.GetProjectId() != address.ProjectID {
						return nil, errAssignedProjects
					}
					if _, replay := ctx.Deadline(); replay {
						replayReads.Add(1)
						<-ctx.Done()
						return nil, ctx.Err()
					}
					rows := []*ioriv1.ControllerTargetSummary{stable}
					if time.Since(started) >= installationDiscoveryRefresh {
						if test.primaryErr != nil {
							return nil, test.primaryErr
						}
						rows = append(rows, changing)
					}
					return &ioriv1.ListTargetsResponse{Targets: rows}, nil
				}
				reader.get = func(ctx context.Context, environment string) (*ioriv1.ControllerTarget, error) {
					if environment == changing.Address.EnvironmentId {
						// The primary listing can already have started an
						// attempt in the same tick as the restart signal.
						if replayReads.Load() > 0 && time.Since(started) > installationDiscoveryRefresh {
							changingReadsDuringReplay.Add(1)
						}
						return nil, conflict
					}
					return f.GetTarget(ctx, environment)
				}
				controller, err := NewForInstallation(reader, f, f.journal, f.verifier, template)
				if err != nil {
					t.Fatal(err)
				}
				controller.account.workloadFactory = &InstallationWorkloadFactory{}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var readiness []error
				done := make(chan error, 1)
				started = time.Now()
				go func() {
					done <- controller.RunInstallation(ctx, pollTestInterval, func(Event) {}, func(err error) {
						observations.Lock()
						readiness = append(readiness, err)
						observations.Unlock()
					})
				}()

				// The independent worker's second refresh is due after the
				// replacement LIST starts and before its context expires.
				time.Sleep(2*installationStatusRefresh + time.Millisecond)
				synctest.Wait()
				if test.primaryErr != nil {
					cancel()
					if err := <-done; err != nil {
						t.Fatal(err)
					}
					if len(readiness) < 2 || readiness[0] != nil || replayReads.Load() != 0 ||
						!slices.Equal(workerReports, []time.Duration{0, installationStatusRefresh}) {
						t.Fatalf("a failed primary LIST allowed more work: readiness=%v, reports=%v", readiness, workerReports)
					}
					for _, err := range readiness[1:] {
						if !errors.Is(err, test.primaryErr) {
							t.Fatalf("primary LIST failure was replaced by %v", err)
						}
					}
					return
				}
				// Take a snapshot while the scheduler is still running. Wait
				// synchronizes earlier callbacks, not the next deadline callback.
				observations.Lock()
				reports, statuses := slices.Clone(workerReports), slices.Clone(readiness)
				observations.Unlock()
				if replayReads.Load() != 1 || changingReadsDuringReplay.Load() != 0 ||
					!slices.Equal(reports, []time.Duration{0, installationStatusRefresh, 2 * installationStatusRefresh}) ||
					len(statuses) != 1 || statuses[0] != nil {
					t.Fatalf("blocked rediscovery affected independent work or readiness: replay=%d, changing reads=%d, reports=%v, readiness=%v",
						replayReads.Load(), changingReadsDuringReplay.Load(), reports, statuses)
				}
				time.Sleep(2*installationDiscoveryRefresh - time.Since(started) + time.Millisecond)
				synctest.Wait()
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if len(readiness) != 2 || !errors.Is(readiness[1], context.DeadlineExceeded) {
					t.Fatalf("an incomplete rediscovery left readiness affirmed: %v", readiness)
				}
			})
		})
	}
}
