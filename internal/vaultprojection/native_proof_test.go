// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	nativeProofHuman    = "user:usr0123456789abcdefg"
	nativeProofWorkload = "service_account:sva0123456789abcdefg"
	nativeProofClient   = "soc0123456789abcdefg"
	nativeProofOtherSOC = "soc1123456789abcdefg"
)

func TestProofCheckBounds(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*ProofCheck)
		valid  bool
	}{
		{name: "human", valid: true},
		{name: "human create", valid: true, change: func(q *ProofCheck) { q.Required[0].Capability = "create" }},
		{name: "zero request", change: func(q *ProofCheck) { *q = ProofCheck{} }},
		{name: "zero revision", change: func(q *ProofCheck) { q.Before.Number = 0 }},
		{name: "noncanonical digest", change: func(q *ProofCheck) { q.Before.Digest = strings.ToUpper(q.Before.Digest) }},
		{name: "legacy subject", change: func(q *ProofCheck) { q.Key.SubjectID = "user:usr-123" }},
		{name: "human with SOC", change: func(q *ProofCheck) { q.ClientID = nativeProofClient }},
		{name: "workload without SOC", change: func(q *ProofCheck) { q.Key.SubjectID = nativeProofWorkload }},
		{name: "workload with SOC and no bindings", valid: true, change: func(q *ProofCheck) {
			q.Key.SubjectID, q.ClientID, q.Required = nativeProofWorkload, nativeProofClient, nil
		}},
		{name: "workload create", change: func(q *ProofCheck) {
			q.Key.SubjectID, q.ClientID, q.Required[0].Capability = nativeProofWorkload, nativeProofClient, "create"
		}},
		{name: "wildcard path", change: func(q *ProofCheck) { q.Required[0].Path += "/*" }},
		{name: "zero rule", change: func(q *ProofCheck) { q.Required[0] = vaultgrant.ACLProfile{} }},
		{name: "empty segment", change: func(q *ProofCheck) { q.Required[0].Path += "/" }},
		{name: "max rules", valid: true, change: func(q *ProofCheck) {
			q.Required = slices.Repeat(q.Required, maxWorkloadPolicyBindings)
		}},
		{name: "too many rules", change: func(q *ProofCheck) {
			q.Required = slices.Repeat(q.Required, maxWorkloadPolicyBindings+1)
		}},
		{name: "max size path", valid: true, change: func(q *ProofCheck) {
			q.Required[0].Path = "a" + strings.Repeat("/"+strings.Repeat("a", 128), 15) + "/" + strings.Repeat("a", 111)
		}},
		{name: "oversized path", change: func(q *ProofCheck) {
			q.Required[0].Path = "aa" + strings.Repeat("/"+strings.Repeat("a", 128), 15) + "/" + strings.Repeat("a", 111)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, q, _ := nativeProofFixture(t, false)
			if tt.change != nil {
				tt.change(&q)
			}
			if q.Valid() != tt.valid {
				t.Fatalf("Valid() = %t, want %t", q.Valid(), tt.valid)
			}
		})
	}
}

func TestCheckNativeProof(t *testing.T) {
	for _, tt := range []struct {
		name           string
		workload       bool
		mutate         func(*Config, *ProofCheck, *nativeProofTestReader)
		want           ProofVerdict
		wantReads      []string
		wantErr        bool
		expiredContext bool
	}{
		{name: "human", want: ProofMatched, wantReads: []string{"human", "policy"}},
		{name: "workload", workload: true, want: ProofMatched, wantReads: []string{"workload", "policy"}},
		{name: "workload without bindings", workload: true, want: ProofMatched, wantReads: []string{"workload", "policy"},
			mutate: func(_ *Config, q *ProofCheck, _ *nativeProofTestReader) { q.Required = nil }},
		{name: "missing exact capability", want: ProofMissingCapability, wantReads: []string{"human", "policy"},
			mutate: func(_ *Config, q *ProofCheck, _ *nativeProofTestReader) { q.Required[0].Capability = "create" }},
		{name: "digest drift before capability", want: ProofNotReady, wantReads: []string{"human", "policy"},
			mutate: func(_ *Config, q *ProofCheck, _ *nativeProofTestReader) {
				q.Before.Digest = journalTestDigest("a")
				q.Required[0].Capability = "create"
			}},
		{name: "substituted policy", want: ProofNotReady, wantReads: []string{"workload", "policy"}, workload: true,
			mutate: func(_ *Config, _ *ProofCheck, n *nativeProofTestReader) {
				n.policy.Name = workloadPolicyName(nativeProofOtherSOC)
			}},
		{name: "policy without CAS", want: ProofNotReady, wantReads: []string{"human", "policy"},
			mutate: func(_ *Config, _ *ProofCheck, n *nativeProofTestReader) { n.policy.CASRequired = false }},
		{name: "substituted SOC", wantErr: true, workload: true,
			mutate: func(_ *Config, q *ProofCheck, _ *nativeProofTestReader) { q.ClientID = nativeProofOtherSOC }},
		{name: "substituted installation", wantErr: true,
			mutate: func(_ *Config, q *ProofCheck, _ *nativeProofTestReader) {
				q.Key.InstallationID = "another-installation"
			}},
		{name: "substituted profile", wantErr: true,
			mutate: func(_ *Config, q *ProofCheck, _ *nativeProofTestReader) { q.Key.ProfileDigest = journalTestDigest("b") }},
		{name: "substituted mount", wantErr: true,
			mutate: func(c *Config, _ *ProofCheck, _ *nativeProofTestReader) { c.Endpoint.KVMount = "alternate" }},
		{name: "unknown database mount", wantErr: true,
			mutate: func(_ *Config, q *ProofCheck, _ *nativeProofTestReader) {
				q.Required[0].Path = "alternate/data/store/reader"
			}},
		{name: "installed database path missing", want: ProofMissingCapability, wantReads: []string{"human", "policy"},
			mutate: func(c *Config, q *ProofCheck, _ *nativeProofTestReader) {
				c.DatabaseMounts = []string{"database"}
				q.Required[0].Path = "database/data/store/reader"
			}},
		{name: "workload subkeys", wantErr: true, workload: true,
			mutate: func(_ *Config, q *ProofCheck, _ *nativeProofTestReader) {
				q.Required[0].Path = strings.Replace(q.Required[0].Path, "/data/", "/subkeys/", 1)
			}},
		{name: "human disabled", wantErr: true,
			mutate: func(c *Config, _ *ProofCheck, _ *nativeProofTestReader) { c.HumanPolicies = false }},
		{name: "zero revision", wantErr: true,
			mutate: func(_ *Config, q *ProofCheck, _ *nativeProofTestReader) { q.Before = Revision{} }},
		{name: "expired", wantErr: true, expiredContext: true},
		{name: "identity drift", wantErr: true, wantReads: []string{"human"},
			mutate: func(_ *Config, _ *ProofCheck, n *nativeProofTestReader) { n.identityErr = errVaultMetadataDrift }},
		{name: "policy read failure", wantErr: true, wantReads: []string{"human", "policy"},
			mutate: func(_ *Config, _ *ProofCheck, n *nativeProofTestReader) { n.policyErr = errVaultMetadataIO }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config, q, native := nativeProofFixture(t, tt.workload)
			if tt.mutate != nil {
				tt.mutate(&config, &q, native)
			}
			ctx := t.Context()
			if tt.expiredContext {
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
			}
			got, err := CheckNativeProof(ctx, config, native, q)
			if got != tt.want || (err != nil) != tt.wantErr || !slices.Equal(native.reads, tt.wantReads) {
				t.Fatalf("verdict = %q, error = %v, reads = %q, want %q, error %t, reads %q", got, err, native.reads, tt.want, tt.wantErr, tt.wantReads)
			}
		})
	}
	config, q, native := nativeProofFixture(t, false)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	native.afterRead = cancel
	if got, err := CheckNativeProof(ctx, config, native, q); got != "" || !errors.Is(err, ErrProjectionUnavailable) {
		t.Fatalf("canceled read returned %q, %v", got, err)
	}
}

func TestControllerReaderPreservesAuthorizationAndClosingHead(t *testing.T) {
	for _, tt := range []struct {
		name                string
		verdict             ProofVerdict
		backendErr, wantErr error
		closedErr           error
		deny, expire        bool
		wantWaiting         bool
		wantStages          []string
	}{
		{name: "matched", verdict: ProofMatched, wantStages: []string{"authorize", "head", "controller", "recheck", "head"}},
		{name: "denied", verdict: ProofMatched, deny: true, wantErr: ErrProjectionUnavailable, wantStages: []string{"authorize"}},
		{name: "changed closing head", verdict: ProofMatched, closedErr: ErrProjectionNotReady,
			wantStages: []string{"authorize", "head", "controller", "recheck", "head"}},
		{name: "digest drift", verdict: ProofNotReady, wantErr: ErrProjectionNotReady, wantStages: []string{"authorize", "head", "controller"}},
		{name: "missing capability", verdict: ProofMissingCapability, wantErr: ErrProjectionNotReady, wantWaiting: true,
			wantStages: []string{"authorize", "head", "controller"}},
		{name: "unavailable", verdict: ProofMissingCapability, backendErr: vaultkv.ErrConfigACLNotApplied, wantErr: ErrProjectionUnavailable,
			wantStages: []string{"authorize", "head", "controller"}},
		{name: "zero verdict", wantErr: ErrProjectionUnavailable, wantStages: []string{"authorize", "head", "controller"}},
		{name: "cancel during observation", verdict: ProofMatched, expire: true, wantErr: ErrProjectionUnavailable,
			wantStages: []string{"authorize", "head", "controller"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			config, q, _ := nativeProofFixture(t, false)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var stages []string
			head := q.Before
			journal := nativeProofTestJournal(func(_ context.Context, key ProjectionKey) (Revision, error) {
				stages = append(stages, "head")
				if key != q.Key {
					t.Fatalf("journal received wrong key %v", key)
				}
				return head, nil
			})
			reader, err := NewControllerReader(config, journal, func(_ context.Context, got ProofCheck) (ProofVerdict, error) {
				stages = append(stages, "controller")
				if got.Key != q.Key || got.ClientID != "" || got.Before != q.Before || !slices.Equal(got.Required, q.Required) {
					t.Fatalf("controller received wrong check %v, want %v", got, q)
				}
				if tt.expire {
					cancel()
				}
				return tt.verdict, tt.backendErr
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := reader.ObserveProtectedAppliedCandidate(ctx, q.Key.InstallationID, q.Key.ProfileDigest, q.Key.SubjectID,
				func() (vaultgrant.ACLProfile, bool) {
					stages = append(stages, "authorize")
					return q.Required[0], !tt.deny
				})
			if !errors.Is(err, tt.wantErr) || (err == nil) != got.Valid() || errors.Is(err, vaultkv.ErrConfigACLNotApplied) != tt.wantWaiting {
				t.Fatalf("observation returned %v, %v, want %v (waiting %t)", got, err, tt.wantErr, tt.wantWaiting)
			}
			if err == nil {
				stages = append(stages, "recheck")
				if tt.closedErr != nil {
					head.Number++
				}
				err = reader.ConfirmAppliedCandidate(ctx, q.Key.InstallationID, q.Key.ProfileDigest, q.Key.SubjectID, got)
				if !errors.Is(err, tt.closedErr) {
					t.Fatalf("closing observation error = %v, want %v", err, tt.closedErr)
				}
			}
			if !slices.Equal(stages, tt.wantStages) {
				t.Fatalf("stages = %q, want %q", stages, tt.wantStages)
			}
		})
	}
}

func TestControllerReaderUsesPinnedWorkloadClient(t *testing.T) {
	config, q, native := nativeProofFixture(t, true)
	var journalReads, controllerReads int
	journal := nativeProofTestJournal(func(context.Context, ProjectionKey) (Revision, error) {
		journalReads++
		return q.Before, nil
	})
	controllerConfig := cloneProjectionConfig(config)
	reader, err := NewControllerReader(config, journal, func(ctx context.Context, got ProofCheck) (ProofVerdict, error) {
		controllerReads++
		if got.Key != q.Key || got.ClientID != q.ClientID || got.Before != q.Before || !slices.Equal(got.Required, q.Required) {
			t.Fatalf("controller received wrong check %v, want %v", got, q)
		}
		return CheckNativeProof(ctx, controllerConfig, native, got)
	})
	if err != nil {
		t.Fatal(err)
	}
	config.WorkloadClients[q.Key.SubjectID] = nativeProofOtherSOC
	if got, err := reader.ReadVerified(t.Context(), q.Key, q.Required); err != nil || got != q.Before || journalReads != 2 || controllerReads != 1 {
		t.Fatalf("verified observation = %v, %v, journal reads %d, controller reads %d", got, err, journalReads, controllerReads)
	}
	q.Before = Revision{}
	if got, err := reader.ReadVerified(t.Context(), q.Key, q.Required); !errors.Is(err, ErrProjectionUnavailable) || got != (Revision{}) || controllerReads != 1 {
		t.Fatalf("zero head observation = %v, %v, controller reads %d", got, err, controllerReads)
	}
}

type nativeProofTestJournal func(context.Context, ProjectionKey) (Revision, error)

func (r nativeProofTestJournal) ReadApplied(ctx context.Context, key ProjectionKey) (Revision, error) {
	return r(ctx, key)
}

type nativeProofTestReader struct {
	NativeReader
	policy                 NativePolicy
	identityErr, policyErr error
	reads                  []string
	afterRead              func()
}

func (n *nativeProofTestReader) VerifyHumanProjectionIdentity(context.Context, string) error {
	n.reads = append(n.reads, "human")
	return n.identityErr
}

func (n *nativeProofTestReader) VerifyWorkloadProfile(context.Context) error {
	n.reads = append(n.reads, "workload")
	return n.identityErr
}

func (n *nativeProofTestReader) ReadPolicy(_ context.Context, name string) (NativePolicy, error) {
	n.reads = append(n.reads, "policy")
	if n.afterRead != nil {
		n.afterRead()
	}
	return n.policy, n.policyErr
}

func nativeProofFixture(t *testing.T, workload bool) (Config, ProofCheck, *nativeProofTestReader) {
	t.Helper()
	key, _, _, _, reconciler := projectionFixture(t)
	key.SubjectID = nativeProofHuman
	config := reconciler.reader.config
	config.HumanPolicies = true
	clientID := ""
	if workload {
		key.SubjectID, clientID = nativeProofWorkload, nativeProofClient
		config.WorkloadClients = map[string]string{key.SubjectID: clientID}
	}
	rules := []vaultgrant.ACLProfile{{Path: firstRulePath, Capability: "read"}}
	compiled, ok := compileProjection(Desired{Key: key, WorkloadClientID: clientID, HumanPolicy: !workload, Rules: rules}, config.Endpoint.KVMount)
	if !ok {
		t.Fatal("could not compile installed policy")
	}
	reader := &Reader{config: config}
	q := ProofCheck{Key: key, ClientID: clientID, Required: rules, Before: Revision{Number: 1, Digest: compiled.digest}}
	native := &nativeProofTestReader{policy: NativePolicy{Name: reader.policyName(key), Document: compiled.policy,
		Found: true, Version: 1, CASRequired: true}}
	return config, q, native
}
