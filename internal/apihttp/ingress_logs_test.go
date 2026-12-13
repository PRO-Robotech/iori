// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/ingresslogs"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
)

type ingressAuthority struct {
	t       *testing.T
	checks  []string
	granted bool
	revoked bool
}

func (*ingressAuthority) Authenticate(_ context.Context, _ string) (access.Actor, error) {
	return access.Actor{SubjectID: "user:usr-00000000000000005", ClientID: "portal", Level: 2,
		ExpiresAt: time.Now().Add(time.Hour)}, nil
}

func (a *ingressAuthority) Check(_ context.Context, actor access.Actor, object, relation string) (bool, error) {
	a.t.Helper()
	if actor.SubjectID != "user:usr-00000000000000005" || object != "iori_environment:"+metricsAddress.EnvironmentID {
		a.t.Fatalf("unexpected Kaname subject or object: %+v, %s", actor, object)
	}
	a.checks = append(a.checks, relation)
	switch relation {
	case "v_readingresslogs":
		return a.granted && !a.revoked, nil
	case "v_readenvironment", "v_readrevisionstatus":
		return true, nil
	default:
		a.t.Fatalf("unexpected ingress authority relation %s", relation)
		return false, nil
	}
}

type ingressRead func(context.Context, store.Address, ingresslogs.Query) ([]ingresslogs.Event, error)

func (read ingressRead) Read(ctx context.Context, address store.Address, query ingresslogs.Query) ([]ingresslogs.Event, error) {
	return read(ctx, address, query)
}

func TestIngressLogRouteRequiresSeparateExactPermissionAndRechecks(t *testing.T) {
	for _, test := range []struct {
		name      string
		granted   bool
		revoke    bool
		extra     string
		status    int
		called    int
		wantRight string
	}{
		{"allowed", true, false, "", 200, 1, "v_readingresslogs,v_readingresslogs"},
		{"status is not log access", false, false, "", 403, 0, "v_readingresslogs,v_readenvironment"},
		{"revoked after fetch", true, true, "", 403, 1, "v_readingresslogs,v_readingresslogs,v_readenvironment"},
		{"foreign selector", true, false, "&account_id=foreign", 400, 0, ""},
		{"raw query", true, false, "&query=*", 400, 0, ""},
		{"duplicate limit", true, false, "&lim%69t=100", 400, 0, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			auth := &ingressAuthority{t: t, granted: test.granted}
			repo := &metricsRepository{address: metricsAddress}
			keys, err := service.NewPreconditionKeys("v1", map[string][]byte{"v1": make([]byte, 32)})
			if err != nil {
				t.Fatal(err)
			}
			registration := metricsRegistration(func(_ context.Context, address store.Address) (bool, error) {
				return address == metricsAddress, nil
			})
			svc, err := service.New(repo, auth, registration, metricsManifest{}, keys,
				service.SpecRules{CurrentVersion: spec.Version3, Normalize: spec.NormalizeV1})
			if err != nil {
				t.Fatal(err)
			}
			var calls int
			svc, err = svc.WithIngressLogs(ingressRead(func(_ context.Context, address store.Address, q ingresslogs.Query) ([]ingresslogs.Event, error) {
				calls++
				if address != metricsAddress || q.Limit != 5 {
					t.Fatalf("unexpected canonical backend request: %+v %+v", address, q)
				}
				auth.revoked = test.revoke
				return []ingresslogs.Event{{Timestamp: time.Unix(q.Start, 0), Method: "GET", Status: 200, BytesSent: 987654}}, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			edge, err := New(svc, auth, false)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().Unix()
			link := "/iori/v1/environments/" + metricsAddress.EnvironmentID + "/ingressLogs?start=" +
				strconv.FormatInt(now-120, 10) + "&end=" + strconv.FormatInt(now, 10) + "&limit=5" + test.extra
			req := httptest.NewRequest(http.MethodGet, link, nil)
			req.Header.Set("Authorization", "Bearer unit-token")
			req.Header.Set("X-Iori-Account-Id", "foreign-header")
			response := httptest.NewRecorder()
			edge.ServeHTTP(response, req)
			if response.Code != test.status || calls != test.called || strings.Join(auth.checks, ",") != test.wantRight {
				t.Fatalf("unexpected ingress log result: status=%d calls=%d checks=%v body=%s",
					response.Code, calls, auth.checks, response.Body.String())
			}
			if strings.Contains(response.Body.String(), "987654") != (test.status == 200) ||
				strings.Contains(response.Body.String(), metricsAddress.AccountID) {
				t.Fatalf("unexpected public log output: %s", response.Body.String())
			}
		})
	}
}
