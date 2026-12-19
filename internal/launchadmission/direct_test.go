// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import (
	"bytes"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/podshape"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestDirectAdmissionInjectsOnlyApprovedInputs(t *testing.T) {
	approval := testDirectApproval()
	h := newDirectHandler(t, "", approval)
	base := directPodFixture(approval)
	unmutated := call(t, h, "/validate", testRequest(base))
	if unmutated.Allowed {
		t.Fatal("validator accepted a direct Pod before injection")
	}
	out := call(t, h, "/mutate", testRequest(base))
	if !out.Allowed || out.PatchType != "JSONPatch" || len(out.AuditAnnotations) != 0 {
		t.Fatalf("mutating admission = %+v", out)
	}
	p := applyDirectPatch(t, base, out.Patch)
	checkDirectProjection(t, p, approval)

	req := namedDirectRequest(p)
	digest, err := podshape.FinalCreate(req.Object)
	if err != nil {
		t.Fatal(err)
	}
	final := call(t, h, "/validate", req)
	if !final.Allowed || len(final.Patch) != 0 || final.AuditAnnotations[podshape.AuditAnnotationKey] != digest ||
		final.AuditAnnotations[podshape.AuditAnnotationKeyForPod(p.Metadata.UID)] != digest {
		t.Fatalf("validating admission = %+v", final)
	}
	if repeat := call(t, h, "/mutate", req); !repeat.Allowed || len(repeat.Patch) != 0 {
		t.Fatalf("reinvocation = %+v", repeat)
	}
	if err := CheckFinalPodWithDirectApproval(req.Object, approval.Namespace, testCarrier, "", &approval); err != nil {
		t.Fatalf("read-back rejected approved Pod: %v", err)
	}
	if err := CheckFinalPod(req.Object, approval.Namespace, testCarrier, testAgent); err == nil {
		t.Fatal("legacy read-back accepted a direct Pod")
	}
	if unapproved := call(t, newHandler(t), "/validate", req); unapproved.Allowed {
		t.Fatal("validator accepted direct injection without installed approval")
	}
	if unapproved := call(t, newHandler(t), "/mutate", testRequest(base)); unapproved.Allowed {
		t.Fatal("mutator injected direct delivery without installed approval")
	}
}

func TestDirectAdmissionNormalizesInstallerInvocation(t *testing.T) {
	approval := testDirectApproval()
	h := newDirectHandler(t, "", approval)
	for _, tc := range []struct {
		name          string
		command, args []string
	}{
		{name: "image entrypoint"},
		{name: "complete command", command: []string{"/iori-launch", "--install"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := directPodFixture(approval)
			base.Spec.InitContainers[0].Command = tc.command
			base.Spec.InitContainers[0].Args = tc.args
			final := injectDirectPod(t, h, base)
			checkDirectProjection(t, final, approval)
			if out := call(t, h, "/validate", namedDirectRequest(final)); !out.Allowed {
				t.Fatalf("normalized installer was rejected: %+v", out)
			}
		})
	}
}

func TestFederatedAdmissionBindsPrivateTokenProjections(t *testing.T) {
	approval := testDirectApproval()
	approval.FederationTokenAudience, approval.VaultAudience = "https://kaname.test/federation", "https://vault.test"
	h := newDirectHandler(t, "", approval)
	project := func(t *testing.T) pod {
		t.Helper()
		p := directPodFixture(approval)
		p.Metadata.Annotations[workloaddelivery.FederationAudienceAnnotation] = approval.FederationTokenAudience
		return injectDirectPod(t, h, p)
	}

	p := project(t)
	req := namedDirectRequest(p)
	if !call(t, h, "/validate", req).Allowed {
		t.Fatal("protected final Pod was rejected")
	}
	if err := CheckFinalPodWithDirectApproval(req.Object, approval.Namespace, testCarrier, "", &approval); err != nil {
		t.Fatalf("protected final Pod was rejected during read-back: %v", err)
	}
	compareDirectJSON(t, p.Spec.Volumes[1]["projected"], `{
		"defaultMode":288,
		"sources":[
			{"configMap":{"name":"iori-direct.material","items":[
				{"key":"delivery.json","path":"delivery.json"},
				{"key":"delivery-owner-ca.pem","path":"delivery-owner-ca.pem"}]}},
			{"downwardAPI":{"items":[
				{"path":"pod.uid","fieldRef":{"apiVersion":"v1","fieldPath":"metadata.uid"}},
				{"path":"pod.name","fieldRef":{"apiVersion":"v1","fieldPath":"metadata.name"}}
			]}},
			{"serviceAccountToken":{"path":"token","audience":"urn:kaname:workload:test","expirationSeconds":600}},
			{"serviceAccountToken":{"path":"federation-token","audience":"https://kaname.test/federation","expirationSeconds":600}}
		]
	}`)
	for _, tc := range []struct {
		name string
		edit func(*testing.T, *pod)
	}{
		{"missing federation annotation", func(_ *testing.T, p *pod) {
			delete(p.Metadata.Annotations, workloaddelivery.FederationAudienceAnnotation)
		}},
		{"wrong federation annotation", func(_ *testing.T, p *pod) {
			p.Metadata.Annotations[workloaddelivery.FederationAudienceAnnotation] = approval.SubjectTokenAudience
		}},
		{"missing federation token", func(t *testing.T, p *pod) {
			editDirectSources(t, p, func(sources []json.RawMessage) []json.RawMessage { return sources[:3] })
		}},
		{"extra federation token", func(t *testing.T, p *pod) {
			editDirectSources(t, p, func(sources []json.RawMessage) []json.RawMessage { return append(sources, sources[3]) })
		}},
		{"swapped token paths", func(t *testing.T, p *pod) {
			editDirectSources(t, p, func(sources []json.RawMessage) []json.RawMessage {
				sources[2] = bytes.Replace(sources[2], []byte(`"path":"token"`), []byte(`"path":"federation-token"`), 1)
				sources[3] = bytes.Replace(sources[3], []byte(`"path":"federation-token"`), []byte(`"path":"token"`), 1)
				return sources
			})
		}},
		{"shared token audience", func(_ *testing.T, p *pod) {
			replaceDirectProjection(approval.FederationTokenAudience, approval.SubjectTokenAudience)(p)
		}},
		{"wrong owner CA file", func(_ *testing.T, p *pod) {
			replaceDirectProjection("delivery-owner-ca.pem", "kaname-ca.pem")(p)
		}},
		{"wrong pod name source", func(_ *testing.T, p *pod) {
			replaceDirectProjection("metadata.name", "metadata.namespace")(p)
		}},
		{"application reads federation token", func(_ *testing.T, p *pod) {
			p.Spec.Containers[0].Mounts[1] = p.Spec.InitContainers[0].Mounts[1]
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := project(t)
			old := namedDirectRequest(p)
			tc.edit(t, &p)
			edited := namedDirectRequest(p)
			assertDeniedDirect(t, h, "/validate", edited)
			assertDeniedDirect(t, h, "/validate", directUpdate(edited, old))
			if err := CheckFinalPodWithDirectApproval(edited.Object, approval.Namespace, testCarrier, "", &approval); err == nil {
				t.Fatal("read-back accepted changed federation")
			}
		})
	}
}

func editDirectSources(t *testing.T, p *pod, edit func([]json.RawMessage) []json.RawMessage) {
	t.Helper()
	var input struct {
		DefaultMode int               `json:"defaultMode"`
		Sources     []json.RawMessage `json:"sources"`
	}
	if err := json.Unmarshal(p.Spec.Volumes[1]["projected"], &input); err != nil || len(input.Sources) != 4 {
		t.Fatalf("invalid projected test input: %v", err)
	}
	input.Sources = edit(input.Sources)
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	p.Spec.Volumes[1]["projected"] = raw
}

func TestDirectAdmissionWithNoValueArguments(t *testing.T) {
	approval := testDirectApproval()
	approval.ApplicationArgs = []string{"--", "/app/catalog", ""}
	h := newDirectHandler(t, "", approval)
	base := directPodFixture(approval)
	mutation := call(t, h, "/mutate", testRequest(base))
	if !mutation.Allowed || mutation.PatchType != "JSONPatch" {
		t.Fatalf("direct deployment with no bindings was rejected: %+v", mutation)
	}
	prepared := applyDirectPatch(t, base, mutation.Patch)
	checkDirectProjection(t, prepared, approval)
	approved := namedDirectRequest(prepared)
	if !call(t, h, "/validate", approved).Allowed {
		t.Fatal("final direct Pod was rejected")
	}
	if err := CheckFinalPodWithDirectApproval(approved.Object, approval.Namespace, testCarrier, "", &approval); err != nil {
		t.Fatalf("read-back rejected the direct launch without bindings: %v", err)
	}
	prepared.Spec.Containers[0].Args = append([]string{"--value-file", "UNAPPROVED=1:/vault/secrets/prepared/value.json"}, approval.ApplicationArgs...)
	if call(t, h, "/validate", namedDirectRequest(prepared)).Allowed {
		t.Fatal("a value argument was accepted for a launch without bindings")
	}
}

func checkDirectProjection(t *testing.T, p pod, approval DirectApproval) {
	t.Helper()
	if len(p.Spec.InitContainers) != 1 || len(p.Spec.Containers) != 1 || len(p.Spec.Volumes) != 3 {
		t.Fatalf("unexpected direct Pod topology: %+v", p.Spec)
	}
	installer := p.Spec.InitContainers[0]
	app := p.Spec.Containers[0]
	if installer.Name != "iori-launch-init" || installer.Image != testCarrier ||
		!slices.Equal(installer.Command, []string{"/iori-launch"}) ||
		!slices.Equal(installer.Args, []string{"--install", "--prepare-values", "/run/iori/delivery/delivery.json", approval.MaterialDigest}) ||
		installer.SecurityContext.User != app.SecurityContext.User ||
		installer.SecurityContext.Group != app.SecurityContext.Group {
		t.Fatal("injected installer differs from the approved invocation and identity")
	}
	for _, target := range []struct {
		container  container
		wantMounts []volumeMount
	}{
		{installer, []volumeMount{
			{Name: "launcher-bin", Path: "/out"},
			{Name: "iori-delivery-input", Path: "/run/iori/delivery", ReadOnly: boolValue(true)},
			{Name: "vault-secrets", Path: "/vault/secrets", ReadOnly: boolValue(false)},
		}},
		{app, []volumeMount{
			{Name: "launcher-bin", Path: "/opt/iori-launch-bin", ReadOnly: boolValue(true)},
			{Name: "vault-secrets", Path: "/vault/secrets", ReadOnly: boolValue(true)},
		}},
	} {
		if !reflect.DeepEqual(target.container.Mounts, target.wantMounts) {
			t.Errorf("%s mounts = %+v, want %+v", target.container.Name, target.container.Mounts, target.wantMounts)
		}
	}
	compareDirectJSON(t, p.Spec.Volumes[1]["projected"], `{
		"defaultMode":288,
		"sources":[
			{"configMap":{"name":"iori-direct.material","items":[
				{"key":"delivery.json","path":"delivery.json"},
				{"key":"kaname-ca.pem","path":"kaname-ca.pem"},
				{"key":"vault-ca.pem","path":"vault-ca.pem"},
				{"key":"grant.pem","path":"grant.pem"}]}},
			{"downwardAPI":{"items":[{"path":"pod.uid","fieldRef":{"apiVersion":"v1","fieldPath":"metadata.uid"}}]}},
			{"serviceAccountToken":{"path":"token","audience":"urn:kaname:workload:test","expirationSeconds":600}}
		]
	}`)
	compareDirectJSON(t, p.Spec.Volumes[2]["emptyDir"], `{"medium":"Memory","sizeLimit":"64Mi"}`)
}

func compareDirectJSON(t *testing.T, got json.RawMessage, expected string) {
	t.Helper()
	var actual, want any
	if json.Unmarshal(got, &actual) != nil || json.Unmarshal([]byte(expected), &want) != nil || !reflect.DeepEqual(actual, want) {
		t.Errorf("unexpected projection: %s, want %s", got, expected)
	}
}

func TestDirectAdmissionRejectsChangesToInstalledProfile(t *testing.T) {
	approval := testDirectApproval()
	h := newDirectHandler(t, testAgent, approval)
	for _, test := range []struct {
		name string
		edit func(*pod)
	}{
		{"missing mode", func(p *pod) { delete(p.Metadata.Annotations, workloaddelivery.ModeAnnotation) }},
		{"unknown mode", func(p *pod) { p.Metadata.Annotations[workloaddelivery.ModeAnnotation] = "other" }},
		{"missing audience", func(p *pod) { delete(p.Metadata.Annotations, workloaddelivery.SubjectAudienceAnnotation) }},
		{"unexpected federation annotation", func(p *pod) { p.Metadata.Annotations[workloaddelivery.FederationAudienceAnnotation] = "" }},
		{"material digest", func(p *pod) {
			p.Metadata.Annotations[workloaddelivery.MaterialDigestAnnotation] = approval.LaunchPlanDigest
		}},
		{"production with stock annotation", func(p *pod) { p.Metadata.Annotations[vaultPrefix+"agent-inject"] = "false" }},
		{"generation", func(p *pod) { p.Metadata.Annotations[GenerationAnnotation] = "43" }},
		{"profile digest", func(p *pod) { p.Metadata.Annotations[ProfileDigestAnnotation] = approval.LaunchPlanDigest }},
		{"revision", func(p *pod) { p.Metadata.Annotations[RevisionAnnotation] = "8" }},
		{"config map", func(p *pod) { p.Metadata.Annotations[workloaddelivery.ConfigMapAnnotation] = "other" }},
		{"runtime class", func(p *pod) { p.Spec.RuntimeClass = "other-runtime" }},
		{"preset node", func(p *pod) { p.Spec.NodeName = "prebound-worker" }},
		{"unconfined seccomp", func(p *pod) { p.Spec.SecurityContext.Seccomp.Type = "Unconfined" }},
		{"workload identity", func(p *pod) { p.Spec.ServiceAccount = "iap-1123456789abcdefg" }},
		{"FSGroup", func(p *pod) { p.Spec.SecurityContext.FSGroup++ }},
		{"unsafe network", func(p *pod) { p.Spec.HostNetwork = true }},
		{"arbitrary environment", func(p *pod) { p.Spec.Containers[0].Environment = []envVar{{Name: "OTHER"}} }},
		{"service link environment", func(p *pod) { p.Spec.EnableLinks = boolValue(true) }},
		{"CRI device injection", func(p *pod) {
			p.Spec.Containers[0].Resources = map[string]json.RawMessage{"limits": json.RawMessage(`{"example.org/device":"1"}`)}
		}},
		{"unsafe probe", func(p *pod) {
			p.Spec.Containers[0].ReadinessProbe = map[string]json.RawMessage{"exec": json.RawMessage(`{"command":["/bin/sh"]}`)}
		}},
		{"different app image", func(p *pod) { p.Spec.Containers[0].Image = testAgent }},
		{"different app argv", func(p *pod) { p.Spec.Containers[0].Args[1] = "DATABASE_URL=7:/vault/secrets/db.json" }},
		{"different app uid", func(p *pod) { p.Spec.Containers[0].SecurityContext.User++ }},
		{"extra init container", func(p *pod) {
			extra := p.Spec.InitContainers[0]
			extra.Name = "extra"
			p.Spec.InitContainers = append(p.Spec.InitContainers, extra)
		}},
		{"extra installer mount", func(p *pod) {
			p.Spec.InitContainers[0].Mounts = append(p.Spec.InitContainers[0].Mounts, volumeMount{Name: launcherVolume, Path: secretsPath})
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := directPodFixture(approval)
			final := injectDirectPod(t, h, directPodFixture(approval))
			test.edit(&base)
			assertDeniedDirect(t, h, "/mutate", testRequest(base))
			test.edit(&final)
			assertDeniedDirect(t, h, "/validate", namedDirectRequest(final))
		})
	}
}

func TestDirectAdmissionRejectsChangedInjection(t *testing.T) {
	approval := testDirectApproval()
	h := newDirectHandler(t, "", approval)
	for _, test := range []struct {
		name string
		edit func(*pod)
	}{
		{"app reads issuer files", func(p *pod) {
			p.Spec.Containers[0].Mounts[1] = p.Spec.InitContainers[0].Mounts[1]
		}},
		{"app can rewrite output", func(p *pod) { p.Spec.Containers[0].Mounts[1].ReadOnly = boolValue(false) }},
		{"installer launcher mount is read-only", func(p *pod) {
			p.Spec.InitContainers[0].Mounts[0].ReadOnly = boolValue(true)
		}},
		{"installer writes issuer files", func(p *pod) { p.Spec.InitContainers[0].Mounts[1].ReadOnly = boolValue(false) }},
		{"installer output is read-only", func(p *pod) { p.Spec.InitContainers[0].Mounts[2].ReadOnly = boolValue(true) }},
		{"installer output is a subpath", func(p *pod) { p.Spec.InitContainers[0].Mounts[2].SubPath = "prepared" }},
		{"installer command relies on image entrypoint", func(p *pod) { p.Spec.InitContainers[0].Command = nil }},
		{"installer skips Prepare", func(p *pod) { p.Spec.InitContainers[0].Args = []string{"--install"} }},
		{"installer config path", func(p *pod) {
			p.Spec.InitContainers[0].Args[2] = "/run/other.json"
		}},
		{"installer digest", func(p *pod) { p.Spec.InitContainers[0].Args[3] = approval.LaunchPlanDigest }},
		{"installer account", func(p *pod) { p.Spec.InitContainers[0].SecurityContext.Group++ }},
		{"installer sidecar", func(p *pod) { p.Spec.InitContainers[0].RestartPolicy = "Always" }},
		{"unbounded output", func(p *pod) { p.Spec.Volumes[2]["emptyDir"] = json.RawMessage(`{"medium":"Memory"}`) }},
		{"non-memory output", func(p *pod) { p.Spec.Volumes[2]["emptyDir"] = json.RawMessage(`{"medium":"","sizeLimit":"64Mi"}`) }},
		{"wrong token audience", replaceDirectProjection(approval.SubjectTokenAudience, "urn:other")},
		{"increased token lifetime", replaceDirectProjection(`"expirationSeconds":600`, `"expirationSeconds":3600`)},
		{"unrestricted files", replaceDirectProjection(`"defaultMode":288`, `"defaultMode":420`)},
		{"wrong Pod field", replaceDirectProjection("metadata.uid", "metadata.name")},
		{"optional trusted config", replaceDirectProjection(`"name":"iori-direct.material"`, `"name":"iori-direct.material","optional":true`)},
		{"additional credential file", replaceDirectProjection(`"key":"grant.pem"`,
			`"key":"other.pem","credentials":"arbitrary"`)},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := injectDirectPod(t, h, directPodFixture(approval))
			test.edit(&p)
			for _, endpoint := range []string{"/mutate", "/validate"} {
				assertDeniedDirect(t, h, endpoint, namedDirectRequest(p))
			}
			if err := CheckFinalPodWithDirectApproval(testRequest(p).Object, approval.Namespace, testCarrier, "", &approval); err == nil {
				t.Fatal("read-back accepted changed injection")
			}
		})
	}
}

func replaceDirectProjection(from, to string) func(*pod) {
	return func(p *pod) {
		projected := p.Spec.Volumes[1]["projected"]
		if !bytes.Contains(projected, []byte(from)) {
			panic("direct fixture is missing the projection property")
		}
		p.Spec.Volumes[1]["projected"] = bytes.Replace(projected, []byte(from), []byte(to), 1)
	}
}

func TestDirectAdmissionRejectsDowngradeAndInPlacePlanChange(t *testing.T) {
	approval := testDirectApproval()
	next := approval
	next.Revision = "8"
	h := newDirectHandler(t, testAgent, approval, next)
	current := namedDirectRequest(injectDirectPod(t, h, directPodFixture(approval)))
	nextPod := namedDirectRequest(injectDirectPod(t, h, directPodFixture(next)))
	if out := call(t, h, "/validate", nextPod); !out.Allowed {
		t.Fatalf("separately approved revision cannot be created: %+v", out)
	}
	if update := directUpdate(current, current); !call(t, h, "/validate", update).Allowed {
		t.Fatal("unchanged approved Pod UPDATE rejected")
	}
	assertDeniedDirect(t, h, "/validate", directUpdate(nextPod, current))

	stock := podFixture(true, false)
	normalized(&stock)
	for _, profile := range []string{"", "other", approval.ProfileID} {
		if profile != "" {
			stock.Metadata.Annotations[ProfileAnnotation] = profile
		}
		stockReq := testRequest(stock)
		for _, endpoint := range []string{"/mutate", "/validate"} {
			assertDeniedDirect(t, h, endpoint, stockReq)
		}
	}
	stock.Spec.ServiceAccount = "iap-1123456789abcdefg"
	stockReq := testRequest(stock)
	if out := call(t, h, "/validate", stockReq); !out.Allowed {
		t.Fatalf("mixed-mode stock Pod for a separate workload denied: %+v", out)
	}
	assertDeniedDirect(t, h, "/validate", directUpdate(stockReq, current))
	assertDeniedDirect(t, h, "/validate", directUpdate(current, stockReq))
	assertDeniedDirect(t, newDirectHandler(t, "", approval), "/validate", stockReq)
}

func TestDirectAdmissionRequiresAttestableRealCreate(t *testing.T) {
	approval := testDirectApproval()
	h := newDirectHandler(t, "", approval)
	p := injectDirectPod(t, h, directPodFixture(approval))
	assertDeniedDirect(t, h, "/validate", testRequest(p)) // Pod name missing.
	p.Metadata.UID = ""
	req := namedDirectRequest(p)
	assertDeniedDirect(t, h, "/validate", req)
	req.DryRun = true
	if out := call(t, h, "/validate", req); !out.Allowed || len(out.AuditAnnotations) != 0 {
		t.Fatalf("dry run = %+v", out)
	}
	p.Metadata.UID = "ab0d28de-91a7-4ed6-8bf8-132ff9dc772b"
	bound := namedDirectRequest(p)
	p.Spec.NodeName = "scheduled-worker"
	withNode := namedDirectRequest(p)
	if err := CheckFinalPodWithDirectApproval(withNode.Object, approval.Namespace, testCarrier, "", &approval); err != nil {
		t.Fatalf("read-back rejected a scheduled Pod: %v", err)
	}
	if out := call(t, h, "/validate", directUpdate(withNode, bound)); !out.Allowed {
		t.Fatalf("scheduled Pod UPDATE = %+v", out)
	}
}

func TestInvalidDirectInstallations(t *testing.T) {
	valid := testDirectApproval()
	for _, edit := range []func(*DirectApproval){
		func(a *DirectApproval) { a.Namespace = "unmanaged" },
		func(a *DirectApproval) { a.ServiceAccount = "default" },
		func(a *DirectApproval) { a.MaterialDigest = "" },
		func(a *DirectApproval) { a.ConfigMap = "invalid/name" },
		func(a *DirectApproval) { a.SubjectTokenAudience = " token audience" },
		func(a *DirectApproval) { a.FederationTokenAudience = "https://kaname.test/federation" },
		func(a *DirectApproval) {
			a.FederationTokenAudience, a.VaultAudience = a.SubjectTokenAudience, "https://vault.test"
		},
		func(a *DirectApproval) {
			a.FederationTokenAudience, a.VaultAudience = "https://kaname.test", "https://kaname.test"
		},
		func(a *DirectApproval) { a.AssignmentGeneration = "01" },
		func(a *DirectApproval) { a.ApplicationImage = "registry.example.com/iori/app:latest" },
		func(a *DirectApproval) { a.ApplicationArgs = []string{"--"} },
		func(a *DirectApproval) { a.RuntimeClassName = "" },
		func(a *DirectApproval) { a.RunAsGroup = 0 },
		func(a *DirectApproval) { a.RunAsUser = 1 << 31 },
	} {
		approval := valid
		edit(&approval)
		if _, err := New(Config{Namespaces: []string{testNamespace}, CarrierImage: testCarrier, DirectApprovals: []DirectApproval{approval}}); err == nil {
			t.Errorf("invalid approval accepted: %+v", approval)
		}
	}
	if _, err := New(Config{Namespaces: []string{testNamespace}, CarrierImage: testCarrier, DirectApprovals: []DirectApproval{valid, valid}}); err == nil {
		t.Fatal("duplicate approved plan accepted")
	}
}

func testDirectApproval() DirectApproval {
	return DirectApproval{
		Namespace: testNamespace, ServiceAccount: "iap-0123456789abcdefg", ProfileID: "profile-direct",
		ProfileDigest: "sha256:" + strings.Repeat("d", 64), LaunchPlanDigest: "sha256:" + strings.Repeat("e", 64),
		AssignmentGeneration: "42", Revision: "7", ConfigMap: "iori-direct.material",
		MaterialDigest: "sha256:" + strings.Repeat("f", 64), SubjectTokenAudience: "urn:kaname:workload:test",
		ApplicationImage: testApp, ApplicationArgs: []string{
			"--value-file", "DATABASE_URL=7:/vault/secrets/prepared/db-url.json", "--", "/app/catalog", "--serve",
		},
		RuntimeClassName: "protected", RunAsUser: 10001, RunAsGroup: 10002,
	}
}

func directPodFixture(approval DirectApproval) pod {
	p := podFixture(false, false)
	p.Metadata.UID = "ab0d28de-91a7-4ed6-8bf8-132ff9dc772b"
	p.Metadata.Annotations = map[string]string{
		ProfileAnnotation: approval.ProfileID, ProfileDigestAnnotation: approval.ProfileDigest,
		LaunchPlanAnnotation: approval.LaunchPlanDigest, RevisionAnnotation: approval.Revision,
		GenerationAnnotation:                       approval.AssignmentGeneration,
		workloaddelivery.ModeAnnotation:            workloaddelivery.ModeKanameJWT,
		workloaddelivery.ConfigMapAnnotation:       approval.ConfigMap,
		workloaddelivery.MaterialDigestAnnotation:  approval.MaterialDigest,
		workloaddelivery.SubjectAudienceAnnotation: approval.SubjectTokenAudience,
	}
	p.Spec.Volumes = p.Spec.Volumes[:1]
	p.Spec.RuntimeClass = approval.RuntimeClassName
	p.Spec.ServiceAccount = approval.ServiceAccount
	p.Spec.EnableLinks = boolValue(false)
	p.Spec.SecurityContext.FSGroup = approval.RunAsGroup
	installer, app := &p.Spec.InitContainers[0], &p.Spec.Containers[0]
	installer.SecurityContext.User, installer.SecurityContext.Group = approval.RunAsUser, approval.RunAsGroup
	app.SecurityContext = installer.SecurityContext
	installer.Command, installer.Args = []string{"/iori-launch"}, []string{"--install"}
	app.Image, app.Args = approval.ApplicationImage, slices.Clone(approval.ApplicationArgs)
	app.Mounts = app.Mounts[:1]
	return p
}

func namedDirectRequest(p pod) request {
	req := testRequest(p)
	req.Object = bytes.Replace(req.Object, []byte(`"metadata":{`), []byte(`"metadata":{"name":"worker",`), 1)
	return req
}

func directUpdate(new, old request) request {
	new.Operation, new.OldObject = "UPDATE", old.Object
	return new
}

func newDirectHandler(t *testing.T, vaultAgentImage string, approvals ...DirectApproval) http.Handler {
	t.Helper()
	h, err := New(Config{
		Namespaces: []string{testNamespace}, CarrierImage: testCarrier,
		VaultAgentImage: vaultAgentImage, DirectApprovals: approvals,
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func assertDeniedDirect(t *testing.T, h http.Handler, endpoint string, req request) {
	t.Helper()
	out := call(t, h, endpoint, req)
	if out.Allowed || out.Status == nil || len(out.Patch) != 0 || len(out.AuditAnnotations) != 0 {
		t.Fatalf("%s admission accepted unauthorized direct workload shape: %+v", endpoint, out)
	}
}

func injectDirectPod(t *testing.T, h http.Handler, p pod) pod {
	t.Helper()
	out := call(t, h, "/mutate", testRequest(p))
	if !out.Allowed || out.PatchType != "JSONPatch" {
		t.Fatalf("could not inject approved fixture: %+v", out)
	}
	return applyDirectPatch(t, p, out.Patch)
}

func applyDirectPatch(t *testing.T, base pod, raw []byte) pod {
	t.Helper()
	p, ok := decodePod(testRequest(base).Object, base.Metadata.Namespace)
	if !ok {
		t.Fatal("could not copy the base Pod for mutation")
	}
	var patch []struct {
		Op, Path string
		Value    json.RawMessage
	}
	if err := json.Unmarshal(raw, &patch); err != nil || len(patch) != 7 {
		t.Fatalf("unexpected direct Pod patch: %s (%v)", raw, err)
	}
	for _, op := range patch {
		if op.Op != "add" {
			t.Fatalf("unexpected direct Pod patch operation: %+v", op)
		}
		var err error
		switch op.Path {
		case "/spec/initContainers/0/command":
			err = json.Unmarshal(op.Value, &p.Spec.InitContainers[0].Command)
		case "/spec/initContainers/0/args":
			err = json.Unmarshal(op.Value, &p.Spec.InitContainers[0].Args)
		case "/spec/initContainers/0/volumeMounts/-":
			var m volumeMount
			err = json.Unmarshal(op.Value, &m)
			p.Spec.InitContainers[0].Mounts = append(p.Spec.InitContainers[0].Mounts, m)
		case "/spec/volumes/-":
			var v volume
			err = json.Unmarshal(op.Value, &v)
			p.Spec.Volumes = append(p.Spec.Volumes, v)
		case "/spec/containers/0/volumeMounts/-":
			var m volumeMount
			err = json.Unmarshal(op.Value, &m)
			p.Spec.Containers[0].Mounts = append(p.Spec.Containers[0].Mounts, m)
		default:
			t.Fatalf("unexpected direct Pod patch path: %s", op.Path)
		}
		if err != nil {
			t.Fatalf("invalid direct Pod patch value: %v", err)
		}
	}
	return p
}
