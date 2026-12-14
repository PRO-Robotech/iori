// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package spec

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	testSecretID = "ise-0123456789abcdefg"
	testConfigID = "icf-0123456789abcdefg"
)

func TestNormalizeV3CanonicalSpec(t *testing.T) {
	web := testWeb("web", &ioriv1.ExternalRef{Id: "Public", Version: "V-1"})
	worker := &ioriv1.ComponentSpec{
		ComponentId:    "worker",
		Kind:           "worker",
		Image:          testImage,
		ReadinessProbe: &ioriv1.Probe{Port: 9000, Path: "/ready"},
		Bindings: []*ioriv1.EnvBinding{
			{Kind: "config", EnvName: "LOG_LEVEL", Ref: &ioriv1.ExternalRef{Id: testConfigID, Version: "2"}, Key: "log.level"},
			{Kind: "secret", EnvName: "DATABASE_URL", Ref: &ioriv1.ExternalRef{Id: testSecretID, Version: "1"}, Key: "db-url"},
		},
	}
	job := &ioriv1.ComponentSpec{
		ComponentId: "job",
		Kind:        "job",
		Image:       testImage,
		RunKey:      proto.String("Backfill.V-01_~"),
		Command:     &ioriv1.StringValues{Values: []string{"/bin/task", "--mode"}},
		Args:        &ioriv1.StringValues{},
		Bindings: []*ioriv1.EnvBinding{
			{Kind: "database", EnvName: "DATABASE_URL", Ref: &ioriv1.ExternalRef{Id: "Db-A", Version: "Version_01"}, Key: "Connection"},
		},
	}
	request := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{worker, web, job}}
	original := proto.CloneOf(request)
	got, err := NormalizeV1(request, Version3)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(original, request) {
		t.Fatal("normalization mutated the request")
	}
	const jobJSON = `{"args":{"values":[]},"bindings":[{"envName":"DATABASE_URL","key":"Connection","kind":"database","ref":{"id":"Db-A","version":"Version_01"}}],"command":{"values":["/bin/task","--mode"]},"componentId":"job","image":"` + testImage + `","kind":"job","runKey":"Backfill.V-01_~"}`
	const webJSON = `{"componentId":"web","containerPort":8080,"image":"` + testImage + `","kind":"web","readinessProbe":{"failureThreshold":3,"path":"/healthz","periodSeconds":5,"port":8080,"timeoutSeconds":2},"replicas":1,"route":{"id":"Public","version":"V-1"}}`
	const workerJSON = `{"bindings":[{"envName":"DATABASE_URL","key":"db-url","kind":"secret","ref":{"id":"` + testSecretID + `","version":"1"}},{"envName":"LOG_LEVEL","key":"log.level","kind":"config","ref":{"id":"` + testConfigID + `","version":"2"}}],"componentId":"worker","image":"` + testImage + `","kind":"worker","readinessProbe":{"failureThreshold":3,"path":"/ready","periodSeconds":5,"port":9000,"timeoutSeconds":2},"replicas":1}`
	const wantJSON = `{"components":[` + jobJSON + "," + webJSON + "," + workerJSON + `],"schemaVersion":"1"}`
	wantFingerprints := map[string]string{"job": digest([]byte(jobJSON)), "web": digest([]byte(webJSON)), "worker": digest([]byte(workerJSON))}
	if string(got.JSON) != wantJSON || got.Digest != digest([]byte(wantJSON)) || !maps.Equal(got.ComponentFingerprints, wantFingerprints) {
		t.Fatalf("unexpected canonical spec %s, digest %s or fingerprints %v", got.JSON, got.Digest, got.ComponentFingerprints)
	}

	slices.Reverse(request.Components)
	slices.Reverse(worker.Bindings)
	web.Bindings = []*ioriv1.EnvBinding{}
	web.Replicas = proto.Int32(1)
	worker.Replicas = proto.Int32(1)
	worker.ReadinessProbe.PeriodSeconds = proto.Int32(5)
	worker.ReadinessProbe.TimeoutSeconds = proto.Int32(2)
	worker.ReadinessProbe.FailureThreshold = proto.Int32(3)
	reordered, err := NormalizeV1(request, Version3)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(reordered.JSON, got.JSON) || reordered.Digest != got.Digest ||
		!maps.Equal(reordered.ComponentFingerprints, got.ComponentFingerprints) {
		t.Fatal("reordering or explicit defaults changed the declaration")
	}

	var restored ioriv1.ApplicationSpec
	if err := protojson.Unmarshal(got.JSON, &restored); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(&restored, got.Spec) {
		t.Fatalf("canonical bytes did not preserve the normalized message: %v", &restored)
	}
	for name, change := range map[string]func(*ioriv1.ComponentSpec){
		"exact run key":    func(c *ioriv1.ComponentSpec) { c.RunKey = proto.String(strings.ToLower(c.GetRunKey())) },
		"absent arguments": func(c *ioriv1.ComponentSpec) { c.Args = nil },
		"command order":    func(c *ioriv1.ComponentSpec) { slices.Reverse(c.Command.Values) },
		"binding key":      func(c *ioriv1.ComponentSpec) { c.Bindings[0].Key = "connection" },
		"binding version":  func(c *ioriv1.ComponentSpec) { c.Bindings[0].Ref.Version = "version_01" },
		"binding source":   func(c *ioriv1.ComponentSpec) { c.Bindings[0].Ref.Id = "db-A" },
	} {
		t.Run(name, func(t *testing.T) {
			input := proto.CloneOf(&restored)
			change(input.Components[0])
			changed, err := NormalizeV1(input, Version3)
			if err != nil {
				t.Fatal(err)
			}
			if changed.Digest == got.Digest || changed.ComponentFingerprints["job"] == got.ComponentFingerprints["job"] ||
				changed.ComponentFingerprints["web"] != got.ComponentFingerprints["web"] ||
				changed.ComponentFingerprints["worker"] != got.ComponentFingerprints["worker"] {
				t.Fatal("changing the job definition must change the spec and job hashes only")
			}
		})
	}
}

func TestNormalizeV3ComponentShape(t *testing.T) {
	const field = "/components/0/"
	for _, tc := range []struct {
		name   string
		input  *ioriv1.ComponentSpec
		change func(*ioriv1.ComponentSpec)
		field  string
	}{
		{"unknown kind", testWeb("web", nil), func(c *ioriv1.ComponentSpec) { c.Kind = "Web" }, "kind"},
		{"web missing port", testWeb("web", nil), func(c *ioriv1.ComponentSpec) { c.ContainerPort = nil }, "containerPort"},
		{"web missing probe", testWeb("web", nil), func(c *ioriv1.ComponentSpec) { c.ReadinessProbe = nil }, "readinessProbe"},
		{"web probe port mismatch", testWeb("web", nil), func(c *ioriv1.ComponentSpec) { c.ReadinessProbe.Port = 8081 }, "readinessProbe/port"},
		{"web run key", testWeb("web", nil), func(c *ioriv1.ComponentSpec) { c.RunKey = proto.String("") }, "runKey"},
		{"worker route", testWorker(), func(c *ioriv1.ComponentSpec) { c.Route = &ioriv1.ExternalRef{} }, "route"},
		{"worker run key", testWorker(), func(c *ioriv1.ComponentSpec) { c.RunKey = proto.String("X") }, "runKey"},
		{"worker container port", testWorker(), func(c *ioriv1.ComponentSpec) { c.ContainerPort = proto.Int32(0) }, "containerPort"},
		{"worker replicas below minimum", testWorker(), func(c *ioriv1.ComponentSpec) { c.Replicas = proto.Int32(0) }, "replicas"},
		{"worker replicas above maximum", testWorker(), func(c *ioriv1.ComponentSpec) { c.Replicas = proto.Int32(51) }, "replicas"},
		{"worker probe missing port", testWorker(), func(c *ioriv1.ComponentSpec) { c.ReadinessProbe = &ioriv1.Probe{Path: "/"} }, "readinessProbe/port"},
		{"worker probe port above maximum", testWorker(), func(c *ioriv1.ComponentSpec) { c.ReadinessProbe = &ioriv1.Probe{Port: 65536, Path: "/"} }, "readinessProbe/port"},
		{"worker probe dot segment", testWorker(), func(c *ioriv1.ComponentSpec) { c.ReadinessProbe = &ioriv1.Probe{Port: 80, Path: "/../health"} }, "readinessProbe/path"},
		{"worker probe query", testWorker(), func(c *ioriv1.ComponentSpec) { c.ReadinessProbe = &ioriv1.Probe{Port: 80, Path: "/health?q=1"} }, "readinessProbe/path"},
		{"worker probe short period", testWorker(), func(c *ioriv1.ComponentSpec) {
			c.ReadinessProbe = &ioriv1.Probe{Port: 80, Path: "/", PeriodSeconds: proto.Int32(1)}
		}, "readinessProbe/periodSeconds"},
		{"worker probe timeout exceeds period", testWorker(), func(c *ioriv1.ComponentSpec) {
			c.ReadinessProbe = &ioriv1.Probe{Port: 80, Path: "/", TimeoutSeconds: proto.Int32(6)}
		}, "readinessProbe/timeoutSeconds"},
		{"worker probe failure threshold out of range", testWorker(), func(c *ioriv1.ComponentSpec) {
			c.ReadinessProbe = &ioriv1.Probe{Port: 80, Path: "/", FailureThreshold: proto.Int32(11)}
		}, "readinessProbe/failureThreshold"},
		{"job missing run key", testJob(), func(c *ioriv1.ComponentSpec) { c.RunKey = nil }, "runKey"},
		{"job empty run key", testJob(), func(c *ioriv1.ComponentSpec) { c.RunKey = proto.String("") }, "runKey"},
		{"job run key with spaces", testJob(), func(c *ioriv1.ComponentSpec) { c.RunKey = proto.String(" X ") }, "runKey"},
		{"job invalid run key", testJob(), func(c *ioriv1.ComponentSpec) { c.RunKey = proto.String("é") }, "runKey"},
		{"job run key too long", testJob(), func(c *ioriv1.ComponentSpec) { c.RunKey = proto.String(strings.Repeat("a", 129)) }, "runKey"},
		{"job replicas", testJob(), func(c *ioriv1.ComponentSpec) { c.Replicas = proto.Int32(0) }, "replicas"},
		{"job container port", testJob(), func(c *ioriv1.ComponentSpec) { c.ContainerPort = proto.Int32(0) }, "containerPort"},
		{"job probe", testJob(), func(c *ioriv1.ComponentSpec) { c.ReadinessProbe = &ioriv1.Probe{} }, "readinessProbe"},
		{"job route", testJob(), func(c *ioriv1.ComponentSpec) { c.Route = &ioriv1.ExternalRef{} }, "route"},
		{"job empty command", testJob(), func(c *ioriv1.ComponentSpec) { c.Command = &ioriv1.StringValues{} }, "command/values"},
		{"job argument with NUL", testJob(), func(c *ioriv1.ComponentSpec) { c.Args = &ioriv1.StringValues{Values: []string{"bad\x00value"}} }, "args/values/0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.change(tc.input)
			_, err := NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{tc.input}}, Version3)
			assertSpecViolation(t, err, field+tc.field, "FORMAT")
		})
	}

	worker, job := testWorker(), testJob()
	key := "Z" + strings.Repeat("._~-", 31) + "A09"
	job.RunKey = proto.String(key)
	sibling := proto.CloneOf(job)
	sibling.ComponentId = "sibling"
	job.Args = &ioriv1.StringValues{Values: []string{"a\tb\nc"}}
	input := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{worker, job, sibling}}
	got, err := NormalizeV1(input, Version3)
	if err != nil {
		t.Fatal(err)
	}
	if got.Spec.Components[0].GetRunKey() != key || got.Spec.Components[0].GetReplicas() != 0 {
		t.Fatal("normalization changed the job's key or assigned replicas")
	}
	if worker := got.Spec.Components[2]; worker.GetReplicas() != 1 || worker.ContainerPort != nil || worker.ReadinessProbe != nil {
		t.Fatal("normalization gave a probeless worker a port or probe, or omitted the replica default")
	}
}

func TestNormalizeV3BindingShape(t *testing.T) {
	const bindingField = "/components/0/bindings"
	for _, tc := range []struct {
		name   string
		change func([]*ioriv1.EnvBinding) []*ioriv1.EnvBinding
		field  string
		reason string
	}{
		{"nil binding", func(b []*ioriv1.EnvBinding) []*ioriv1.EnvBinding { b[0] = nil; return b }, "/0/kind", "FORMAT"},
		{"unknown kind", changeBinding(func(b *ioriv1.EnvBinding) { b.Kind = "literal" }), "/0/kind", "FORMAT"},
		{"lowercase env name", changeBinding(func(b *ioriv1.EnvBinding) { b.EnvName = "db_url" }), "/0/envName", "FORMAT"},
		{"overlong env name", changeBinding(func(b *ioriv1.EnvBinding) { b.EnvName = strings.Repeat("A", 65) }), "/0/envName", "FORMAT"},
		{"config for DATABASE_URL", changeBinding(func(b *ioriv1.EnvBinding) { b.EnvName = "DATABASE_URL" }), "/0/kind", "FORMAT"},
		{"missing reference", changeBinding(func(b *ioriv1.EnvBinding) { b.Ref = nil }), "/0/ref", "FORMAT"},
		{"wrong Vault ID kind", changeBinding(func(b *ioriv1.EnvBinding) { b.Ref.Id = testSecretID }), "/0/ref/id", "FORMAT"},
		{"malformed Vault ID", changeBinding(func(b *ioriv1.EnvBinding) { b.Ref.Id = "icf-ooooooooooooooooo" }), "/0/ref/id", "FORMAT"},
		{"unversioned reference", changeBinding(func(b *ioriv1.EnvBinding) { b.Ref.Version = "" }), "/0/ref/version", "FORMAT"},
		{"zero Vault version", changeBinding(func(b *ioriv1.EnvBinding) { b.Ref.Version = "0" }), "/0/ref/version", "FORMAT"},
		{"leading-zero Vault version", changeBinding(func(b *ioriv1.EnvBinding) { b.Ref.Version = "01" }), "/0/ref/version", "FORMAT"},
		{"Vault version overflow", changeBinding(func(b *ioriv1.EnvBinding) { b.Ref.Version = "9223372036854775808" }), "/0/ref/version", "FORMAT"},
		{"signed Vault version", changeBinding(func(b *ioriv1.EnvBinding) { b.Ref.Version = "+1" }), "/0/ref/version", "FORMAT"},
		{"database URL instead of ID", changeBinding(func(b *ioriv1.EnvBinding) { b.Kind = "database"; b.Ref.Id = "https://db.example" }), "/0/ref/id", "FORMAT"},
		{"database version with spaces", changeBinding(func(b *ioriv1.EnvBinding) { b.Kind = "database"; b.Ref.Version = " A " }), "/0/ref/version", "FORMAT"},
		{"empty key", changeBinding(func(b *ioriv1.EnvBinding) { b.Key = "" }), "/0/key", "FORMAT"},
		{"key with newline", changeBinding(func(b *ioriv1.EnvBinding) { b.Key = "entry\n" }), "/0/key", "FORMAT"},
		{"overlong key", changeBinding(func(b *ioriv1.EnvBinding) { b.Key = strings.Repeat("a", 129) }), "/0/key", "FORMAT"},
		{"duplicate slot", func(b []*ioriv1.EnvBinding) []*ioriv1.EnvBinding {
			return append(b, &ioriv1.EnvBinding{Kind: "secret", EnvName: b[0].EnvName, Ref: &ioriv1.ExternalRef{Id: testSecretID, Version: "3"}, Key: "OTHER"})
		}, "/1/envName", "DUPLICATE"},
		{"excess bindings", func([]*ioriv1.EnvBinding) []*ioriv1.EnvBinding { return make([]*ioriv1.EnvBinding, 33) }, "", "FORMAT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			web := testWeb("web", nil)
			web.Bindings = tc.change([]*ioriv1.EnvBinding{{
				Kind: "config", EnvName: "LOG_LEVEL", Ref: &ioriv1.ExternalRef{Id: testConfigID, Version: "1"}, Key: "level",
			}})
			_, err := NormalizeV1(&ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{web}}, Version3)
			assertSpecViolation(t, err, bindingField+tc.field, tc.reason)
		})
	}

	web := testWeb("web", nil)
	web.Bindings = []*ioriv1.EnvBinding{{
		Kind: "config", EnvName: "_" + strings.Repeat("Z", 63), Ref: &ioriv1.ExternalRef{Id: testConfigID, Version: "9223372036854775807"}, Key: strings.Repeat("a", 128),
	}}
	worker := testWorker()
	worker.Bindings = web.Bindings
	input := &ioriv1.ApplicationSpec{SchemaVersion: "1", Components: []*ioriv1.ComponentSpec{web, worker}}
	if _, err := NormalizeV1(input, Version3); err != nil {
		t.Fatalf("valid boundary or repeated per-component binding: %v", err)
	}
	for _, version := range []int64{Version1, Version2} {
		_, err := NormalizeV1(input, version)
		assertSpecViolation(t, err, bindingField+"/0", "UNSUPPORTED")
		input.Components = []*ioriv1.ComponentSpec{worker}
		_, err = NormalizeV1(input, version)
		assertSpecViolation(t, err, "/components/0/kind", "UNSUPPORTED")
		input.Components = []*ioriv1.ComponentSpec{testJob()}
		_, err = NormalizeV1(input, version)
		assertSpecViolation(t, err, "/components/0/kind", "UNSUPPORTED")
		input.Components = []*ioriv1.ComponentSpec{web, worker}
	}
}

func testWorker() *ioriv1.ComponentSpec {
	return &ioriv1.ComponentSpec{ComponentId: "worker", Kind: "worker", Image: testImage}
}

func testJob() *ioriv1.ComponentSpec {
	return &ioriv1.ComponentSpec{ComponentId: "job", Kind: "job", Image: testImage, RunKey: proto.String("Run-1")}
}

func changeBinding(change func(*ioriv1.EnvBinding)) func([]*ioriv1.EnvBinding) []*ioriv1.EnvBinding {
	return func(bindings []*ioriv1.EnvBinding) []*ioriv1.EnvBinding {
		change(bindings[0])
		return bindings
	}
}

func assertSpecViolation(t *testing.T, err error, field, reason string) {
	t.Helper()
	var violation *Violation
	if !errors.As(err, &violation) || violation.Field != field || violation.Reason != reason {
		t.Fatalf("got %v, want %s at %s", err, reason, field)
	}
}
