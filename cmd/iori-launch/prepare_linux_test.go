// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestDecodeApprovedOwnerRootsPinsConfigAndCA(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	config := []byte(`{"version":1}`)
	digest := workloaddelivery.ProtectedMaterialDigest(config, ca)
	if roots, err := decodeApprovedOwnerRoots(config, ca, digest); err != nil || roots == nil {
		t.Fatalf("approved delivery material rejected: %v", err)
	}
	if _, err := decodeApprovedOwnerRoots(append(append([]byte(nil), config...), '\n'), ca, digest); err != errDeliveryDigest {
		t.Fatalf("changed configuration received delivery trust: %v", err)
	}
	if _, err := decodeApprovedOwnerRoots(config, append(append([]byte(nil), ca...), '\n'), digest); err != errDeliveryDigest {
		t.Fatalf("changed root received delivery trust: %v", err)
	}
	invalidCA := []byte("not a certificate")
	if _, err := decodeApprovedOwnerRoots(config, invalidCA, workloaddelivery.ProtectedMaterialDigest(config, invalidCA)); err != errDeliveryConfig {
		t.Fatalf("invalid pinned root was accepted: %v", err)
	}
}

func TestDecodeDeliveryConfig(t *testing.T) {
	config := workloaddelivery.FileConfig{
		Delivery: workloaddelivery.Config{Version: 1,
			Issuer: "https://kaname.test", SubjectTokenAudience: "iori:workload-profile", VaultAudience: "iori:openbao",
			KanameOrigin: "https://kaname.test", VaultOrigin: "https://openbao.test",
			Bindings: []workloaddelivery.Binding{{
				Reference: workloaddelivery.Reference{Path: "vault/data/config/example/1", Version: "9223372036854775807"},
				Kind:      "config", Key: "value", FileName: "app.json",
			}},
		},
		PodUIDFile:    workloaddelivery.InputMount + "/" + workloaddelivery.PodUIDFileName,
		AssertionFile: workloaddelivery.InputMount + "/" + workloaddelivery.TokenFileName,
		Protected:     &workloaddelivery.ProtectedOwner{Origin: "https://delivery.test", FederationTokenAudience: "https://kaname.test"},
	}
	encoded, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := decodeProtectedLauncherConfig(encoded)
	if err != nil || parsed.Delivery.Bindings[0] != config.Delivery.Bindings[0] {
		t.Fatalf("configuration failed to round trip: %v", err)
	}
	for _, tc := range []struct{ name, from, to string }{
		{"duplicate outer property", `"podUIDFile":`, `"podUIDFile":"/different", "podUIDFile":`},
		{"duplicate inner property", `"path":`, `"path":"vault/data/secret", "pa\u0074h":`},
		{"case-folded property", `"fileName":`, `"FileName":`},
		{"unknown property", `"path":`, `"unknown":true, "path":`},
		{"missing property", `"kind": "config",`, ``},
		{"trailing value", "\n}", "\n} {}"},
		{"null path", `"/run/iori/delivery/token"`, `null`},
		{"invalid Unicode", `"/run/iori/delivery/token"`, `"/run/iori/delivery/\uD800"`},
		{"unclean path", `"/run/iori/delivery/token"`, `"/run/iori/delivery/../token"`},
		{"legacy CA in protected profile", `"protected":`, `"kanameCAFile":"/run/iori/delivery/kaname-ca.pem", "protected":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(string(encoded), tc.from, tc.to, 1)
			if _, err := decodeProtectedLauncherConfig([]byte(raw)); err != errDeliveryConfig {
				t.Fatalf("expected generic configuration error, got %v", err)
			}
		})
	}
	legacy := config
	legacy.Protected = nil
	legacy.KanameCAFile = workloaddelivery.InputMount + "/" + workloaddelivery.KanameCAFileName
	legacy.VaultCAFile = workloaddelivery.InputMount + "/" + workloaddelivery.VaultCAFileName
	legacy.KanamePublicKeyFile = workloaddelivery.InputMount + "/" + workloaddelivery.SigningKeyFileName
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := workloaddelivery.DecodeFileConfig(raw)
	if err != nil || !stored.ApprovedPaths() {
		t.Fatalf("old profile is no longer identifiable for readback: %v", err)
	}
	if _, err := decodeProtectedLauncherConfig(raw); err != errDeliveryConfig {
		t.Fatalf("launcher accepted the former staged profile: %v", err)
	}
}

func TestProjectedDeliveryInputPinsRegularFile(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "..timestamp"), 0700); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, root, "..timestamp/token", []byte("test-assertion"))
	writeFixture(t, out, "outside", []byte("outside"))
	for _, link := range []struct{ name, target string }{
		{"..data", "..timestamp"}, {"token", "..data/token"}, {"escaped", filepath.Join("..", filepath.Base(out), "outside")},
		{"absolute", filepath.Join(out, "outside")},
	} {
		if err := os.Symlink(link.target, filepath.Join(root, link.name)); err != nil {
			t.Fatal(err)
		}
	}
	token := filepath.Join(root, "token")
	fd, err := openDeliveryInput(token, 128)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := os.Remove(filepath.Join(root, "..timestamp/token")); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, root, "..timestamp/token", []byte("rotated-assertion"))
	if raw, err := readPinnedFile(fd, 128); err != nil || string(raw) != "test-assertion" {
		t.Fatalf("pinned read did not use the originally resolved inode: %v", err)
	}
	if _, err := readDeliveryInput(token, 128); err != errDeliveryInput {
		t.Fatalf("accepted writable input mount: %v", err)
	}
	fifo := filepath.Join(root, "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{fifo, "/dev/null", root, filepath.Join(root, "escaped"), filepath.Join(root, "absolute")} {
		if _, err := openDeliveryInput(path, 128); err != errDeliveryInput {
			t.Fatalf("accepted unsafe input %s: %v", filepath.Base(path), err)
		}
	}
	if _, err := openDeliveryInput(token, 1); err != errDeliveryInput {
		t.Fatalf("accepted oversized projected input: %v", err)
	}
	writeFixture(t, root, "writable/token", []byte("test-assertion"))
	if err := os.Chmod(filepath.Join(root, "writable"), 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := openDeliveryInput(filepath.Join(root, "writable/token"), 128); err != errDeliveryInput {
		t.Fatalf("accepted writable directory outside a read-only mount boundary: %v", err)
	}
}

func TestPublishPreparedValuesAndRepeat(t *testing.T) {
	root := openDirectory(t, t.TempDir())
	prepared := filepath.Join(root.Name(), preparedDirectory)
	defer os.Chmod(prepared, 0700)
	values := []workloaddelivery.Value{{FileName: "app.json", Version: 9223372036854775807, Value: "line one\n🚀"},
		{FileName: "mode.json", Version: 1, Value: ""}}
	for range 2 {
		if err := publishPreparedBundle(root, values, prepareMarkerFixture()); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(root.Name())
	if err != nil || len(entries) != 1 || entries[0].Name() != preparedDirectory {
		t.Fatalf("unexpected entries after publication: %v, %v", entries, err)
	}
	info, err := os.Stat(prepared)
	if err != nil || info.Mode() != os.ModeDir|preparedDirMode {
		t.Fatalf("unexpected published directory mode: %v, %v", info, err)
	}
	for _, value := range values {
		path := filepath.Join(preparedDirectory, value.FileName)
		info, err := os.Stat(filepath.Join(root.Name(), path))
		if err != nil || info.Mode() != preparedFileMode {
			t.Fatalf("unexpected published file mode: %v, %v", info, err)
		}
		got, err := readValue(int(root.Fd()), binding{file: path, name: "VALUE", kvVersion: value.Version})
		if err != nil || got != value.Value {
			t.Fatalf("launcher could not read the prepared value: %v", err)
		}
	}
	changed := append([]workloaddelivery.Value(nil), values...)
	changed[0].Value = "changed"
	if err := publishPreparedBundle(root, changed, prepareMarkerFixture()); err != errPreparedConflict {
		t.Fatalf("accepted different fresh values: %v", err)
	}
	if err := publishPreparedBundle(root, values[:1], prepareMarkerFixture()); err != errPreparedConflict {
		t.Fatalf("accepted incomplete fresh set: %v", err)
	}
	if err := publishPreparedBundle(root, values, prepareMarkerFixture()); err != nil {
		t.Fatalf("conflict altered published values: %v", err)
	}
}

func TestPublishExplicitlyEmptyPreparedValues(t *testing.T) {
	t.Run("empty values and exact repeat", func(t *testing.T) {
		root := openDirectory(t, t.TempDir())
		prepared := filepath.Join(root.Name(), preparedDirectory)
		defer os.Chmod(prepared, 0700)
		if err := publishPreparedBundle(root, nil, prepareMarkerFixture()); err != errPreparedValues {
			t.Fatalf("accepted missing values: %v", err)
		}
		for range 2 {
			if err := publishPreparedBundle(root, []workloaddelivery.Value{}, prepareMarkerFixture()); err != nil {
				t.Fatal(err)
			}
		}
		entries, err := os.ReadDir(prepared)
		if err != nil || len(entries) != 1 || entries[0].Name() != workloaddelivery.PrepareMarkerFileName {
			t.Fatalf("an empty value set still requires a Prepare marker: %v, %v", entries, err)
		}
	})

	t.Run("existing values cannot be reused for an empty plan", func(t *testing.T) {
		root := openDirectory(t, t.TempDir())
		defer os.Chmod(filepath.Join(root.Name(), preparedDirectory), 0700)
		values := []workloaddelivery.Value{{FileName: "app.json", Version: 1, Value: "value"}}
		if err := publishPreparedBundle(root, values, prepareMarkerFixture()); err != nil {
			t.Fatal(err)
		}
		if err := publishPreparedBundle(root, []workloaddelivery.Value{}, prepareMarkerFixture()); err != errPreparedConflict {
			t.Fatalf("accepted unapproved files for an empty plan: %v", err)
		}
	})
}

func TestStagedPreparationCleansOwnFilesOnFailure(t *testing.T) {
	root := openDirectory(t, t.TempDir())
	value := workloaddelivery.Value{FileName: "app.json", Version: 1, Value: "value"}
	marker, err := workloaddelivery.EncodePrepareMarker(prepareMarkerFixture())
	if err != nil {
		t.Fatal(err)
	}
	if err := stagePreparedValues(int(root.Fd()), []workloaddelivery.Value{value, value}, marker); err != errPreparedValues {
		t.Fatalf("second staged file creation should fail: %v", err)
	}
	if entries, err := os.ReadDir(root.Name()); err != nil || len(entries) != 0 {
		t.Fatalf("partial preparation left entries: %v, %v", entries, err)
	}
	foreign := filepath.Join(root.Name(), preparedStage+"foreign")
	if err := os.Mkdir(foreign, 0700); err != nil {
		t.Fatal(err)
	}
	if err := publishPreparedBundle(root, []workloaddelivery.Value{value}, prepareMarkerFixture()); err != errPreparedStage {
		t.Fatalf("accepted a stranded stage: %v", err)
	}
	if entries, err := os.ReadDir(root.Name()); err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(foreign) {
		t.Fatalf("prep mutated a foreign entry: %v, %v", entries, err)
	}
	if err := os.Remove(foreign); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, root.Name(), "foreign.json", []byte("existing file"))
	if err := publishPreparedBundle(root, []workloaddelivery.Value{value}, prepareMarkerFixture()); err != errPreparedConflict {
		t.Fatalf("accepted a foreign output file: %v", err)
	}
	if raw, err := os.ReadFile(filepath.Join(root.Name(), "foreign.json")); err != nil || string(raw) != "existing file" {
		t.Fatalf("prep mutated a foreign file: %v", err)
	}
}

func TestProtectedBundlePublishesAndChecksExactAttempt(t *testing.T) {
	root := openDirectory(t, t.TempDir())
	prepared := filepath.Join(root.Name(), preparedDirectory)
	defer os.Chmod(prepared, 0700)
	marker := prepareMarkerFixture()
	if got, err := publishedPrepareAttempt(root, marker.Pod, false); got != "" || err != nil {
		t.Fatalf("new volume unexpectedly has a prior attempt: %q, %v", got, err)
	}
	values := []workloaddelivery.Value{{FileName: "app.json", Version: 1, Value: "sensitive value"}}
	for range 2 {
		if err := publishPreparedBundle(root, values, marker); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(prepared, workloaddelivery.PrepareMarkerFileName)
	info, err := os.Stat(path)
	if err != nil || info.Mode() != preparedFileMode {
		t.Fatalf("marker was not published with immutable value file permissions: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := workloaddelivery.EncodePrepareMarker(marker)
	if err != nil || string(raw) != string(want) {
		t.Fatal("published metadata differs from the exact redacted Prepare marker")
	}
	if got, err := publishedPrepareAttempt(root, marker.Pod, false); got != marker.AttemptID || err != nil {
		t.Fatalf("published attempt cannot be used for another authorization: %q, %v", got, err)
	}
	if got, err := publishedPrepareAttempt(root, marker.Pod, true); got != "" || err != errPreparedConflict {
		t.Fatalf("job recovered a marker without a durable receipt: %q, %v", got, err)
	}
	otherPod := marker.Pod
	otherPod.MaterialDigest = "sha256:" + strings.Repeat("c", 64)
	if got, err := publishedPrepareAttempt(root, otherPod, false); got != "" || err != errPreparedConflict {
		t.Fatalf("foreign material reused the published attempt: %q, %v", got, err)
	}
	changed := marker
	changed.AttemptID = "5effbc4f-c0c1-4637-a8ec-a62ff0614c0f"
	if err := publishPreparedBundle(root, values, changed); err != errPreparedConflict {
		t.Fatalf("a different attempt could replace the mounted marker: %v", err)
	}
	if err := publishPreparedBundle(root, values, workloaddelivery.PrepareMarker{}); err != errPreparedValues {
		t.Fatalf("a values-only batch matched a protected bundle: %v", err)
	}
	if got, err := readValue(int(root.Fd()), binding{file: preparedDirectory + "/app.json", name: "VALUE", kvVersion: 1}); err != nil ||
		got != values[0].Value {
		t.Fatalf("application could not read the unchanged value path: %v", err)
	}
}

func TestProtectedBundleRejectsMalformedPublishedMarker(t *testing.T) {
	root := openDirectory(t, t.TempDir())
	prepared := filepath.Join(root.Name(), preparedDirectory)
	defer os.Chmod(prepared, 0700)
	marker := prepareMarkerFixture()
	if err := publishPreparedBundle(root, []workloaddelivery.Value{}, marker); err != nil {
		t.Fatal(err)
	}
	names, err := os.ReadDir(prepared)
	if err != nil || len(names) != 1 || names[0].Name() != workloaddelivery.PrepareMarkerFileName {
		t.Fatalf("explicitly empty protected batch requires exactly one marker: %v", err)
	}
	path := filepath.Join(prepared, workloaddelivery.PrepareMarkerFileName)
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"version":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, preparedFileMode); err != nil {
		t.Fatal(err)
	}
	if got, err := publishedPrepareAttempt(root, marker.Pod, false); got != "" || err != errPreparedConflict {
		t.Fatalf("malformed marker permitted reuse: %q, %v", got, err)
	}
	if err := publishPreparedBundle(root, []workloaddelivery.Value{}, marker); err != errPreparedConflict {
		t.Fatalf("malformed mounted marker accepted as an exact repeat: %v", err)
	}
}

func TestProtectedBundleRejectsMarkerlessPreviousPreparation(t *testing.T) {
	root := openDirectory(t, t.TempDir())
	prepared := filepath.Join(root.Name(), preparedDirectory)
	if err := os.Mkdir(prepared, 0700); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(prepared, 0700)
	value := workloaddelivery.Value{FileName: "app.json", Version: 1, Value: "saved value"}
	raw, err := encodePreparedValue(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(prepared, value.FileName), raw, preparedFileMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(prepared, preparedDirMode); err != nil {
		t.Fatal(err)
	}
	marker := prepareMarkerFixture()
	if _, err := publishedPrepareAttempt(root, marker.Pod, false); err != errPreparedConflict {
		t.Fatalf("accepted an existing bundle without a Prepare marker: %v", err)
	}
	if err := publishPreparedBundle(root, []workloaddelivery.Value{value}, marker); err != errPreparedConflict {
		t.Fatalf("accepted previously staged values without the same Prepare marker: %v", err)
	}
}

func TestProtectedJobBundleRequiresTheSameReceiptDigest(t *testing.T) {
	root := openDirectory(t, t.TempDir())
	defer os.Chmod(filepath.Join(root.Name(), preparedDirectory), 0700)
	marker := prepareMarkerFixture()
	marker.ReceiptDigest = "sha256:" + strings.Repeat("d", 64)
	values := []workloaddelivery.Value{}
	if err := publishPreparedBundle(root, values, marker); err != nil {
		t.Fatal(err)
	}
	if got, err := publishedPrepareAttempt(root, marker.Pod, true); err != nil || got != marker.AttemptID {
		t.Fatalf("job lost its exact issued attempt: %q, %v", got, err)
	}
	if got, err := publishedPrepareAttempt(root, marker.Pod, false); err != errPreparedConflict || got != "" {
		t.Fatalf("deployment recovered a job-only marker: %q, %v", got, err)
	}
	withoutReceipt := marker
	withoutReceipt.ReceiptDigest = ""
	if err := publishPreparedBundle(root, values, withoutReceipt); err != errPreparedConflict {
		t.Fatalf("publication lost the job receipt: %v", err)
	}
	anotherReceipt := marker
	anotherReceipt.ReceiptDigest = "sha256:" + strings.Repeat("e", 64)
	if err := publishPreparedBundle(root, values, anotherReceipt); err != errPreparedConflict {
		t.Fatalf("another issued receipt replaced the original marker: %v", err)
	}
}

func prepareMarkerFixture() workloaddelivery.PrepareMarker {
	return workloaddelivery.PrepareMarker{Version: workloaddelivery.PrepareWireVersion,
		AttemptID: "b4c10313-839c-4da6-9d4a-549205cf952d", Pod: workloaddelivery.PrepareQuery{
			PodName: "job-worker-pod", PodUID: "8d273553-0c87-4a17-bb5f-256fc7e3342a", ProfileID: "profile",
			LaunchPlanDigest: "sha256:" + strings.Repeat("a", 64), MaterialDigest: "sha256:" + strings.Repeat("b", 64),
		},
	}
}

func TestPreparedRepeatRejectsUnsafeFiles(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(path, outside string) error
	}{
		{"writable", func(path, _ string) error { return os.Chmod(path, 0600) }},
		{"hardlinked", func(path, outside string) error { return os.Link(path, filepath.Join(outside, "foreign.json")) }},
		{"symlink", func(path, _ string) error {
			if err := os.Remove(path); err != nil {
				return err
			}
			return os.Symlink("elsewhere", path)
		}},
		{"fifo", func(path, _ string) error {
			if err := os.Remove(path); err != nil {
				return err
			}
			return unix.Mkfifo(path, preparedFileMode)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := openDirectory(t, t.TempDir())
			prepared := filepath.Join(root.Name(), preparedDirectory)
			defer os.Chmod(prepared, 0700)
			values := []workloaddelivery.Value{{FileName: "app.json", Version: 1, Value: "value"}}
			if err := publishPreparedBundle(root, values, prepareMarkerFixture()); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(prepared, 0700); err != nil {
				t.Fatal(err)
			}
			if err := tc.alter(filepath.Join(prepared, values[0].FileName), t.TempDir()); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(prepared, preparedDirMode); err != nil {
				t.Fatal(err)
			}
			if err := publishPreparedBundle(root, values, prepareMarkerFixture()); err != errPreparedConflict {
				t.Fatalf("accepted unsafe published value: %v", err)
			}
		})
	}
}
