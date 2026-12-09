// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

//go:build linux && amd64

package walauthority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	nativeObservationEnv    = "IORI_TEST_NATIVE_ETCD_DIR"
	nativeObservationPrefix = "/iori/" + testInstallation + "/observation"
	nativeObservationWriter = "iori-observation-writer"
)

func TestEtcdObservationJournalNative(t *testing.T) {
	bin := os.Getenv(nativeObservationEnv)
	if bin == "" {
		t.Skip("set " + nativeObservationEnv + " to the pinned Linux/amd64 etcd 3.7.4 distribution")
	}
	cluster := startNativeObservation(t, bin)
	first := cluster.journal(t, []int{0, 1, 2})
	second := cluster.journal(t, []int{1, 2, 0})
	admin := etcdserverpb.NewKVClient(cluster.admin.members[0].conn)
	writer := etcdserverpb.NewKVClient(first.reader.members[0].conn)
	original := testAdmission()
	originalRevision := putNativeAdmission(t, admin, original)
	input := sha256.Sum256([]byte("exact immutable step input"))
	result := sha256.Sum256([]byte("verified ordered owner results"))

	t.Run("native RBAC and separate member channels", func(t *testing.T) {
		for index, journal := range []*EtcdObservationJournal{first, second} {
			admission, err := journal.reader.CurrentAdmission(t.Context(), testInstallation)
			if err != nil || admission.Revision != originalRevision || admission.Generation != original.Generation ||
				journal.reader.members[journal.reader.preferred.Load()].id != cluster.members[index].id {
				t.Fatalf("reader %d did not reach its own pinned member and exact WAL admission: %+v, %v", index, admission, err)
			}
		}

		allowed := nativeObservationPrefix + "/writer-control"
		unrelated := nativeObservationPrefix + "-other/untouched"
		exact := func(key string) *etcdserverpb.RangeRequest {
			return &etcdserverpb.RangeRequest{Key: []byte(key)}
		}
		putNativeKey(t, admin, unrelated, []byte("neighbor"))
		putNativeKey(t, writer, allowed, []byte("scoped"))
		if got := readNativeKeys(t, writer, exact(allowed)); got.Count != 1 || string(got.Kvs[0].Value) != "scoped" {
			t.Fatal("the dedicated writer cannot read its own observation prefix")
		}
		for _, key := range []string{testAdmissionKey, unrelated} {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			_, err := writer.Put(ctx, &etcdserverpb.PutRequest{Key: []byte(key), Value: []byte("forbidden")})
			cancel()
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("write escaped native RBAC at %s: %v", key, err)
			}
		}
		for _, request := range []*etcdserverpb.RangeRequest{
			exact(unrelated), {Key: []byte(testAdmissionKey), RangeEnd: []byte(testAdmissionKey + "0")},
		} {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			_, err := writer.Range(ctx, request)
			cancel()
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("writer can read outside its exact WAL key or observation prefix: %v", err)
			}
		}
		if current := readNativeKeys(t, admin, exact(testAdmissionKey)); current.Count != 1 ||
			uint64(current.Kvs[0].ModRevision) != originalRevision ||
			!bytes.Equal(current.Kvs[0].Value, testEtcdRecord(t, original)) {
			t.Fatal("rejected writer changed the persistent admission")
		}
		if neighbor := readNativeKeys(t, admin, exact(unrelated)); neighbor.Count != 1 ||
			string(neighbor.Kvs[0].Value) != "neighbor" || neighbor.Kvs[0].Version != 1 {
			t.Fatal("rejected writer changed the unrelated key")
		}
	})

	t.Run("one durable claim and seal across replicas releases a reusable slot", func(t *testing.T) {
		opening := nativeOpening(t, 2)
		window := beginNativeObservation(t, first, opening)
		if _, err := second.Begin(t.Context(), opening, readNativeEpoch(t, second)); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("another replica took the occupied native slot: %v", err)
		}
		alternate := testAlternateOpening(opening, 1)
		if selected, err := second.BeginAny(t.Context(), []ObservationOpening{opening, alternate}, readNativeEpoch(t, second)); err != nil ||
			selected.ObservationOpening != alternate {
			t.Fatalf("the occupied native slot prevented opening a valid alternate: %v", err)
		}
		one := raceNativeObservation(t, first, second, func(journal *EtcdObservationJournal) (ObservationClaim, error) {
			return journal.Claim(t.Context(), window, 1, input, nil)
		})
		wrong := one
		wrong.ClaimedAt = one.ClaimedAt.Add(time.Nanosecond)
		if err := second.Confirm(t.Context(), window, wrong); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("different claim time could reserve a late check: %v", err)
		}
		raceNativeObservation(t, first, second, func(journal *EtcdObservationJournal) (struct{}, error) {
			return struct{}{}, journal.Confirm(t.Context(), window, one)
		})
		if _, err := second.Claim(t.Context(), window, 2, input, []ObservationClaim{wrong}); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("another claim time matched the native predecessor: %v", err)
		}
		two := claimNativeObservation(t, second, window, 2, input, one)
		claims := []ObservationClaim{one, two}
		raceNativeObservation(t, first, second, func(journal *EtcdObservationJournal) (struct{}, error) {
			return struct{}{}, journal.SealOnce(t.Context(), window, claims, result)
		})
		records := readNativeKeys(t, admin, nativeWindowRange(first, window))
		want := map[string][]byte{
			first.claimKey(window, 1):                   claimValue(one),
			first.claimKey(window, 1) + "/confirmation": claimValue(one),
			first.claimKey(window, 2):                   claimValue(two), first.sealKey(window): []byte(fmt.Sprintf("%x", result)),
		}
		if records.Count != int64(len(want)) {
			t.Fatalf("expected %d persisted native records, got %d", len(want), records.Count)
		}
		for _, record := range records.Kvs {
			if record.Lease != window.LeaseID || record.Version != 1 ||
				!bytes.Equal(record.Value, want[string(record.Key)]) {
				t.Fatalf("unexpected persisted native record at %s", record.Key)
			}
		}
		if err := first.SealOnce(t.Context(), window, claims, result); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("the sealed native window won a second CAS: %v", err)
		}
		// Reopen within the old operation deadline while its history is present.
		reopened := beginNativeObservation(t, second, opening)
		if reopened.ID == window.ID || reopened.LeaseID == window.LeaseID {
			t.Fatal("the freed native slot reused the old window identity")
		}
		if err := first.SealOnce(t.Context(), window, claims, result); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("the old seal could delete the replacement slot: %v", err)
		}
		if _, err := first.Claim(t.Context(), window, 1, input, nil); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("the old claim could use the replacement slot: %v", err)
		}
		if err := first.Confirm(t.Context(), window, one); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("the old late check could use the replacement slot: %v", err)
		}
		if got := readNativeKeys(t, admin, &etcdserverpb.RangeRequest{Key: []byte(second.windowKey(reopened))}); got.Count != 1 ||
			got.Kvs[0].Lease != reopened.LeaseID || !bytes.Equal(got.Kvs[0].Value, openingValue(reopened)) {
			t.Fatal("a losing transaction changed the replacement slot")
		}
		claimNativeObservation(t, second, reopened, 1, input)
		waitNativeWindowGone(t, admin, first, window)
		if err := first.SealOnce(t.Context(), window, claims, result); !errors.Is(err, ErrObservationInvalid) {
			t.Fatalf("expired native seal replay: %v", err)
		}
	})

	t.Run("lost native opening reply prevents alternate write", func(t *testing.T) {
		journal := cluster.journal(t, []int{0, 1, 2})
		opening := nativeOpening(t, 1)
		alternate := testAlternateOpening(opening, 1)
		epoch := readNativeEpoch(t, journal)
		transact := journal.txn
		attempts := 0
		journal.txn = func(ctx context.Context, request *etcdserverpb.TxnRequest, revision uint64) (bool, error) {
			attempts++
			applied, err := transact(ctx, request, revision)
			if applied && err == nil {
				return false, context.DeadlineExceeded
			}
			return applied, err
		}
		if window, err := journal.BeginAny(t.Context(), []ObservationOpening{opening, alternate}, epoch); !errors.Is(err, ErrObservationUnavailable) ||
			window != (ObservationWindow{}) || attempts != 1 {
			t.Fatalf("lost native acknowledgement allowed an alternate attempt: %d attempts, %v", attempts, err)
		}
		firstSlot := journal.windowKey(ObservationWindow{ObservationOpening: opening})
		if got := readNativeKeys(t, admin, &etcdserverpb.RangeRequest{Key: []byte(firstSlot)}); got.Count != 1 || got.Kvs[0].Lease <= 0 {
			t.Fatal("lost acknowledgement test did not retain its real leased opening")
		}
		secondSlot := journal.windowKey(ObservationWindow{ObservationOpening: alternate})
		if got := readNativeKeys(t, admin, &etcdserverpb.RangeRequest{Key: []byte(secondSlot)}); got.Count != 0 {
			t.Fatal("an uncertain opening created a second native slot")
		}
	})

	t.Run("changed admission and identical restored bytes cannot authorize the old window", func(t *testing.T) {
		epoch := readNativeEpoch(t, first)
		opening := nativeOpening(t, 3)
		window, err := first.Begin(t.Context(), opening, epoch)
		if err != nil {
			t.Fatal(err)
		}
		one := claimNativeObservation(t, first, window, 1, input)
		two := claimNativeObservation(t, second, window, 2, input, one)
		closed := Admission{InstallationID: testInstallation, Generation: original.Generation}
		closedRevision := putNativeAdmission(t, admin, closed)
		if closedRevision <= window.AdmissionRevision {
			t.Fatal("native admission was not advanced")
		}
		if _, err := second.Claim(t.Context(), window, 3, input, []ObservationClaim{one, two}); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("closed admission allowed an in-flight claim: %v", err)
		}
		if _, err := first.ReadEpoch(t.Context()); !errors.Is(err, ErrObservationUnavailable) {
			t.Fatalf("closed admission returned a usable native epoch: %v", err)
		}
		restoredRevision := putNativeAdmission(t, admin, original)
		if restoredRevision <= closedRevision {
			t.Fatal("restored admission must have a later native mod revision")
		}
		if _, err := second.Claim(t.Context(), window, 3, input, []ObservationClaim{one, two}); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("restored admission bytes allowed an old claim: %v", err)
		}
		if got := readNativeKeys(t, admin, nativeWindowRange(first, window)); got.Count != 3 {
			t.Fatalf("epoch rejection mutated the old window: %d records", got.Count)
		}
		freshOpening := nativeOpening(t, 1)
		freshOpening.Slot = 1
		stale := cluster.journal(t, []int{0, 1, 2})
		transact := stale.txn
		attempts := 0
		stale.txn = func(ctx context.Context, request *etcdserverpb.TxnRequest, revision uint64) (bool, error) {
			attempts++
			return transact(ctx, request, revision)
		}
		alternate := testAlternateOpening(freshOpening, 0)
		if _, err := stale.BeginAny(t.Context(), []ObservationOpening{freshOpening, alternate}, epoch); !errors.Is(err, ErrObservationConflict) ||
			attempts != 1 {
			t.Fatalf("restored admission bytes let BeginAny try another epoch: %d attempts, %v", attempts, err)
		}
		readyToSeal := beginNativeObservation(t, first, freshOpening)
		if readyToSeal.AdmissionRevision != restoredRevision {
			t.Fatal("the new opening did not bind the restored mod revision")
		}
		claim := claimNativeObservation(t, second, readyToSeal, 1, input)
		next := original
		next.Generation++
		putNativeAdmission(t, admin, next)
		if err := first.SealOnce(t.Context(), readyToSeal, []ObservationClaim{claim}, result); !errors.Is(err, ErrObservationConflict) {
			t.Fatalf("later admitted epoch allowed a stale seal: %v", err)
		}
		if got := readNativeKeys(t, admin, nativeWindowRange(first, readyToSeal)); got.Count != 2 {
			t.Fatalf("admission change let the stale seal reach storage: %d records", got.Count)
		}
	})

	t.Run("no seal without majority and no resurrection after native restart", func(t *testing.T) {
		opening := nativeOpening(t, 1)
		window := beginNativeObservation(t, first, opening)
		claim := claimNativeObservation(t, second, window, 1, input)
		cluster.stop(t, 1)
		cluster.stop(t, 2)
		if err := first.SealOnce(t.Context(), window, []ObservationClaim{claim}, result); !errors.Is(err, ErrObservationUnavailable) {
			t.Fatalf("one surviving member acknowledged a native seal: %v", err)
		}
		// A serializable local read is diagnostic only. It must not show a put
		// during the unavailable attempt and grants no authority to proceed.
		key := []byte(first.sealKey(window))
		if got := readNativeKeys(t, admin, &etcdserverpb.RangeRequest{Key: key, Serializable: true}); got.Count != 0 {
			t.Fatal("the minority already exposes an unacknowledged seal")
		}
		cluster.start(t, 1)
		cluster.start(t, 2)
		cluster.waitHealthy(t)
		cluster.verifyMembers(t)
		waitNativeWindowGone(t, admin, first, window)
		if err := second.SealOnce(t.Context(), window, []ObservationClaim{claim}, result); !errors.Is(err, ErrObservationInvalid) {
			t.Fatalf("the old window resurrected after restore: %v", err)
		}
		opening.Deadline = testOpening().Deadline
		fresh := beginNativeObservation(t, second, opening)
		confirmed := claimNativeObservation(t, first, fresh, 1, input)
		if err := second.SealOnce(t.Context(), fresh, []ObservationClaim{confirmed}, result); err != nil {
			t.Fatalf("restored quorum could not accept a fresh window: %v", err)
		}
	})
}

func nativeOpening(t *testing.T, steps uint16) ObservationOpening {
	t.Helper()
	opening := testOpening()
	opening.Partition = sha256.Sum256([]byte(t.Name()))
	opening.Steps = steps
	return opening
}

func readNativeEpoch(t *testing.T, journal *EtcdObservationJournal) ObservationEpoch {
	t.Helper()
	epoch, err := journal.ReadEpoch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return epoch
}

func beginNativeObservation(t *testing.T, journal *EtcdObservationJournal, opening ObservationOpening) ObservationWindow {
	t.Helper()
	window, err := journal.Begin(t.Context(), opening, readNativeEpoch(t, journal))
	if err != nil {
		t.Fatal(err)
	}
	return window
}

func claimNativeObservation(t *testing.T, journal *EtcdObservationJournal, window ObservationWindow, step uint16,
	input [sha256.Size]byte, predecessors ...ObservationClaim) ObservationClaim {
	t.Helper()
	claim, err := journal.Claim(t.Context(), window, step, input, predecessors)
	if err != nil {
		t.Fatal(err)
	}
	return claim
}

func raceNativeObservation[T any](t *testing.T, first, second *EtcdObservationJournal,
	attempt func(*EtcdObservationJournal) (T, error)) T {
	t.Helper()
	var wg sync.WaitGroup
	results := make(chan T, 2)
	for _, journal := range []*EtcdObservationJournal{first, second} {
		wg.Go(func() {
			value, err := attempt(journal)
			if err == nil {
				results <- value
			} else if !errors.Is(err, ErrObservationConflict) {
				t.Errorf("another replica returned an unexpected CAS result: %v", err)
			}
		})
	}
	wg.Wait()
	if len(results) != 1 {
		t.Fatalf("expected one native CAS winner, got %d", len(results))
	}
	return <-results
}

func nativeWindowRange(journal *EtcdObservationJournal, window ObservationWindow) *etcdserverpb.RangeRequest {
	key := journal.windowKey(window)
	return &etcdserverpb.RangeRequest{Key: []byte(key), RangeEnd: []byte(key + "0")}
}

func waitNativeWindowGone(t *testing.T, admin etcdserverpb.KVClient, journal *EtcdObservationJournal, window ObservationWindow) {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	for {
		if got := readNativeKeys(t, admin, nativeWindowRange(journal, window)); got.Count == 0 {
			return
		}
		if time.Now().After(deadline) || t.Context().Err() != nil {
			t.Fatal("the real etcd lease did not delete the old observation records")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func readNativeKeys(t *testing.T, kv etcdserverpb.KVClient, request *etcdserverpb.RangeRequest) *etcdserverpb.RangeResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	reply, err := kv.Range(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

func putNativeAdmission(t *testing.T, admin etcdserverpb.KVClient, admission Admission) uint64 {
	t.Helper()
	return putNativeKey(t, admin, testAdmissionKey, testEtcdRecord(t, admission))
}

func putNativeKey(t *testing.T, kv etcdserverpb.KVClient, key string, value []byte) uint64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	response, err := kv.Put(ctx, &etcdserverpb.PutRequest{Key: []byte(key), Value: value})
	if err != nil {
		t.Fatal(err)
	}
	return uint64(response.Header.Revision)
}

type nativeObservationCluster struct {
	etcd, etcdctl            string
	work, caPath, peerCAPath string
	root                     nativeObservationTLS
	writer                   nativeObservationTLS
	ca                       authorityTestCA
	members                  [3]nativeObservationMember
	clusterID                uint64
	initial                  string
	admin                    *EtcdAdmissionReader
}

type nativeObservationTLS struct {
	cert, key string
	tls       tls.Certificate
}

type nativeObservationMember struct {
	clientURL, peerURL string
	server, peer       nativeObservationTLS
	id                 uint64
	process            *exec.Cmd
	done               chan error
}

func startNativeObservation(t *testing.T, dir string) *nativeObservationCluster {
	t.Helper()
	if !filepath.IsAbs(dir) {
		t.Fatal(nativeObservationEnv + " requires an absolute distribution path")
	}
	fixture := &nativeObservationCluster{
		work: t.TempDir(), ca: newAuthorityTestCA(t),
		etcd: filepath.Join(dir, "etcd"), etcdctl: filepath.Join(dir, "etcdctl"),
	}
	pinNativeBinary(t, fixture.etcd, "6fcf4a133e477a2340c59a287461b4988f0ed5c7559ff4750a8695ac41ae5a2a")
	pinNativeBinary(t, fixture.etcdctl, "ff8e0deff16e6c4cb982f5b7dd473fed0d3972355363317b106ec9cd5f8666b0")
	fixture.caPath = filepath.Join(fixture.work, "client-ca.pem")
	writeNativePEM(t, fixture.caPath, "CERTIFICATE", fixture.ca.cert.Raw)
	peerCA := newAuthorityTestCA(t)
	fixture.peerCAPath = filepath.Join(fixture.work, "peer-ca.pem")
	writeNativePEM(t, fixture.peerCAPath, "CERTIFICATE", peerCA.cert.Raw)
	fixture.root = fixture.issue(t, fixture.ca, "root", x509.ExtKeyUsageClientAuth)
	fixture.writer = fixture.issue(t, fixture.ca, nativeObservationWriter, x509.ExtKeyUsageClientAuth)
	addresses := reserveNativeAddresses(t, 6)
	initial := make([]string, len(fixture.members))
	for i := range fixture.members {
		member := &fixture.members[i]
		member.clientURL, member.peerURL = "https://"+addresses[i], "https://"+addresses[i+3]
		member.server = fixture.issue(t, fixture.ca, fmt.Sprintf("server-%d", i), x509.ExtKeyUsageServerAuth)
		member.peer = fixture.issue(t, peerCA, fmt.Sprintf("peer-%d", i), x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
		initial[i] = fmt.Sprintf("observation-%d=%s", i, member.peerURL)
	}
	fixture.initial = strings.Join(initial, ",")
	t.Cleanup(func() {
		for i := range fixture.members {
			fixture.stop(t, i)
		}
		if t.Failed() {
			for i := range fixture.members {
				// Never print credentials or configuration. Only bounded daemon diagnostics.
				raw, _ := os.ReadFile(filepath.Join(fixture.work, fmt.Sprintf("member-%d.log", i)))
				t.Logf("native etcd member %d log tail:\n%s", i, raw[max(0, len(raw)-1600):])
			}
		}
	})
	for i := range fixture.members {
		fixture.start(t, i)
	}
	fixture.waitHealthy(t)
	fixture.verifyMembers(t)

	fixture.mustControl(t, "user", "add", "root", "--no-password")
	fixture.mustControl(t, "user", "grant-role", "root", "root")
	fixture.mustControl(t, "user", "add", nativeObservationWriter, "--no-password")
	fixture.mustControl(t, "role", "add", "observations")
	fixture.mustControl(t, "role", "grant-permission", "observations", "read", testAdmissionKey)
	fixture.mustControl(t, "role", "grant-permission", "observations", "readwrite", nativeObservationPrefix+"/", "--prefix")
	fixture.mustControl(t, "user", "grant-role", nativeObservationWriter, "observations")
	fixture.mustControl(t, "auth", "enable")
	fixture.admin = mustTestEtcdReader(t, fixture.config(fixture.root.tls, []int{0}))
	return fixture
}

func pinNativeBinary(t *testing.T, path, expected string) {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil || fmt.Sprintf("%x", hash.Sum(nil)) != expected {
		t.Fatalf("unexpected digest for pinned %s: %v", filepath.Base(path), err)
	}
	t.Logf("pinned %s SHA-256 %s", filepath.Base(path), expected)
}

func reserveNativeAddresses(t *testing.T, count int) []string {
	t.Helper()
	listeners := make([]net.Listener, 0, count)
	defer func() {
		for _, listener := range listeners {
			_ = listener.Close()
		}
	}()
	addresses := make([]string, 0, count)
	for range count {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, listener)
		addresses = append(addresses, listener.Addr().String())
	}
	return addresses
}

func (f *nativeObservationCluster) issue(t *testing.T, ca authorityTestCA, name string, usages ...x509.ExtKeyUsage) nativeObservationTLS {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages,
	}
	template.Subject.CommonName = name
	if slices.Contains(usages, x509.ExtKeyUsageServerAuth) {
		template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, public, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certificate := nativeObservationTLS{
		cert: filepath.Join(f.work, name+".crt"), key: filepath.Join(f.work, name+".key"),
		tls: tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: private},
	}
	writeNativePEM(t, certificate.cert, "CERTIFICATE", der)
	writeNativePEM(t, certificate.key, "PRIVATE KEY", key)
	return certificate
}

func writeNativePEM(t *testing.T, path, kind string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *nativeObservationCluster) start(t *testing.T, i int) {
	t.Helper()
	m := &f.members[i]
	name := fmt.Sprintf("observation-%d", i)
	log, err := os.OpenFile(filepath.Join(f.work, fmt.Sprintf("member-%d.log", i)), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd := exec.Command(f.etcd, "--name", name, "--data-dir", filepath.Join(f.work, name),
		"--listen-client-urls", m.clientURL, "--advertise-client-urls", m.clientURL,
		"--listen-peer-urls", m.peerURL, "--initial-advertise-peer-urls", m.peerURL,
		"--initial-cluster-token", filepath.Base(f.work), "--initial-cluster", f.initial,
		"--cert-file", m.server.cert, "--key-file", m.server.key, "--trusted-ca-file", f.caPath, "--client-cert-auth=true",
		"--peer-cert-file", m.peer.cert, "--peer-key-file", m.peer.key, "--peer-trusted-ca-file", f.peerCAPath, "--peer-client-cert-auth=true",
		"--enable-grpc-gateway=false")
	cmd.Dir, cmd.Env = f.work, []string{"PATH=/usr/bin:/bin", "GOMAXPROCS=2"}
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	m.process = cmd
	m.done = make(chan error, 1)
	done := m.done
	go func() { done <- cmd.Wait() }()
}

func (f *nativeObservationCluster) stop(t *testing.T, i int) {
	t.Helper()
	m := &f.members[i]
	if m.process == nil {
		return
	}
	if err := m.process.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Errorf("stop owned etcd member %d: %v", i, err)
	}
	select {
	case <-m.done:
	case <-time.After(3 * time.Second):
		t.Errorf("owned etcd member %d did not exit", i)
	}
	m.process = nil
}

func (f *nativeObservationCluster) control(ctx context.Context, args ...string) ([]byte, error) {
	urls := []string{f.members[0].clientURL, f.members[1].clientURL, f.members[2].clientURL}
	base := []string{"--endpoints", strings.Join(urls, ","), "--cacert", f.caPath,
		"--cert", f.root.cert, "--key", f.root.key, "--dial-timeout=850ms", "--command-timeout=2s"}
	cmd := exec.CommandContext(ctx, f.etcdctl, append(base, args...)...)
	cmd.Dir, cmd.Env = f.work, []string{"PATH=/usr/bin:/bin", "GOMAXPROCS=2"}
	out, err := cmd.Output()
	var failure *exec.ExitError
	if errors.As(err, &failure) {
		return failure.Stderr, err
	}
	return out, err
}

func (f *nativeObservationCluster) mustControl(t *testing.T, args ...string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	out, err := f.control(ctx, args...)
	if err != nil {
		t.Fatalf("etcdctl %s failed: %v\n%s", args, err, out)
	}
	return out
}

func (f *nativeObservationCluster) waitHealthy(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	for {
		out, err := f.control(ctx, "endpoint", "health")
		if err == nil {
			return
		}
		if ctx.Err() != nil {
			t.Fatalf("native etcd quorum did not become healthy: %v\n%s", err, out)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (f *nativeObservationCluster) verifyMembers(t *testing.T) {
	t.Helper()
	var members []struct {
		Endpoint string
		Status   struct {
			Header struct {
				Cluster uint64 `json:"cluster_id"`
				Member  uint64 `json:"member_id"`
			}
			Leader uint64
		}
	}
	if err := json.Unmarshal(f.mustControl(t, "--write-out=json", "endpoint", "status"), &members); err != nil ||
		len(members) != len(f.members) {
		t.Fatalf("invalid native member list: %v", err)
	}
	if f.clusterID == 0 {
		f.clusterID = members[0].Status.Header.Cluster
	}
	seen := make(map[uint64]bool, len(members))
	leader := members[0].Status.Leader
	for _, report := range members {
		cluster, id := report.Status.Header.Cluster, report.Status.Header.Member
		index := slices.IndexFunc(f.members[:], func(member nativeObservationMember) bool { return member.clientURL == report.Endpoint })
		if cluster == 0 || cluster != f.clusterID || id == 0 || seen[id] || index < 0 ||
			report.Status.Leader != leader || (f.members[index].id != 0 && f.members[index].id != id) {
			t.Fatal("native member identity, leader or cluster pin changed")
		}
		seen[id], f.members[index].id = true, id
	}
	if !seen[leader] {
		t.Fatal("etcd reported a leader outside the isolated cluster")
	}
	t.Logf("verified native mTLS quorum %x with %d distinct members", f.clusterID, len(members))
}

func (f *nativeObservationCluster) config(certificate tls.Certificate, order []int) EtcdConfig {
	config := EtcdConfig{
		InstallationID: testInstallation, Key: testAdmissionKey, ClusterID: strconv.FormatUint(f.clusterID, 16),
		RootCAs: f.ca.roots, ClientCertificate: certificate, Timeout: 1500 * time.Millisecond,
	}
	for _, index := range order {
		m := f.members[index]
		config.Endpoints = append(config.Endpoints, EtcdEndpoint{
			Address: strings.TrimPrefix(m.clientURL, "https://"), MemberID: strconv.FormatUint(m.id, 16),
			CertificateSHA256: sha256.Sum256(m.server.tls.Certificate[0]),
		})
	}
	return config
}

func (f *nativeObservationCluster) journal(t *testing.T, order []int) *EtcdObservationJournal {
	t.Helper()
	journal, err := NewEtcdObservationJournal(f.config(f.writer.tls, order), nativeObservationPrefix, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	return journal
}
