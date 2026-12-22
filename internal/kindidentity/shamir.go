// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
)

const (
	OpenBaoServerName      = "openbao.prt-openbao.svc.cluster.local"
	OpenBaoBootstrapOrigin = "https://127.0.0.1:8216"

	openBaoNamespace   = "prt-openbao"
	shamirName         = "openbao-shamir"
	unsealStateMap     = "openbao-unseal-state"
	unsealSecretUID    = "iori.pro-robotech.io/shamir-secret-uid"
	unsealClusterFile  = "cluster-id"
	unsealDirectory    = "/var/run/iori/openbao-unseal"
	secretCollection   = "/api/v1/namespaces/" + openBaoNamespace + "/secrets"
	shamirPath         = secretCollection + "/" + shamirName
	shamirOwnerLabel   = "app.kubernetes.io/managed-by"
	shamirOwner        = "iori-openbao"
	shamirVersion      = "iori.pro-robotech.io/shamir-format"
	shamirPhase        = "iori.pro-robotech.io/shamir-bootstrap"
	shamirAttempt      = "iori.pro-robotech.io/shamir-attempt"
	shamirCluster      = "iori.pro-robotech.io/openbao-cluster"
	shares             = 5
	threshold          = 3
	shamirFieldManager = "iori-openbao-shamir-bootstrap"
)

type baoClient struct {
	origin string
	http   *http.Client
}

type baoStatus struct {
	Type        string `json:"type"`
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
	Threshold   int    `json:"t"`
	Shares      int    `json:"n"`
	Cluster     string `json:"cluster_id"`
}

func configuredKindPKIProfile() (kindPKIProfile, error) {
	switch os.Getenv(ioriCertificateProfileEnv) {
	case "", ioriBaseCertificateProfile:
		return unifiedKindPKIProfile, nil
	case ioriDatabaseCertificateProfile:
		return databaseKindPKIProfile, nil
	default:
		return 0, errors.New("unsupported unified OpenBao certificate profile")
	}
}

func requireTrustManagerProfile(source publishedConfigMap, profile kindPKIProfile) error {
	selection, annotated := source.Metadata.Annotations[trustManagerProfileAnnotation]
	if (profile == databaseKindPKIProfile && selection == ioriDatabaseCertificateProfile) ||
		(profile == unifiedKindPKIProfile && !annotated) {
		return nil
	}
	return errors.New("OpenBao and trust-manager certificate profiles differ")
}

// OpenBaoPostStart consumes the kubelet projection and contacts only the
// loopback listener. The controller owns all Kubernetes reads and writes.
func OpenBaoPostStart(ctx context.Context) error {
	return postStartWithProjection(ctx, OpenBaoBootstrapOrigin, "/etc/iory-tls/tls.crt", unsealDirectory)
}

// OpenBao loads the TLS pair before its file watcher records the first
// digest. Confirm the projected leaf after the listener has answered, even
// on a fresh store. If rotation raced startup, retry only the unauthenticated
// status read. A persistently stale listener fails the bounded postStart hook
// so kubelet can restart it. A share submission is never replayed here.
func postStartWithProjection(ctx context.Context, origin, certFile, dir string) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		leaf, err := readBootstrapLeaf(certFile, time.Now())
		if err != nil {
			return err
		}
		bao, err := openBootstrapListener(origin, leaf, "")
		if err != nil {
			return err
		}
		if _, err := bao.status(ctx); err == nil {
			current, err := readBootstrapLeaf(certFile, time.Now())
			if err == nil && current.Equal(leaf) {
				defer bao.http.CloseIdleConnections()
				return bao.restore(ctx, dir)
			}
		}
		bao.http.CloseIdleConnections()
		select {
		case <-ctx.Done():
			return errors.New("OpenBao local TLS listener did not converge to the projected certificate")
		case <-ticker.C:
		}
	}
}

func (b baoClient) waitSealStatus(ctx context.Context) (baoStatus, error) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		s, err := b.status(ctx)
		if err == nil {
			return s, nil
		}
		select {
		case <-ctx.Done():
			return baoStatus{}, errors.Join(errors.New("OpenBao did not become ready for Shamir status"), err)
		case <-ticker.C:
		}
	}
}

func canonicalUnsealID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

// A cold start has no receipt. In particular, the hook must not unseal with
// pending shares while the controller is establishing the initial trust.
// If a restart sees a stale projection, the startup probe keeps the sealed
// server out of service until kubelet retries with the completed projection.
func (b baoClient) restore(ctx context.Context, dir string) error {
	cluster, err := readProjected(filepath.Join(dir, unsealClusterFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !canonicalUnsealID(string(cluster)) {
		return errors.New("invalid projected OpenBao cluster identity")
	}
	s, err := b.waitSealStatus(ctx)
	if err != nil {
		return err
	}
	if !s.Initialized {
		return errors.New("the existing Shamir Secret requires initialized storage")
	}
	if s.Sealed {
		data := make(projectedFiles, threshold)
		defer data.wipe()
		for i := range threshold {
			name := shareName(i)
			raw, err := readProjectedShare(filepath.Join(dir, name))
			if err != nil {
				return err
			}
			data[name] = raw
		}
		if !validShareSet(data, threshold) {
			return errors.New("expected three distinct projected Shamir shares")
		}
		s, err = b.submitShares(ctx, s, data)
		if err != nil {
			return err
		}
	}
	return verifyShamirCluster(s, string(cluster))
}

func readProjectedShare(path string) ([]byte, error) {
	invalid := errors.New("expected three distinct projected Shamir shares")
	file, err := os.Open(path)
	if err != nil {
		return nil, invalid
	}
	defer file.Close()
	// Read the exact fixed-width value, with one byte for rejecting trailing data.
	raw := make([]byte, 34)
	n, err := io.ReadFull(file, raw)
	if n != 33 || !errors.Is(err, io.ErrUnexpectedEOF) {
		clear(raw)
		return nil, invalid
	}
	return raw[:n], nil
}

func (api *kubernetesAPI) publishUnsealState(ctx context.Context, record projectionSecret) error {
	cluster := record.Metadata.Annotations[shamirCluster]
	if !completedShamirSecret(record) || !canonicalUnsealID(record.Metadata.UID) || !canonicalUnsealID(cluster) {
		return errors.New("cannot publish an incomplete OpenBao storage identity")
	}
	return api.sealPublicTrust(ctx, unsealStateMap, map[string]string{unsealClusterFile: cluster},
		map[string]string{unsealSecretUID: record.Metadata.UID})
}

func completedShamirSecret(record projectionSecret) bool {
	return record.Immutable && validShares(record.Data) && record.Metadata.Annotations[shamirPhase] == "ready" &&
		record.Metadata.Annotations[shamirAttempt] != "" && record.Metadata.Annotations[shamirCluster] != ""
}

func verifyShamirCluster(s baoStatus, expected string) error {
	if s.Sealed || s.Cluster == "" || s.Cluster != expected {
		return errors.New("Shamir Secret belongs to different OpenBao storage")
	}
	return nil
}

var errBaoReplyLost = errors.New("local OpenBao listener unavailable")

// Only a possible lost reply may be resolved through an operation-specific
// readback. A rejected certificate or a definitive HTTP error is never one.
func possibleLostReply(err error) bool {
	var failure net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		(errors.As(err, &failure) && failure.Timeout())
}

// Never return the HTTP payload or transport diagnostics. The init and
// unseal exchanges may contain root authority or individual Shamir shares.
func (b baoClient) call(ctx context.Context, method, path, token string, body []byte, out any) error {
	request, err := http.NewRequestWithContext(ctx, method, b.origin+"/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid OpenBao request")
	}
	if token != "" {
		request.Header.Set("X-Vault-Token", token)
	}
	request.Header.Set("Content-Type", "application/json")
	res, err := b.http.Do(request)
	if err != nil {
		if ctx.Err() == nil && possibleLostReply(err) {
			return fmt.Errorf("%w for %s", errBaoReplyLost, path)
		}
		return fmt.Errorf("local OpenBao listener unavailable for %s", path)
	}
	defer res.Body.Close()
	if method == http.MethodGet && path == FoundationKVConfigPath && res.StatusCode == http.StatusBadRequest {
		return errFoundationNotReady
	}
	if res.StatusCode == http.StatusBadRequest && method == http.MethodPost &&
		strings.HasPrefix(path, "sys/policies/acl/bao-") && issuerPolicyExists(res.Body) {
		return errIssuerPolicyExists
	}
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNoContent {
		return fmt.Errorf("OpenBao %s returned HTTP %d", path, res.StatusCode)
	}
	if out == nil {
		// Small success responses (e.g. unseal status) can reuse the
		// connection. A drain error cannot undo an accepted write.
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 8<<10))
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxJSON+1))
	defer clear(raw)
	if err != nil || len(raw) > maxJSON || json.Unmarshal(raw, out) != nil {
		return fmt.Errorf("invalid OpenBao response for %s", path)
	}
	return nil
}

func (b baoClient) status(ctx context.Context) (baoStatus, error) {
	var s baoStatus
	err := b.call(ctx, http.MethodGet, "sys/seal-status", "", nil, &s)
	if err != nil {
		return s, err
	}
	if s.Type != "shamir" || (s.Initialized && (s.Threshold != threshold || s.Shares != shares)) {
		return s, errors.New("OpenBao must use the 3-of-5 Shamir seal")
	}
	return s, nil
}

func (api *kubernetesAPI) readShares(ctx context.Context) (projectionSecret, error) {
	var s projectionSecret
	if err := api.get(ctx, shamirPath, &s); err != nil {
		s.Data.wipe()
		return projectionSecret{}, err
	}
	m := s.Metadata
	if s.Kind != "Secret" || s.APIVersion != "v1" || s.Type != "Opaque" || m.Name != shamirName || m.Namespace != openBaoNamespace ||
		m.UID == "" || m.ResourceVersion == "" || m.DeletionTimestamp != nil || m.Labels[shamirOwnerLabel] != shamirOwner ||
		m.Annotations[shamirVersion] != "1" || len(m.OwnerReferences) != 0 {
		s.Data.wipe()
		return projectionSecret{}, errors.New("unexpected owner, type or version for the OpenBao Shamir Secret")
	}
	return s, nil
}

func shamirReservation(format string) ([]byte, error) {
	payload, err := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
		"metadata": map[string]any{
			"name": shamirName, "namespace": openBaoNamespace,
			"labels":      map[string]string{shamirOwnerLabel: shamirOwner},
			"annotations": map[string]string{shamirVersion: format},
		},
	})
	if err != nil {
		return nil, errors.New("could not prepare the Shamir Secret reservation")
	}
	return payload, nil
}

func (api *kubernetesAPI) reserveShares(ctx context.Context) (projectionSecret, error) {
	probe, err := shamirReservation("admission-probe")
	if err != nil {
		return projectionSecret{}, err
	}
	if err := api.waitShamirAdmission(ctx, probe); err != nil {
		return projectionSecret{}, err
	}
	payload, err := shamirReservation("1")
	if err != nil {
		return projectionSecret{}, err
	}
	var created projectionSecret
	endpoint := api.origin
	endpoint.Path = shamirPath
	endpoint.RawQuery = url.Values{"fieldManager": {shamirFieldManager}}.Encode()
	_, writeErr := api.requestAt(ctx, http.MethodPatch, endpoint, "application/apply-patch+yaml", http.StatusCreated, payload, &created)
	defer created.Data.wipe()
	// Read back even on a create conflict or if the server committed before disconnecting.
	saved, err := api.readShares(ctx)
	if err != nil || (writeErr == nil && saved.Metadata.UID != created.Metadata.UID) {
		saved.Data.wipe()
		return projectionSecret{}, errors.Join(errors.New("could not confirm the Shamir Secret reservation"), writeErr, err)
	}
	return saved, nil
}

func (api *kubernetesAPI) claimShares(ctx context.Context, current projectionSecret) (projectionSecret, error) {
	if current.Immutable || len(current.Data) != 0 || current.Metadata.Annotations[shamirPhase] != "" ||
		current.Metadata.Annotations[shamirAttempt] != "" || current.Metadata.Annotations[shamirCluster] != "" {
		return projectionSecret{}, errors.New("refusing to initialize OpenBao over an existing or claimed Shamir Secret")
	}
	var id [16]byte
	rand.Read(id[:])
	attempt := hex.EncodeToString(id[:])
	payload, err := json.Marshal(map[string]any{"metadata": map[string]any{
		"uid": current.Metadata.UID, "resourceVersion": current.Metadata.ResourceVersion,
		"annotations": map[string]string{shamirPhase: "initializing", shamirAttempt: attempt},
	}})
	if err != nil {
		return projectionSecret{}, errors.New("could not prepare the Shamir Secret claim")
	}
	writeErr := api.request(ctx, http.MethodPatch, shamirPath, payload, nil)
	saved, err := api.readShares(ctx)
	if err != nil || saved.Metadata.UID != current.Metadata.UID || saved.Metadata.ResourceVersion == current.Metadata.ResourceVersion ||
		saved.Immutable || len(saved.Data) != 0 || saved.Metadata.Annotations[shamirPhase] != "initializing" ||
		saved.Metadata.Annotations[shamirAttempt] != attempt || saved.Metadata.Annotations[shamirCluster] != "" {
		saved.Data.wipe()
		return projectionSecret{}, errors.Join(errors.New("could not confirm exclusive OpenBao initialization"), writeErr, err)
	}
	return saved, nil
}

func shareName(i int) string { return fmt.Sprintf("share-%d", i+1) }

func validShares(data projectedFiles) bool {
	return validShareSet(data, shares)
}

func validShareSet(data projectedFiles, count int) bool {
	if len(data) != count {
		return false
	}
	for i := range count {
		k := data[shareName(i)]
		if len(k) != 33 {
			return false
		}
		for j := 0; j < i; j++ {
			prior := data[shareName(j)]
			if bytes.Equal(prior, k) || prior[len(prior)-1] == k[len(k)-1] {
				return false
			}
		}
	}
	return true
}

// First seal the five raw shares atomically, then unseal the service. Only
// metadata can change after this point. A lost reply is resolved by rereading
// the same Secret UID. No retry ever repeats sys/init.
func (api *kubernetesAPI) recordShares(ctx context.Context, current projectionSecret, data projectedFiles, cluster string) (projectionSecret, error) {
	phase := "pending"
	if cluster != "" {
		phase = "ready"
	}
	for {
		annotations := map[string]string{shamirPhase: phase}
		if cluster != "" {
			annotations[shamirCluster] = cluster
		}
		obj := map[string]any{"metadata": map[string]any{"uid": current.Metadata.UID, "resourceVersion": current.Metadata.ResourceVersion, "annotations": annotations}}
		if cluster == "" {
			obj["immutable"] = true
			obj["data"] = data
		}
		payload, err := json.Marshal(obj)
		if err != nil {
			return projectionSecret{}, errors.New("cannot serialize the Shamir Secret update")
		}
		_ = api.request(ctx, http.MethodPatch, shamirPath, payload, nil)
		clear(payload)
		s, err := api.readShares(ctx)
		if err == nil {
			if s.Metadata.UID != current.Metadata.UID {
				s.Data.wipe()
				return projectionSecret{}, errors.New("OpenBao Shamir Secret was replaced")
			}
			if s.Immutable && s.Metadata.ResourceVersion != current.Metadata.ResourceVersion &&
				s.Metadata.Annotations[shamirPhase] == phase && s.Metadata.Annotations[shamirCluster] == cluster &&
				s.Metadata.Annotations[shamirAttempt] == current.Metadata.Annotations[shamirAttempt] && maps.EqualFunc(s.Data, data, bytes.Equal) {
				return s, nil
			}
			unmodified := s.Immutable == current.Immutable && maps.Equal(s.Metadata.Annotations, current.Metadata.Annotations) &&
				maps.Equal(s.Metadata.Labels, current.Metadata.Labels) && maps.EqualFunc(s.Data, current.Data, bytes.Equal)
			s.Data.wipe()
			if !unmodified {
				return projectionSecret{}, errors.New("contradictory Shamir Secret update")
			}
			current.Metadata.ResourceVersion = s.Metadata.ResourceVersion
		} else if errors.Is(err, errKubernetesNotFound) {
			return projectionSecret{}, errors.New("OpenBao Shamir Secret disappeared")
		}
		select {
		case <-ctx.Done():
			return projectionSecret{}, errors.New("could not confirm the Shamir Secret")
		case <-time.After(time.Second):
		}
	}
}

func (b baoClient) unseal(ctx context.Context, data projectedFiles) (baoStatus, error) {
	if !validShares(data) {
		return baoStatus{}, errors.New("expected five distinct Shamir shares")
	}
	s, err := b.status(ctx)
	if err != nil {
		return s, err
	}
	if !s.Initialized {
		return s, errors.New("the existing Shamir Secret requires initialized storage")
	}
	return b.submitShares(ctx, s, data)
}

func (b baoClient) submitShares(ctx context.Context, s baoStatus, data projectedFiles) (baoStatus, error) {
	for i := 0; s.Sealed && i < len(data); i++ {
		raw := data[shareName(i)]
		body := make([]byte, 0, 10+hex.EncodedLen(len(raw)))
		body = append(body, `{"key":"`...)
		body = hex.AppendEncode(body, raw)
		body = append(body, '"', '}')
		err := b.call(ctx, http.MethodPut, "sys/unseal", "", body, nil)
		clear(body)
		if err != nil {
			return s, err
		}
		s, err = b.status(ctx)
		if err != nil {
			return s, err
		}
	}
	if s.Sealed || s.Cluster == "" {
		return s, errors.New("could not confirm OpenBao unseal")
	}
	return s, nil
}

type initialSetup func(context.Context, string) error

func (b baoClient) start(ctx context.Context, api *kubernetesAPI, prepare func() (initialSetup, error)) error {
	s, err := b.waitSealStatus(ctx)
	if err != nil {
		return err
	}
	rec, err := api.readShares(ctx)
	missing := errors.Is(err, errKubernetesNotFound)
	if err != nil && !missing {
		return err
	}
	defer rec.Data.wipe()
	if s.Initialized {
		if missing {
			return errors.New("initialized OpenBao requires its original Shamir Secret, which is missing")
		}
		if !completedShamirSecret(rec) {
			return errors.New("initialized OpenBao requires its original completed Shamir Secret")
		}
		if !s.Sealed {
			if err := verifyShamirCluster(s, rec.Metadata.Annotations[shamirCluster]); err != nil {
				return err
			}
		}
		// Repair a lost publication even when a restart has left Bao sealed.
		if err := api.publishUnsealState(ctx, rec); err != nil {
			return err
		}
		if s.Sealed {
			return errors.New("waiting for the local OpenBao restart hook to unseal storage")
		}
		return nil
	}
	if !missing && (rec.Immutable || len(rec.Data) != 0 || rec.Metadata.Annotations[shamirCluster] != "") {
		return errors.New("the existing Shamir Secret requires initialized storage")
	}
	setup, err := prepare()
	if err != nil {
		return err
	}
	if setup == nil {
		return errors.New("missing OpenBao foundation")
	}
	// Confirm the storage state immediately before attempting any write.
	s, err = b.status(ctx)
	if err != nil {
		return err
	}
	if missing && s.Initialized {
		return errors.New("initialized OpenBao requires its original Shamir Secret, which is missing")
	}
	if s.Initialized || !s.Sealed {
		return errors.New("OpenBao changed seal status during Shamir reservation")
	}
	if missing {
		rec, err = api.reserveShares(ctx)
		if err != nil {
			return err
		}
		defer rec.Data.wipe()
	}
	claimed, err := api.claimShares(ctx, rec)
	if err != nil {
		return err
	}
	var init struct {
		Keys [][]byte `json:"keys_base64"`
		Root string   `json:"root_token"`
	}
	defer func() {
		for _, share := range init.Keys {
			clear(share)
		}
		init.Root = ""
	}()
	if err := b.call(ctx, http.MethodPut, "sys/init", "", []byte(`{"secret_shares":5,"secret_threshold":3}`), &init); err != nil {
		return errors.Join(errors.New("OpenBao initialization could not be confirmed. The Shamir reservation remains claimed"), err)
	}
	data := projectedFiles{}
	defer data.wipe()
	for i, k := range init.Keys {
		data[shareName(i)] = k
	}
	if !validShares(data) {
		return errors.New("invalid Shamir share set from local OpenBao")
	}
	saveCtx, cancelSave := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	saved, err := api.recordShares(saveCtx, claimed, data, "")
	cancelSave()
	if err != nil {
		return err
	}
	defer saved.Data.wipe()
	unsealed, err := b.unseal(ctx, saved.Data)
	if err != nil {
		return err
	}
	if init.Root == "" || strings.ContainsAny(init.Root, " \t\n\r") {
		return errors.New("no initial OpenBao configuration authority")
	}
	setupErr := setup(ctx, init.Root)
	revokeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	revokeErr := b.call(revokeCtx, http.MethodPost, "auth/token/revoke-self", init.Root, []byte("{}"), nil)
	init.Root = ""
	if setupErr != nil || revokeErr != nil {
		return errors.Join(setupErr, revokeErr)
	}
	ready, err := api.recordShares(ctx, saved, data, unsealed.Cluster)
	if err != nil {
		return err
	}
	defer ready.Data.wipe()
	return api.publishUnsealState(ctx, ready)
}
