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
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	OpenBaoServerName      = "openbao.prt-openbao.svc.cluster.local"
	OpenBaoBootstrapOrigin = "https://127.0.0.1:8216"

	openBaoNamespace   = "prt-openbao"
	shamirName         = "openbao-shamir"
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

// OpenBaoPostStart uses only the local listener and the original Shamir Secret.
// A first install leaves the listener available for the platform controller.
func OpenBaoPostStart(ctx context.Context) error {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.String() != host || !usableAPIAddress(addr) {
		return errors.New("invalid kubernetes Service IP for OpenBao")
	}
	api, err := openAPI(host)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	bao, err := openBootstrapListener(OpenBaoBootstrapOrigin, "/etc/iory-tls/ca.crt", "")
	if err != nil {
		return err
	}
	defer bao.http.CloseIdleConnections()
	return bao.restore(ctx, api)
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

func (b baoClient) restore(ctx context.Context, api *kubernetesAPI) error {
	s, err := b.waitSealStatus(ctx)
	if err != nil {
		return err
	}
	record, err := api.readShares(ctx)
	if errors.Is(err, errKubernetesNotFound) && !s.Initialized {
		return nil
	}
	if err != nil {
		return err
	}
	defer record.Data.wipe()

	phase := record.Metadata.Annotations[shamirPhase]
	attempt := record.Metadata.Annotations[shamirAttempt]
	cluster := record.Metadata.Annotations[shamirCluster]
	switch {
	case !s.Initialized && !record.Immutable && len(record.Data) == 0 && cluster == "" &&
		((phase == "" && attempt == "") || (phase == "initializing" && attempt != "")):
		return nil
	case s.Initialized && cluster == "" && attempt != "" &&
		((phase == "initializing" && !record.Immutable && len(record.Data) == 0) ||
			(phase == "pending" && record.Immutable && validShares(record.Data))):
		// The platform controller may still be provisioning the first installation.
		return nil
	case !s.Initialized:
		return errors.New("the existing Shamir Secret requires initialized storage")
	case !completedShamirSecret(record):
		return errors.New("initialized OpenBao requires its original completed Shamir Secret")
	}
	unsealed, err := b.unseal(ctx, record.Data)
	if err != nil {
		return err
	}
	return verifyShamirCluster(unsealed, record)
}

func completedShamirSecret(record projectionSecret) bool {
	return record.Immutable && validShares(record.Data) && record.Metadata.Annotations[shamirPhase] == "ready" &&
		record.Metadata.Annotations[shamirAttempt] != "" && record.Metadata.Annotations[shamirCluster] != ""
}

func verifyShamirCluster(s baoStatus, record projectionSecret) error {
	if s.Sealed || s.Cluster == "" || s.Cluster != record.Metadata.Annotations[shamirCluster] {
		return errors.New("Shamir Secret belongs to different OpenBao storage")
	}
	return nil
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
		return fmt.Errorf("local OpenBao listener unavailable for %s", path)
	}
	defer res.Body.Close()
	if method == http.MethodGet && path == FoundationKVConfigPath && res.StatusCode == http.StatusBadRequest {
		return errFoundationNotReady
	}
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNoContent {
		return fmt.Errorf("OpenBao %s returned HTTP %d", path, res.StatusCode)
	}
	if out == nil {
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
	if len(data) != shares {
		return false
	}
	for i := range shares {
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
	for i := 0; s.Sealed && i < shares; i++ {
		raw := data[shareName(i)]
		body := append([]byte(`{"key":"`), hex.EncodeToString(raw)...)
		body = append(body, '"', '}')
		err = b.call(ctx, http.MethodPut, "sys/unseal", "", body, nil)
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
		if s.Sealed {
			return errors.New("waiting for the local OpenBao restart hook to unseal storage")
		}
		return verifyShamirCluster(s, rec)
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
	ready.Data.wipe()
	return err
}
