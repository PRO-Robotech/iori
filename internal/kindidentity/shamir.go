// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

const (
	shamirPath    = "/api/v1/namespaces/prt-openbao/secrets/openbao-shamir"
	shamirPhase   = "iori.pro-robotech.io/shamir-bootstrap"
	shamirCluster = "iori.pro-robotech.io/openbao-cluster"
	shares        = 5
	threshold     = 3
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

// OpenBaoPostStart runs inside the stock OpenBao container. The local listener
// and the Kubernetes Service use independent trust stores and credentials.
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
	ca, err := readProjected("/etc/iory-tls/ca.crt")
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return errors.New("invalid OpenBao TLS trust root")
	}
	bao := baoClient{"https://127.0.0.1:8200", newAPIClient(roots, "openbao.prt-openbao.svc.cluster.local")}
	defer bao.http.CloseIdleConnections()
	plan, err := readBootstrapPlan("/etc/iori-bootstrap")
	if err != nil {
		return err
	}
	return bao.start(ctx, api, plan)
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
		return errors.New("local OpenBao listener unavailable")
	}
	defer res.Body.Close()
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
		return s, err
	}
	m := s.Metadata
	if s.Kind != "Secret" || s.APIVersion != "v1" || s.Type != "Opaque" || m.Name != "openbao-shamir" || m.Namespace != "prt-openbao" ||
		m.UID == "" || m.ResourceVersion == "" || m.DeletionTimestamp != nil || m.Labels["app.kubernetes.io/managed-by"] != "Helm" ||
		m.Annotations["meta.helm.sh/release-name"] != "openbao-materials" || m.Annotations["meta.helm.sh/release-namespace"] != "prt-openbao" ||
		m.Annotations["helm.sh/resource-policy"] != "keep" {
		s.Data.wipe()
		return projectionSecret{}, errors.New("unexpected owner or type for the OpenBao Shamir Secret")
	}
	return s, nil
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
			if s.Immutable && s.Metadata.Annotations[shamirPhase] == phase && s.Metadata.Annotations[shamirCluster] == cluster && maps.EqualFunc(s.Data, data, bytes.Equal) {
				return s, nil
			}
			unmodified := s.Immutable == current.Immutable && s.Metadata.Annotations[shamirPhase] == current.Metadata.Annotations[shamirPhase] && maps.EqualFunc(s.Data, current.Data, bytes.Equal)
			s.Data.wipe()
			if !unmodified {
				return projectionSecret{}, errors.New("contradictory Shamir Secret update")
			}
			current.Metadata.ResourceVersion = s.Metadata.ResourceVersion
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

func (b baoClient) start(ctx context.Context, api *kubernetesAPI, plan []baoRequest) error {
	var s baoStatus
	var err error
	for {
		s, err = b.status(ctx)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return errors.Join(errors.New("OpenBao did not become ready for Shamir initialization"), err)
		case <-time.After(time.Second):
		}
	}
	rec, err := api.readShares(ctx)
	if err != nil {
		return err
	}
	defer rec.Data.wipe()
	if s.Initialized {
		if !rec.Immutable || !validShares(rec.Data) || rec.Metadata.Annotations[shamirPhase] != "ready" || rec.Metadata.Annotations[shamirCluster] == "" {
			return errors.New("initialized OpenBao requires its original completed Shamir Secret")
		}
		unsealed, err := b.unseal(ctx, rec.Data)
		if err != nil {
			return err
		}
		if unsealed.Cluster != rec.Metadata.Annotations[shamirCluster] {
			return errors.New("Shamir Secret belongs to different OpenBao storage")
		}
		return nil
	}
	if !s.Sealed || rec.Immutable || len(rec.Data) != 0 || rec.Metadata.Annotations[shamirPhase] != "" || rec.Metadata.Annotations[shamirCluster] != "" {
		return errors.New("refusing to initialize OpenBao over an existing Shamir Secret")
	}
	var init struct {
		Keys [][]byte `json:"keys_base64"`
		Root string   `json:"root_token"`
	}
	if err := b.call(ctx, http.MethodPut, "sys/init", "", []byte(`{"secret_shares":5,"secret_threshold":3}`), &init); err != nil {
		return err
	}
	data := projectedFiles{}
	defer data.wipe()
	for i, k := range init.Keys {
		data[shareName(i)] = k
	}
	if !validShares(data) {
		return errors.New("invalid Shamir share set from local OpenBao")
	}
	saved, err := api.recordShares(ctx, rec, data, "")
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
	setupErr := b.configure(ctx, plan, init.Root)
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
