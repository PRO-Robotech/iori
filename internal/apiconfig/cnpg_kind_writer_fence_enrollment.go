// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const cnpgFenceEnrollmentPath = "/api/v1/namespaces/prt-cnpg/configmaps/"
const cnpgKindFenceEpochRecord = "iori-cnpg-native-audit-epoch"
const cnpgKindFencePinsRecord = "iori-cnpg-qualification-public"

var cnpgKindWriterFenceNode = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,47}[a-z0-9])?-control-plane$`)
var cnpgKindWriterFenceBearer = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

type cnpgKindWriterFenceEpoch struct {
	Version             int                    `json:"version"`
	APIServer           cnpgAuditAPIServerFile `json:"apiServer"`
	Namespace           cnpgAuditNamespaceFile `json:"namespace"`
	ConfigurationSHA256 string                 `json:"configurationSha256"`
	CreateWebhookName   string                 `json:"createWebhookName"`
	ProcessStart        string                 `json:"processStart"`
	CoveredFrom         string                 `json:"coveredFrom"`
	Node                struct {
		Name string `json:"name"`
		UID  string `json:"uid"`
	} `json:"node"`
}

type cnpgKindWriterFenceAdmission struct {
	epoch    cnpgKindWriterFenceEpoch
	epochUID string
	peerUID  string
	peerPin  [sha256.Size]byte
}

type cnpgKindWriterFenceAuthority struct {
	cfg                    cnpgKindWriterFenceAuthorityConfig
	roots                  *x509.CertPool
	webhookCA              []byte
	signingPin, servingPin [sha256.Size]byte
	bootstrap              *http.Client
	mu                     sync.Mutex
	stopped                bool
	admitted               cnpgKindWriterFenceAdmission
	signingKey             ed25519.PrivateKey
	fence                  *dbordereffect.CNPGKindWriterFence
}

func (a *cnpgKindWriterFenceAuthority) stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopped = true
	clear(a.signingKey)
	if a.fence != nil {
		a.fence.StopIssuing()
	}
}

func (a *cnpgKindWriterFenceAuthority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !cnpgAuditExactPath(r, cnpgKindWriterFencePath) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.TLS == nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) ||
		!ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], cnpgKindWriterFenceCaller) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.ContentLength > cnpgKindWriterFenceLimit {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cnpgKindWriterFenceTimeout)
	defer cancel()
	fence, pin, err := a.open(ctx)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !databaseOwnerPeerIdentity(cnpgKindWriterFenceCaller, pin, r.TLS) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var packet cnpgKindWriterFenceQuery
	if !readCNPGNativeAuditPacket(w, r, &packet) {
		return
	}
	if packet.Version != 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	observation, signature, err := fence.ReadFence(ctx, packet.Query)
	if err != nil || ctx.Err() != nil || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	body, err := json.Marshal(cnpgKindWriterFenceResponse{Version: 1, Observation: observation, Signature: signature})
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (a *cnpgKindWriterFenceAuthority) open(ctx context.Context) (*dbordereffect.CNPGKindWriterFence, [sha256.Size]byte, error) {
	var empty [sha256.Size]byte
	token, err := a.credentials(ctx)
	if err != nil {
		return nil, empty, err
	}
	record, observed, err := a.configMap(ctx, token, cnpgKindFenceEpochRecord, a.bootstrap)
	if err != nil {
		return nil, empty, err
	}
	var epoch cnpgKindWriterFenceEpoch
	if err := decodeStrictJSON([]byte(record.Data["authority.json"]), &epoch, cnpgKindFenceEpochRecord); err != nil {
		return nil, empty, dborderowner.ErrDenied
	}
	serverPin, pinErr := ownerFingerprint(epoch.APIServer.SPKISHA256)
	auditPin, auditErr := ownerFingerprint(epoch.ConfigurationSHA256)
	start, startErr := time.Parse(time.RFC3339Nano, epoch.ProcessStart)
	covered, coveredErr := time.Parse(time.RFC3339Nano, epoch.CoveredFrom)
	ns := epoch.Namespace
	if pinErr != nil || serverPin == empty || serverPin != observed || auditErr != nil || auditPin == empty ||
		startErr != nil || start.IsZero() || coveredErr != nil || covered.Before(start) || covered.After(time.Now()) || epoch.Version != 1 || epoch.APIServer.Origin != a.cfg.origin ||
		!jwsv1.ValidJTI(epoch.APIServer.UID) || epoch.Node.Name != a.cfg.ControlPlaneNode || !jwsv1.ValidJTI(epoch.Node.UID) ||
		ns.InstallationID != a.cfg.InstallationID || ns.Name != "prt-cnpg" || ns.ClusterID != "iori-kind" || !jwsv1.ValidJTI(ns.UID) ||
		ns.AccountID != "" || ns.ProjectID != "" || ns.EnvironmentID != "" || ns.ApplicationID != "" ||
		epoch.CreateWebhookName != dbordereffect.CNPGKindWriterFenceWebhook || serverPin == a.signingPin || serverPin == a.servingPin {
		return nil, empty, dborderowner.ErrDenied
	}
	transport, err := dbordereffect.NewCNPGKubernetesTransport(a.cfg.kubeCAFile, a.roots, serverPin)
	if err != nil {
		return nil, empty, err
	}
	defer transport.CloseIdleConnections()
	peer, pinObserved, err := a.configMap(ctx, token, cnpgKindFencePinsRecord, cnpgKindWriterFenceHTTPClient(transport))
	if err != nil || pinObserved != serverPin {
		return nil, empty, dborderowner.ErrUnavailable
	}
	peerPin, err := ownerFingerprint(peer.Data["wal-client.spki.sha256"])
	if err != nil || peerPin == empty || peerPin == a.signingPin || peerPin == a.servingPin || peerPin == serverPin {
		return nil, empty, dborderowner.ErrDenied
	}
	admitted := cnpgKindWriterFenceAdmission{epoch: epoch, epochUID: record.Metadata.UID, peerUID: peer.Metadata.UID, peerPin: peerPin}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped || ctx.Err() != nil {
		return nil, empty, dborderowner.ErrUnavailable
	}
	if a.fence != nil {
		if a.admitted != admitted {
			a.stopped = true
			clear(a.signingKey)
			a.fence.StopIssuing()
			return nil, empty, dborderowner.ErrDenied
		}
		return a.fence, peerPin, nil
	}
	fence, err := dbordereffect.NewCNPGKindWriterFence(dbordereffect.CNPGKindWriterFenceConfig{
		APIServer:    dbordereffect.CNPGWriterGuardAPIServer{Origin: a.cfg.origin, UID: epoch.APIServer.UID, SPKISHA256: serverPin},
		ProcessStart: start, Namespace: dbordereffect.NamespaceTarget{ClusterID: ns.ClusterID, Namespace: ns.Name, NamespaceUID: ns.UID,
			Scope: dborderowner.Scope{InstallationID: ns.InstallationID}},
		WebhookCA: a.webhookCA, KubernetesCAFile: a.cfg.kubeCAFile, KubernetesRoots: a.roots,
		Credentials: a.credentials, Timeout: cnpgKindWriterFenceTimeout, SigningKey: a.signingKey,
	})
	if err != nil {
		return nil, empty, err
	}
	a.admitted, a.fence = admitted, fence
	clear(a.signingKey)
	return fence, peerPin, nil
}

func (a *cnpgKindWriterFenceAuthority) credentials(ctx context.Context) (string, error) {
	raw, err := readMaterial(a.cfg.tokenFile, 16<<10, true)
	if err != nil || ctx.Err() != nil {
		return "", dborderowner.ErrUnavailable
	}
	defer clear(raw)
	token := strings.TrimSuffix(string(raw), "\n")
	if !cnpgKindWriterFenceBearer.MatchString(token) {
		return "", dborderowner.ErrUnavailable
	}
	return token, nil
}

type cnpgKindWriterFenceConfigMap struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Immutable  bool              `json:"immutable"`
	Data       map[string]string `json:"data"`
	BinaryData map[string]string `json:"binaryData"`
	Metadata   struct {
		Name              string            `json:"name"`
		Namespace         string            `json:"namespace"`
		UID               string            `json:"uid"`
		ResourceVersion   string            `json:"resourceVersion"`
		DeletionTimestamp *time.Time        `json:"deletionTimestamp"`
		OwnerReferences   []json.RawMessage `json:"ownerReferences"`
	} `json:"metadata"`
}

// The bootstrap GET uses Go's usual CA and hostname verification on the direct,
// configured API route. Before using the record, compare its pinned key with
// the key on this very exchange. All later reads use the enrolled pin in TLS.
func (a *cnpgKindWriterFenceAuthority) configMap(ctx context.Context, token, name string, client *http.Client) (
	cnpgKindWriterFenceConfigMap, [sha256.Size]byte, error,
) {
	var result cnpgKindWriterFenceConfigMap
	var empty [sha256.Size]byte
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.origin+cnpgFenceEnrollmentPath+name, nil)
	if err != nil {
		return result, empty, dborderowner.ErrInvalid
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Cache-Control", "no-store")
	response, err := client.Do(request)
	if err != nil {
		return result, empty, dborderowner.ErrUnavailable
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || media != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 ||
		response.TLS == nil || !ownerhttp.PeerValidAt(*response.TLS, time.Now()) || response.ContentLength > cnpgKindWriterFenceLimit {
		return result, empty, dborderowner.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, cnpgKindWriterFenceLimit+1))
	if err != nil || len(raw) > cnpgKindWriterFenceLimit || json.Unmarshal(raw, &result) != nil || ctx.Err() != nil {
		return cnpgKindWriterFenceConfigMap{}, empty, dborderowner.ErrUnavailable
	}
	m := result.Metadata
	if result.Kind != "ConfigMap" || result.APIVersion != "v1" || !result.Immutable || len(result.BinaryData) != 0 ||
		m.Name != name || m.Namespace != "prt-cnpg" || !jwsv1.ValidJTI(m.UID) || !jwsv1.ValidID(m.ResourceVersion) ||
		m.DeletionTimestamp != nil || len(m.OwnerReferences) != 0 {
		return cnpgKindWriterFenceConfigMap{}, empty, dborderowner.ErrDenied
	}
	return result, sha256.Sum256(response.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo), nil
}

func cnpgKindWriterFenceHTTPClient(transport *http.Transport) *http.Client {
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
