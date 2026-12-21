// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	cnpgFenceEnrollmentPath  = "/api/v1/namespaces/prt-cnpg/configmaps/"
	cnpgKindFenceEpochRecord = "iori-cnpg-native-audit-epoch"
	cnpgKindFencePinsRecord  = "iori-cnpg-qualification-public"
	cnpgKindFenceMount       = "/var/run/iori/cnpg-writer-fence/"
)

var cnpgKindWriterFenceNode = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,47}[a-z0-9])?-control-plane$`)
var cnpgKindWriterFenceBearer = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

type cnpgKindWriterFenceProfile struct {
	Qualification           *cnpgProfileEnrollment `json:"qualification,omitempty"`
	APIServer               cnpgAuditAPIServerFile `json:"apiServer"`
	ControlPlaneNode        string                 `json:"controlPlaneNode"`
	AuditEpochUID           string                 `json:"auditEpochUid"`
	QualificationPublicUID  string                 `json:"qualificationPublicUid"`
	QualificationClientsUID string                 `json:"qualificationClientsUid"`
	LeasePublicKey          string                 `json:"leasePublicKey"`
	AuditPublicKey          string                 `json:"auditPublicKey"`
	CapturePublicKey        string                 `json:"capturePublicKey"`
	QualifierUID            string                 `json:"qualifierUid"`
	MigrationObservations   bool                   `json:"migrationObservations,omitempty"`
	MigrationBroker         bool                   `json:"migrationBroker,omitempty"`
}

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

func (c Config) attachCNPGKindWriterFence(lifetime context.Context, projection *apiruntime.VaultProjectionAuthorityConfig, tasks *controlpull.Queue) error {
	p := c.CNPGKindWriterFence
	if p == nil {
		return nil
	}
	if c.InstallationID != "iori-mvp" || lifetime == nil || projection == nil || projection.Listener == nil ||
		c.VaultProjectionAuthority == nil ||
		projection.NativeWorkloads == nil || projection.NativeWorkloads.QualificationCallerURI != qualificationCaptureTargetURI ||
		(p.MigrationObservations && (c.Runtime.DatabaseMigration == nil || c.DatabaseEnrollmentDirectory == nil)) ||
		(p.MigrationBroker && !p.MigrationObservations) ||
		projection.Listener.Addr != cnpgKindWriterFenceAddress {
		return dborderowner.ErrInvalid
	}
	projection.CNPGKindWriterFence = func(repository *store.Store) (apiruntime.CNPGKindWriterFenceHandlers, error) {
		listener := projection.Listener.TLSConfig
		if tasks == nil || repository == nil || listener == nil || len(listener.Certificates) != 1 || listener.ClientAuth != tls.RequireAndVerifyClientCert {
			return apiruntime.CNPGKindWriterFenceHandlers{}, dborderowner.ErrInvalid
		}
		leaf := listener.Certificates[0].Leaf
		if !validProjectionServer(leaf) {
			return apiruntime.CNPGKindWriterFenceHandlers{}, dborderowner.ErrDenied
		}
		authority := &cnpgKindWriterFenceAuthority{profile: *p, lifetime: lifetime, tasks: tasks, servingPin: sha256.Sum256(leaf.RawSubjectPublicKeyInfo), confirmInterval: repository.ConfirmCNPGKindWriterFence}
		if p.MigrationObservations {
			projection.CNPGMigrationReadPeer = authority.migrationReadPeer
			if p.MigrationBroker {
				projection.CNPGMigrationBrokerRecipientUID = p.QualifierUID
			}
		}
		files := c.VaultProjectionAuthority.Listen
		listener.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			pair, err := loadKeyPair(files.CertificateFile, files.KeyFile)
			if err != nil || pair.Leaf == nil || pair.Leaf.VerifyHostname(cnpgKindWriterFenceHost) != nil ||
				!ownerhttp.MatchesPeerURI(pair.Leaf, cnpgKindWriterFenceServer) ||
				!ownerhttp.CertificateChainValidAt([]*x509.Certificate{pair.Leaf}, time.Now()) ||
				sha256.Sum256(pair.Leaf.RawSubjectPublicKeyInfo) != authority.servingPin {
				return nil, dborderowner.ErrUnavailable
			}
			return &pair, nil
		}
		listener.Certificates = nil
		listener.SessionTicketsDisabled = true
		return apiruntime.CNPGKindWriterFenceHandlers{
			Fence:                authority,
			GuardState:           cnpgGuardStateAuthority{fence: authority, state: repository, slots: make(chan struct{}, 8)},
			CreateAudit:          cnpgKindCreateAuditAuthority{peers: authority, store: repository, slots: make(chan struct{}, 8)},
			QualificationCapture: cnpgKindQualificationAuthority{peers: authority, store: repository, slots: make(chan struct{}, 8)},
			QualificationVerifierPin: func() ([sha256.Size]byte, error) {
				ctx, cancel := context.WithTimeout(lifetime, cnpgKindGuardRPCBudget)
				defer cancel()
				return authority.qualificationVerifierPin(ctx)
			},
			GuardReaderPin: func() ([sha256.Size]byte, error) {
				ctx, cancel := context.WithTimeout(lifetime, cnpgKindGuardRPCBudget)
				defer cancel()
				return authority.guardReaderPin(ctx)
			},
		}, nil
	}
	return nil
}

func validProjectionServer(leaf *x509.Certificate) bool {
	return leaf != nil && leaf.VerifyHostname(cnpgKindWriterFenceHost) == nil &&
		ownerhttp.MatchesPeerURI(leaf, cnpgKindWriterFenceServer) && ownerhttp.CertificateChainValidAt([]*x509.Certificate{leaf}, time.Now())
}

func (p cnpgKindWriterFenceProfile) newFenceController(lifetime context.Context, leaf *x509.Certificate) (*cnpgFenceController, error) {
	origin, err := ioriclient.NormalizeOrigin(p.APIServer.Origin)
	server, urlErr := url.Parse(origin)
	if err != nil || urlErr != nil || origin != p.APIServer.Origin || server.Port() == "" ||
		!cnpgKindWriterFenceNode.MatchString(p.ControlPlaneNode) || !jwsv1.ValidJTI(p.APIServer.UID) ||
		!jwsv1.ValidJTI(p.AuditEpochUID) || !jwsv1.ValidJTI(p.QualificationPublicUID) || p.AuditEpochUID == p.QualificationPublicUID ||
		!jwsv1.ValidJTI(p.QualificationClientsUID) || p.QualificationClientsUID == p.AuditEpochUID ||
		p.QualificationClientsUID == p.QualificationPublicUID || !jwsv1.ValidJTI(p.QualifierUID) ||
		lifetime == nil {
		return nil, dborderowner.ErrInvalid
	}
	address, addrErr := netip.ParseAddr(server.Hostname())
	pin, pinErr := ownerFingerprint(p.APIServer.SPKISHA256)
	if addrErr != nil || !address.Is4() || address.IsUnspecified() || pinErr != nil || pin == ([sha256.Size]byte{}) {
		return nil, dborderowner.ErrInvalid
	}
	if !validProjectionServer(leaf) {
		return nil, dborderowner.ErrDenied
	}
	caFile := cnpgKindFenceMount + "kube-ca.crt"
	roots, err := LoadRoots(caFile)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	ca, err := readMaterial(cnpgKindFenceMount+"webhook-ca.crt", maxCertificateSize, false)
	if err != nil || !x509.NewCertPool().AppendCertsFromPEM(ca) {
		return nil, dborderowner.ErrUnavailable
	}
	public, err := readMaterial(cnpgKindFenceMount+"operator-fence.ed25519", 256, false)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	operator, err := decodeProofKey(strings.TrimSuffix(string(public), "\n"))
	if err != nil {
		return nil, dborderowner.ErrDenied
	}
	private, err := loadEd25519SigningKey(cnpgKindFenceMount+"operator-fence.key", true)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	leaseKey, leaseErr := decodeProofKey(p.LeasePublicKey)
	auditKey, auditErr := decodeProofKey(p.AuditPublicKey)
	captureKey, captureErr := decodeProofKey(p.CapturePublicKey)
	signingDER, err := x509.MarshalPKIXPublicKey(private.Public())
	signingPin, servingPin := sha256.Sum256(signingDER), sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if err != nil || leaseErr != nil || auditErr != nil || captureErr != nil || captureKey.Equal(leaseKey) || captureKey.Equal(operator) || captureKey.Equal(auditKey) || auditKey.Equal(leaseKey) || auditKey.Equal(operator) || leaseKey.Equal(operator) || !private.Public().(ed25519.PublicKey).Equal(operator) ||
		signingPin == servingPin || pin == signingPin || pin == servingPin {
		clear(private)
		return nil, dborderowner.ErrDenied
	}
	transport, err := dbordereffect.NewCNPGKubernetesTransport(caFile, roots, pin)
	if err != nil {
		clear(private)
		return nil, err
	}
	a := &cnpgFenceController{profile: p, kubeCAFile: caFile, tokenFile: cnpgKindFenceMount + "token",
		lifetime: lifetime, roots: roots, webhookCA: ca, leaseKey: leaseKey, auditKey: auditKey, captureKey: captureKey, signingKey: private, signingPin: signingPin, servingPin: servingPin, kubePin: pin,
		kube: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}, confirmInterval: confirmDuringReconciliation}
	context.AfterFunc(lifetime, a.stop)
	return a, nil
}

type cnpgKindWriterFenceAdmission struct {
	Epoch      cnpgKindWriterFenceEpoch
	EpochUID   string
	PeerUID    string
	PeerPin    [sha256.Size]byte
	SigningPin [sha256.Size]byte
}

// The serving process owns only the public profile and its central API.
// All Kubernetes credentials and the operator key live in the controller.
type cnpgKindWriterFenceAuthority struct {
	profile         cnpgKindWriterFenceProfile
	lifetime        context.Context
	servingPin      [sha256.Size]byte
	tasks           *controlpull.Queue
	confirmInterval controlpull.Confirm
}

type cnpgFenceController struct {
	profile                         cnpgKindWriterFenceProfile
	lifetime                        context.Context
	kubeCAFile, tokenFile           string
	roots                           *x509.CertPool
	webhookCA                       []byte
	signingPin, servingPin, kubePin [sha256.Size]byte
	kube                            *http.Client
	confirmInterval                 func(context.Context, string, [sha256.Size]byte) (string, time.Time, time.Time, error)
	mu                              sync.Mutex
	stopped                         bool
	admitted                        cnpgKindWriterFenceAdmission
	signingKey                      ed25519.PrivateKey
	leaseKey, auditKey, captureKey  ed25519.PublicKey
	fence                           *dbordereffect.CNPGKindWriterFence
}

func (a *cnpgFenceController) stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopped = true
	clear(a.signingKey)
	a.kube.CloseIdleConnections()
	if a.fence != nil {
		a.fence.StopIssuing()
	}
}

func (a *cnpgKindWriterFenceAuthority) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !cnpgAuditExactPath(r, dbordereffect.CNPGKindWriterFencePath) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) ||
		!ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], qualificationCaptureTargetURI) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), cnpgKindWriterFenceTimeout)
	defer cancel()
	stop := context.AfterFunc(a.lifetime, cancel)
	defer stop()
	if a.lifetime.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	r = r.WithContext(ctx)
	var packet cnpgKindWriterFenceQuery
	if !readBoundedCNPGNativeAuditPacket(w, r, &packet, cnpgKindWriterFenceLimit) {
		return
	}
	if packet.Version != 1 || !jwsv1.ValidJTI(packet.Query.Challenge) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	pin := sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	result, err := a.reconcile(ctx, infrastructureRequest{Operation: controlFence, PeerPin: pin, Query: &packet.Query})
	if err != nil || result.Fence == nil || result.Fence.Version != 1 || result.Fence.Observation.Query != packet.Query ||
		len(result.Fence.Signature) != ed25519.SignatureSize || result.Target != pin ||
		!databaseOwnerPeerIdentity(qualificationCaptureTargetURI, pin, r.TLS) || !ownerhttp.PeerValidAt(*r.TLS, time.Now()) ||
		ctx.Err() != nil || a.lifetime.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	body, err := json.Marshal(result.Fence)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// verifiedStart validates the epoch carried on the wire. Only the
// controller reads the corresponding Kubernetes object and source digest.
func (epoch cnpgKindWriterFenceEpoch) verifiedStart(profile cnpgKindWriterFenceProfile) (time.Time, error) {
	var empty [sha256.Size]byte
	auditPin, auditErr := ownerFingerprint(epoch.ConfigurationSHA256)
	start, startErr := time.Parse(time.RFC3339Nano, epoch.ProcessStart)
	covered, coveredErr := time.Parse(time.RFC3339Nano, epoch.CoveredFrom)
	ns := epoch.Namespace
	if auditErr != nil || auditPin == empty || startErr != nil || start.IsZero() ||
		coveredErr != nil || covered.Before(start) || covered.After(time.Now()) || epoch.Version != 1 || epoch.APIServer != profile.APIServer ||
		epoch.Node.Name != profile.ControlPlaneNode || !jwsv1.ValidJTI(epoch.Node.UID) || epoch.Node.UID == epoch.APIServer.UID ||
		ns.InstallationID != "iori-mvp" || ns.Name != "prt-cnpg" || ns.ClusterID != "iori-kind" || !jwsv1.ValidJTI(ns.UID) ||
		ns.AccountID != "" || ns.ProjectID != "" || ns.EnvironmentID != "" || ns.ApplicationID != "" ||
		epoch.CreateWebhookName != dbordereffect.CNPGKindWriterFenceWebhook {
		return time.Time{}, dborderowner.ErrDenied
	}
	return start, nil
}

func (a *cnpgFenceController) open(ctx context.Context) (*dbordereffect.CNPGKindWriterFence, [sha256.Size]byte, error) {
	var empty [sha256.Size]byte
	token, err := a.credentials(ctx)
	if err != nil {
		return nil, empty, err
	}
	record, err := a.configMap(ctx, token, cnpgKindFenceEpochRecord)
	if err != nil {
		return nil, empty, err
	}
	var epoch cnpgKindWriterFenceEpoch
	if len(record.Data) != 2 || record.Metadata.UID != a.profile.AuditEpochUID ||
		decodeStrictJSON([]byte(record.Data["authority.json"]), &epoch, cnpgKindFenceEpochRecord) != nil {
		return nil, empty, dborderowner.ErrDenied
	}
	sourcePin, sourceErr := ownerFingerprint(record.Data["source.sha256"])
	start, startErr := epoch.verifiedStart(a.profile)
	if sourceErr != nil || sourcePin == empty || startErr != nil {
		return nil, empty, dborderowner.ErrDenied
	}
	ns := epoch.Namespace
	peer, err := a.configMap(ctx, token, cnpgKindFencePinsRecord)
	if err != nil {
		return nil, empty, err
	}
	peerPin, err := ownerFingerprint(peer.Data["target-client.spki.sha256"])
	if peer.Metadata.UID != a.profile.QualificationPublicUID || len(peer.Data) != 7 || err != nil || peerPin == empty ||
		peerPin == a.signingPin || peerPin == a.servingPin || peerPin == a.kubePin ||
		(a.profile.LeasePublicKey != "" && peer.Data["lease.ed25519"] != a.profile.LeasePublicKey) ||
		(a.profile.AuditPublicKey != "" && peer.Data["audit.ed25519"] != a.profile.AuditPublicKey) ||
		(a.profile.CapturePublicKey != "" && peer.Data["capture.ed25519"] != a.profile.CapturePublicKey) {
		return nil, empty, dborderowner.ErrDenied
	}
	admitted := cnpgKindWriterFenceAdmission{Epoch: epoch, EpochUID: record.Metadata.UID, PeerUID: peer.Metadata.UID,
		PeerPin: peerPin, SigningPin: a.signingPin}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stopped || ctx.Err() != nil {
		return nil, empty, dborderowner.ErrUnavailable
	}
	if a.fence != nil {
		if a.admitted != admitted {
			a.stopped = true
			a.fence.StopIssuing()
			return nil, empty, dborderowner.ErrDenied
		}
		return a.fence, peerPin, nil
	}
	wire, err := json.Marshal(admitted)
	if err != nil {
		return nil, empty, dborderowner.ErrInvalid
	}
	fence, err := dbordereffect.NewCNPGKindWriterFence(dbordereffect.CNPGKindWriterFenceConfig{
		APIServer:    dbordereffect.CNPGWriterGuardAPIServer{Origin: epoch.APIServer.Origin, UID: epoch.APIServer.UID, SPKISHA256: a.kubePin},
		ProcessStart: start, Namespace: dbordereffect.NamespaceTarget{ClusterID: ns.ClusterID, Namespace: ns.Name, NamespaceUID: ns.UID,
			Scope: dborderowner.Scope{InstallationID: ns.InstallationID}},
		WebhookCA: a.webhookCA, KubernetesCAFile: a.kubeCAFile, KubernetesRoots: a.roots,
		Credentials: a.credentials, Timeout: cnpgKindWriterFenceTimeout, SigningKey: a.signingKey,
		EnrollmentSHA256: sha256.Sum256(wire), ConfirmInterval: a.confirmInterval,
	})
	if err != nil {
		return nil, empty, err
	}
	a.admitted, a.fence = admitted, fence
	clear(a.signingKey)
	return fence, peerPin, nil
}

func (a *cnpgFenceController) credentials(ctx context.Context) (string, error) {
	raw, err := readEffectTokenMaterial(a.tokenFile, readProjectedKubernetesToken)
	defer clear(raw)
	if err != nil || ctx.Err() != nil {
		return "", dborderowner.ErrUnavailable
	}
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
		Labels            map[string]string `json:"labels"`
		Annotations       map[string]string `json:"annotations"`
		DeletionTimestamp *time.Time        `json:"deletionTimestamp"`
		OwnerReferences   []json.RawMessage `json:"ownerReferences"`
	} `json:"metadata"`
}

func (a *cnpgFenceController) configMap(ctx context.Context, token, name string) (cnpgKindWriterFenceConfigMap, error) {
	return readCNPGKindSealedConfigMap(ctx, a.kube, a.profile.APIServer.Origin, token, name)
}

func readCNPGKindSealedConfigMap(ctx context.Context, client *http.Client, origin, token, name string) (cnpgKindWriterFenceConfigMap, error) {
	var result cnpgKindWriterFenceConfigMap
	if !cnpgKindWriterFenceBearer.MatchString(token) {
		return result, dborderowner.ErrDenied
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+cnpgFenceEnrollmentPath+name, nil)
	if err != nil {
		return result, dborderowner.ErrInvalid
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Cache-Control", "no-store")
	response, err := client.Do(request)
	if err != nil {
		return result, dborderowner.ErrUnavailable
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil || media != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 ||
		response.TLS == nil || !ownerhttp.PeerValidAt(*response.TLS, time.Now()) || response.ContentLength > cnpgKindWriterFenceLimit {
		return result, dborderowner.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, cnpgKindWriterFenceLimit+1))
	if err != nil || len(raw) > cnpgKindWriterFenceLimit || json.Unmarshal(raw, &result) != nil || ctx.Err() != nil {
		return cnpgKindWriterFenceConfigMap{}, dborderowner.ErrUnavailable
	}
	m := result.Metadata
	if result.Kind != "ConfigMap" || result.APIVersion != "v1" || !result.Immutable || len(result.BinaryData) != 0 ||
		m.Name != name || m.Namespace != "prt-cnpg" || !jwsv1.ValidJTI(m.UID) || !jwsv1.ValidID(m.ResourceVersion) ||
		m.DeletionTimestamp != nil || len(m.OwnerReferences) != 0 || m.Labels["app.kubernetes.io/managed-by"] != "Helm" ||
		m.Annotations["meta.helm.sh/release-name"] != "cnpg" || m.Annotations["meta.helm.sh/release-namespace"] != "prt-cnpg" {
		return cnpgKindWriterFenceConfigMap{}, dborderowner.ErrDenied
	}
	return result, nil
}
