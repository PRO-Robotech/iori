// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	cnpgKindAuditRoot       = "/var/run/iori/cnpg-native-audit/"
	cnpgKindAuditTLS        = cnpgKindAuditRoot + "tls/"
	cnpgKindAuditKube       = cnpgKindAuditRoot + "qualifier/"
	cnpgKindAuditProfile    = cnpgKindAuditRoot + "qualification/"
	cnpgKindAuditTimeout    = 25 * time.Second
	cnpgKindAuditCAPinFile  = "/etc/kubernetes/pki/apiserver.crt"
	cnpgKindAuditPolicyFile = "/etc/kubernetes/iori-registry/cnpg-audit-policy.yaml"
)

type cnpgKindAuditBootstrap struct {
	Version int `json:"version"`
	Kind    struct {
		Node    string `json:"node"`
		NodeUID string `json:"nodeUid"`
		Address string `json:"address"`
		PodUID  string `json:"podUid"`
	} `json:"kind"`
}

func (b cnpgKindAuditBootstrap) controlPlane() (cnpgKindControlPlane, error) {
	k := b.Kind
	if b.Version != 2 || !(cnpgKindNode{Name: k.Node, UID: k.NodeUID}).valid() || k.PodUID == k.NodeUID {
		return cnpgKindControlPlane{}, dborderowner.ErrInvalid
	}
	return cnpgKindControlPlane{Node: k.Node, Address: k.Address, PodUID: k.PodUID, CAFile: cnpgKindAuditKube + "ca.crt",
		TokenFile: cnpgKindAuditKube + "profile-reader.token", ServingCertificateFile: cnpgKindAuditCAPinFile, PolicyFile: cnpgKindAuditPolicyFile}, nil
}

func (b cnpgKindAuditBootstrap) epochRecord(s dbordereffect.CNPGKindAuditStart) cnpgKindWriterFenceEpoch {
	e := s.Epoch
	record := cnpgKindWriterFenceEpoch{Version: 1, APIServer: cnpgAuditAPIServerFile{
		Origin: e.APIServer.Origin, UID: e.APIServer.UID, SPKISHA256: hex.EncodeToString(e.APIServer.SPKISHA256[:])},
		Namespace:           cnpgAuditNamespaceFile{InstallationID: e.Namespace.Scope.InstallationID, ClusterID: e.Namespace.ClusterID, Name: e.Namespace.Namespace, UID: e.Namespace.NamespaceUID},
		ConfigurationSHA256: hex.EncodeToString(e.ConfigurationSHA256[:]), CreateWebhookName: dbordereffect.CNPGKindWriterFenceWebhook,
		ProcessStart: s.ProcessStart.UTC().Format(time.RFC3339Nano), CoveredFrom: s.CoveredFrom.UTC().Format(time.RFC3339Nano)}
	record.Node.Name, record.Node.UID = b.Kind.Node, b.Kind.NodeUID
	return record
}

func (b cnpgKindAuditBootstrap) resumeStart(epoch dbordereffect.CNPGNativeAuditCoverageEpoch, body, source string) (dbordereffect.CNPGKindAuditStart, error) {
	var record cnpgKindWriterFenceEpoch
	var none dbordereffect.CNPGKindAuditStart
	if !decodeDatabaseOwnerPacket([]byte(body), &record) {
		return none, dborderowner.ErrDenied
	}
	start, startErr := time.Parse(time.RFC3339Nano, record.ProcessStart)
	from, fromErr := time.Parse(time.RFC3339Nano, record.CoveredFrom)
	initial := dbordereffect.CNPGKindAuditStart{Epoch: epoch, ProcessStart: start, CoveredFrom: from, Source: cnpgAuditSHA256(source)}
	if startErr != nil || fromErr != nil || initial.Source == ([sha256.Size]byte{}) || record != b.epochRecord(initial) {
		return none, dborderowner.ErrDenied
	}
	return initial, nil
}

func (b cnpgKindAuditBootstrap) openWindow(ctx context.Context, k *cnpgKindAuditPeer, records kindidentity.CNPGKindRecords) (*dbordereffect.CNPGKindAuditWindow, error) {
	body, source, err := records.Epoch(ctx)
	if err != nil {
		return nil, err
	}
	if body == "" {
		return dbordereffect.OpenCNPGKindAuditWindow(ctx, k.epoch, cnpgKindAuditFile, k.sample)
	}
	initial, err := b.resumeStart(k.epoch, body, source)
	if err != nil {
		return nil, err
	}
	return dbordereffect.ResumeCNPGKindAuditWindow(ctx, k.epoch, cnpgKindAuditFile, k.sample, initial)
}

func cnpgKindObservedPin(pair tls.Certificate, uri string, usage x509.ExtKeyUsage) (string, error) {
	leaf := pair.Leaf
	if leaf == nil || leaf.IsCA || len(leaf.URIs) != 1 || !ownerhttp.MatchesPeerURI(leaf, uri) ||
		!ownerhttp.CertificateChainValidAt([]*x509.Certificate{leaf}, time.Now()) {
		return "", dborderowner.ErrDenied
	}
	allowed := false
	for _, purpose := range leaf.ExtKeyUsage {
		if purpose == usage {
			allowed = true
		}
	}
	if !allowed {
		return "", dborderowner.ErrDenied
	}
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(pin[:]), nil
}

type cnpgKindPublicKeys struct {
	approval, audit, capture ed25519.PublicKey
	platformServer           string
	signer                   ed25519.PrivateKey
}

func cnpgKindReaderService(timeout time.Duration) (*http.Server, error) {
	listen := ControllerListener{Address: ":18447", CertificateFile: cnpgKindAuditTLS + "reader.crt", KeyFile: cnpgKindAuditTLS + "reader.key", ClientCAFile: cnpgKindAuditTLS + "client-ca.crt"}
	server, err := ownerListener(listen, cnpgAuditAuthorityName, timeout)
	if err != nil {
		return nil, err
	}
	c := server.TLSConfig
	c.MinVersion, c.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	c.SessionTicketsDisabled = true
	return server, nil
}

func loadCNPGKindKeys(ctx context.Context, records kindidentity.CNPGKindRecords, server *http.Server) (cnpgKindPublicKeys, ed25519.PrivateKey, map[string]string, error) {
	var keys cnpgKindPublicKeys
	approval, platformServer, err := records.OpenBao(ctx)
	if err != nil {
		return keys, nil, nil, err
	}
	keys.approval, err = decodeProofKey(approval)
	if err != nil {
		return keys, nil, nil, err
	}
	keys.platformServer = platformServer
	pins := map[string]string{"approval.ed25519": approval}
	var cut ed25519.PrivateKey
	for _, role := range []string{"cut", "lease", "capture"} {
		private, err := loadEd25519SigningKey(cnpgKindAuditTLS+role+".key", true)
		if err != nil {
			return keys, nil, nil, err
		}
		public := private.Public().(ed25519.PublicKey)
		if public.Equal(keys.approval) {
			return keys, nil, nil, dborderowner.ErrDenied
		}
		switch role {
		case "cut":
			cut = private
			keys.audit = public
			role = "audit"
		case "lease":
			keys.signer = private
		case "capture":
			keys.capture = public
			clear(private)
		}
		pins[role+".ed25519"] = base64.RawURLEncoding.EncodeToString(public)
	}
	pair := server.TLSConfig.Certificates[0]
	reader, err := cnpgKindObservedPin(pair, cnpgKindReaderServerURI, x509.ExtKeyUsageServerAuth)
	if err != nil || pair.Leaf.VerifyHostname("iori-cnpg-qualification-capture.prt-cnpg.svc.cluster.local") != nil || reader == platformServer {
		return keys, nil, nil, dborderowner.ErrDenied
	}
	pins["reader-server.spki.sha256"] = reader
	for role, uri := range map[string]string{"target": qualificationCaptureTargetURI, "wal": walauthority.QualificationCaptureURI} {
		pair, err := loadAdmissionKeyPair(cnpgKindAuditTLS+role+".crt", cnpgKindAuditTLS+role+".key")
		if err != nil {
			return keys, nil, nil, err
		}
		pin, err := cnpgKindObservedPin(pair, uri, x509.ExtKeyUsageClientAuth)
		if err != nil || pin == platformServer {
			return keys, nil, nil, dborderowner.ErrDenied
		}
		pins[role+"-client.spki.sha256"] = pin
	}
	return keys, cut, pins, nil
}
func (b cnpgKindAuditBootstrap) open(ctx context.Context) ([]*http.Server, *cnpgAuditCutAuthority, error) {
	plane, err := b.controlPlane()
	if err != nil {
		return nil, nil, err
	}
	tenantPKI, err := loadCNPGKindTenantPKI(cnpgKindAuditRoot + "config/tenant-pki.json")
	if err != nil {
		return nil, nil, err
	}
	k, err := plane.open(ctx, 5*time.Second)
	if err != nil {
		return nil, nil, fmt.Errorf("CNPG: open Kind control plane: %w", err)
	}
	records := kindidentity.CNPGKindRecords{Origin: k.epoch.APIServer.Origin, Client: k.client, Token: k.readToken}
	server, err := cnpgKindReaderService(cnpgKindAuditTimeout)
	if err != nil {
		return nil, nil, fmt.Errorf("CNPG: load audit reader TLS: %w", err)
	}
	keys, cut, pins, err := loadCNPGKindKeys(ctx, records, server)
	if err != nil {
		return nil, nil, fmt.Errorf("CNPG: verify audit signing and TLS identities: %w", err)
	}
	window, err := b.openWindow(ctx, k, records)
	if err != nil {
		return nil, nil, fmt.Errorf("CNPG: open audit coverage window: %w", err)
	}
	active := false
	defer func() {
		if !active {
			window.Close()
		}
	}()
	start, err := window.Start()
	if err != nil {
		return nil, nil, fmt.Errorf("CNPG: read audit coverage identity: %w", err)
	}
	a := &cnpgAuditCutAuthority{epoch: k.epoch, webhookName: dbordereffect.CNPGKindWriterFenceWebhook, kind: window, signingKey: cut}
	a.publication = newCNPGKindPublication(records, b, window.Start, start, pins, keys.platformServer)
	a.kindReady = func(ctx context.Context) bool { return k.tenantPKIReady(ctx, tenantPKI) }
	a.password = &cnpgKindPasswordWriter{peer: k, audit: window}
	a.guard = &cnpgKindGuardReconciler{
		openClient: keys.guardStateClient,
		openWitness: func(ctx context.Context) (cnpgGuardWitness, error) {
			return k.guardWitness(ctx, window, keys)
		},
		ready: a.publicationReady, armed: a.armed,
		live: func(ctx context.Context, active dbordereffect.WriterIdentity) bool {
			return window.CheckHeartbeat(ctx, k.heartbeatActors(active)) == nil
		},
	}
	a.createAudit = &cnpgKindCreateAuditWorker{audit: a, open: keys.createAuditClient}
	reader := installCNPGKindReader(server, a, pins)
	a.qualification = &cnpgKindQualificationWorker{
		ready: a.publicationReady, capture: reader.captureInstalledQualification, metadata: reader.captureInstalledTLSMetadata,
		material: reader.captureInstalledMaterial,
		open: func() (cnpgKindQualificationCall, error) {
			endpoint, err := keys.projectionEndpoint()
			if err != nil {
				return nil, err
			}
			return newCNPGKindQualificationClient(endpoint, qualificationCaptureTargetURI)
		},
	}
	reader.grants = newCNPGMaterialGrants(k, reader.confirmMaterialGrant)
	a.kindGrants = reader.grants
	if os.Getenv(kindidentity.CNPGMigrationHolderEnabledEnv) == "true" {
		a.migrationBroker = &cnpgKindMigrationBrokerWorker{reader: reader, peer: k, keys: keys}
		a.qualification.pollPublished = true
	}
	ops := ownerHTTPServer(":18081", nil, cnpgKindAuditTimeout)
	ops.Handler = http.HandlerFunc(a.serveOps)
	active = true
	return []*http.Server{server, ops}, a, nil
}
