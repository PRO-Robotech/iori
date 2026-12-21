// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"math"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

type nativeCNPGWriterGuardFile struct {
	Version        int                      `json:"version"`
	APIServerUID   string                   `json:"apiServerUid"`
	VWCName        string                   `json:"validatingWebhookConfiguration"`
	Timeout        Duration                 `json:"timeout"`
	Endpoint       nativeCNPGGuardEndpoint  `json:"endpoint"`
	Qualifier      nativeCNPGGuardQualifier `json:"qualifier"`
	ReadTokenFile  string                   `json:"vwcReadTokenFile"`
	LeaseFile      string                   `json:"leaseFile,omitempty"`
	Kind           *cnpgKindGuardEnrollment `json:"kind,omitempty"`
	LeasePublicKey string                   `json:"leasePublicKey"`
}

// Only installation sizing and pinned images belong in guard.json. Namespace,
// writer, admission and tenant PKI are resolved by the controller at runtime.
// The keys are the exact public installation-profile.json names used by CNPG.
type cnpgInstallationSettings struct {
	OperatorImage    string `json:"OperatorImage"`
	PostgresImage    string `json:"PostgresImage"`
	StorageClass     string `json:"StorageClass"`
	StorageGiB       uint32 `json:"StorageGiB"`
	CPURequestMilli  uint32 `json:"CPURequestMilli"`
	CPULimitMilli    uint32 `json:"CPULimitMilli"`
	MemoryRequestMiB uint32 `json:"MemoryRequestMiB"`
	MemoryLimitMiB   uint32 `json:"MemoryLimitMiB"`
}

func (p cnpgInstallationSettings) plan() dbordereffect.CNPGOrderPlanProfile {
	return dbordereffect.CNPGOrderPlanProfile{
		OperatorImage: p.OperatorImage, PostgresImage: p.PostgresImage,
		StorageClass: p.StorageClass, StorageGiB: p.StorageGiB, CPURequestMilli: p.CPURequestMilli,
		CPULimitMilli: p.CPULimitMilli, MemoryRequestMiB: p.MemoryRequestMiB, MemoryLimitMiB: p.MemoryLimitMiB,
	}
}

type cnpgKindGuardEnrollment struct {
	Reader        ReadOwner                `json:"reader"`
	ClientPinsUID string                   `json:"clientPinsUid"`
	Profile       cnpgInstallationSettings `json:"profile"`
}

type nativeCNPGGuardEndpoint struct {
	URL              string `json:"url"`
	ServiceNamespace string `json:"serviceNamespace"`
	ServiceName      string `json:"serviceName"`
	ServicePort      int    `json:"servicePort"`
	CABundleSHA256   string `json:"caBundleSha256"`
}

type nativeCNPGGuardQualifier struct {
	Username string `json:"username"`
	UID      string `json:"uid"`
}

func loadNativeCNPGWriterGuard(path string, cnpg dborderbridge.NativeCNPGAuthorities) (*dbordereffect.CNPGWriterGuard, error) {
	return loadNativeCNPGWriterGuardWithReader(path, cnpg, (*cnpgKindGuardEnrollment).leaseReader)
}

func loadNativeCNPGWriterGuardWithReader(path string, cnpg dborderbridge.NativeCNPGAuthorities,
	kindReader func(*cnpgKindGuardEnrollment, dbordereffect.CNPGWriterGuardConfig, string, string, *x509.CertPool) (dbordereffect.ReadCNPGWriterGuardLease, error),
) (*dbordereffect.CNPGWriterGuard, error) {
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	defer clear(raw)
	var cfg nativeCNPGWriterGuardFile
	if err := decodeStrictJSON(raw, &cfg, "database order writer guard configuration"); err != nil {
		return nil, err
	}
	if !validMaterialPath(cfg.ReadTokenFile) || path == cfg.ReadTokenFile {
		return nil, dborderowner.ErrInvalid
	}
	public, err := decodeProofKey(cfg.LeasePublicKey)
	if err != nil || public.Equal(cnpg.Plan.ApprovalKey) {
		return nil, dborderowner.ErrInvalid
	}
	var lease dbordereffect.ReadCNPGWriterGuardLease
	var caPin [sha256.Size]byte
	switch cfg.Version {
	case 1:
		if cfg.Kind != nil || !validMaterialPath(cfg.LeaseFile) || cfg.ReadTokenFile == cfg.LeaseFile || path == cfg.LeaseFile {
			return nil, dborderowner.ErrInvalid
		}
		if decoded, err := hex.Decode(caPin[:], []byte(cfg.Endpoint.CABundleSHA256)); err != nil ||
			cfg.Endpoint.ServicePort < 0 || cfg.Endpoint.ServicePort > math.MaxUint16 ||
			decoded != len(caPin) || hex.EncodeToString(caPin[:]) != cfg.Endpoint.CABundleSHA256 {
			return nil, dborderowner.ErrInvalid
		}
		lease, err = dbordereffect.NewCNPGWriterGuardLeaseFile(cfg.LeaseFile)
		if err != nil {
			return nil, err
		}
	case 3:
		if cfg.Kind == nil || cfg.LeaseFile != "" || cfg.ReadTokenFile != "/var/run/iori/cnpg-native/webhook-inventory.token" ||
			cfg.Endpoint != (nativeCNPGGuardEndpoint{ServiceNamespace: "prt-iori", ServiceName: "iori-controller-native-create", ServicePort: 443}) ||
			cfg.VWCName != "iori-controller-cnpg-create" || cnpg.Observer.WebhookName != "cnpg-create.iori.pro-robotech.io" ||
			cnpg.Writer.Namespace.Namespace != "prt-cnpg" || cnpg.Writer.Writer.Username != "system:serviceaccount:prt-iori:iori-controller" ||
			cfg.Qualifier.Username != "system:serviceaccount:prt-cnpg:iori-cnpg-qualification-capture" ||
			!dbordereffect.ValidCNPGInstallationPlanSettings(cfg.Kind.Profile.plan()) {
			return nil, dborderowner.ErrInvalid
		}
		const dir = "/var/run/iori/database-qualification/"
		ca, err := readMaterial(dir+"activation-ca.crt", maxCertificateSize, false)
		if err != nil {
			return nil, dborderowner.ErrUnavailable
		}
		if err := verifyQualificationServingCertificate(dir+"activation.crt", "iori-controller-native-create.prt-iori.svc", ca); err != nil {
			return nil, err
		}
		caPin = sha256.Sum256(ca)
	default:
		return nil, dborderowner.ErrInvalid
	}
	// Take the route, serving key, scope and writer from the native provider.
	// The guard file enrolls the API-server lifetime and admission destination.
	writer := cnpg.Writer
	server := dbordereffect.CNPGWriterGuardAPIServer{
		Origin: writer.Origin, UID: cfg.APIServerUID, SPKISHA256: writer.ServerSPKISHA256,
	}
	token := effectTokenFile(cfg.ReadTokenFile, true)
	webhook := cnpg.Observer.WebhookName
	roots, err := LoadRoots(writer.CAFile)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	readVWC, err := dbordereffect.NewCNPGWriterGuardVWCReader(dbordereffect.CNPGWriterGuardVWCReaderConfig{
		Query:  dbordereffect.CNPGWriterGuardVWCQuery{APIServer: server, Name: cfg.VWCName, WebhookName: webhook},
		CAFile: writer.CAFile, RootCAs: roots, Timeout: cfg.Timeout.Value(),
		Credentials: func(ctx context.Context, _ dbordereffect.CNPGWriterGuardAPIServer) (string, error) {
			return token(ctx)
		},
	})
	if err != nil {
		return nil, err
	}
	guard := dbordereffect.CNPGWriterGuardConfig{
		Namespace: dbordereffect.CNPGWriterGuardTarget(writer.Namespace, writer.Writer), Writer: writer.Writer,
		APIServer: server, VWCName: cfg.VWCName, WebhookName: webhook,
		Endpoint: dbordereffect.CNPGWriterGuardWebhookEndpoint{URL: cfg.Endpoint.URL, ServiceNamespace: cfg.Endpoint.ServiceNamespace,
			ServiceName: cfg.Endpoint.ServiceName, ServicePort: uint16(cfg.Endpoint.ServicePort), CABundleSHA256: caPin},
		Qualifier:      dbordereffect.WriterIdentity{Username: cfg.Qualifier.Username, UID: cfg.Qualifier.UID},
		LeasePublicKey: public, Timeout: cfg.Timeout.Value(), ReadVWC: readVWC, ReadLease: lease,
	}
	if cfg.Kind != nil {
		guard.ReadLease, err = kindReader(cfg.Kind, guard, writer.CAFile, cfg.ReadTokenFile, roots)
		if err != nil {
			return nil, err
		}
	}
	return dbordereffect.NewCNPGWriterGuard(guard)
}

type cnpgWriterGuardAuditFile struct {
	Version      int    `json:"version"`
	AuditFile    string `json:"auditFile"`
	CutPublicKey string `json:"cutPublicKey"`
}

// CollectCNPGWriterGuardLease runs in the protected installation operator.
// ReadCut is the independent audit authority's challenged proof port. The
// collector still needs the operator's separate ReadFence authority and the
// original writer credential. Publish the returned bytes atomically at the
// enrolled provider lease path after a successful run.
func CollectCNPGWriterGuardLease(ctx context.Context, cfg dbordereffect.CNPGWriterGuardCollectorConfig,
	auditConfigFile string, readCut dbordereffect.ReadCNPGWriterGuardAuditCut,
) ([]byte, error) {
	collector, err := loadCNPGWriterGuardCollector(cfg, auditConfigFile, readCut)
	if err != nil {
		return nil, err
	}
	signed, err := collector.Collect(ctx)
	if err != nil {
		return nil, err
	}
	return dbordereffect.EncodeCNPGWriterGuardLease(signed)
}

func loadCNPGWriterGuardCollector(cfg dbordereffect.CNPGWriterGuardCollectorConfig, path string,
	readCut dbordereffect.ReadCNPGWriterGuardAuditCut,
) (*dbordereffect.CNPGWriterGuardCollector, error) {
	if cfg.ReadAudit != nil || readCut == nil || len(cfg.SigningKey) != ed25519.PrivateKeySize {
		return nil, dborderowner.ErrInvalid
	}
	raw, err := readMaterial(path, maxConfigSize, false)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	defer clear(raw)
	var file cnpgWriterGuardAuditFile
	if err := decodeStrictJSON(raw, &file, "database order writer guard audit configuration"); err != nil {
		return nil, err
	}
	cutKey, err := decodeProofKey(file.CutPublicKey)
	if err != nil || file.Version != 1 || !validMaterialPath(file.AuditFile) || file.AuditFile == path ||
		cutKey.Equal(cfg.FencePublicKey) || cutKey.Equal(cfg.SigningKey.Public()) || cutKey.Equal(cfg.PlanApprovalKey) {
		return nil, dborderowner.ErrInvalid
	}
	cfg.ReadAudit, err = dbordereffect.NewCNPGWriterGuardAuditFile(dbordereffect.CNPGWriterGuardAuditFileConfig{
		APIServer: cfg.APIServer, Namespace: cfg.Namespace, Path: file.AuditFile, CutPublicKey: cutKey, ReadCut: readCut,
	})
	if err != nil {
		return nil, err
	}
	return dbordereffect.NewCNPGWriterGuardCollector(cfg)
}
