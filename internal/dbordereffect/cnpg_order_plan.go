// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	cnpgOrderPlanVersion  = "1.31.0"
	cnpgApplicationDB     = "application"
	cnpgMigrationUser     = "app_migration"
	cnpgRuntimeUser       = "iori_example_app"
	cnpgApplicationSchema = "iori_example"
	cnpgDatabaseSuffix    = "-application"
	cnpgMigrationSuffix   = "-migration"
	cnpgRuntimeSuffix     = "-runtime"
)

var (
	cnpgPostgresImageTag = regexp.MustCompile(`^18\.[0-9]+([._-][A-Za-z0-9._-]+)?$`)
	cnpgOrderClusterName = regexp.MustCompile(`^iori-[0-9a-f]{24}-pg$`)
)

// CNPGOrderPlanProfile is the installed postgres-small profile. The two OCI
// references include both tag and digest. AdmissionProfileDigest identifies
// the qualified Kubernetes and CNPG defaulting chain, including the installed
// CRDs, operator configuration and matching webhook policy. The installer
// must enroll that identity independently of the database request.
// The renderer has one PostgreSQL 18 instance per order, with an explicitly
// selected storage class, PVC size and CPU/memory requests and limits.
type CNPGOrderPlanProfile struct {
	Namespace              NamespaceTarget
	Writer                 WriterIdentity
	OperatorImage          string
	PostgresImage          string
	AdmissionProfileDigest string
	StorageClass           string
	StorageGiB             uint32
	CPURequestMilli        uint32
	CPULimitMilli          uint32
	MemoryRequestMiB       uint32
	MemoryLimitMiB         uint32
	// AccountCA is set only by the installation for an account-root scope.
	AccountCA CNPGAccountCAEnrollment `json:",omitzero"`
	// RestrictRuntimeHBA is derived from live managed AccountCA enrollment.
	RestrictRuntimeHBA bool `json:"-"`
	// MigrationBootstrap is the installed V3 profile for new AccountCA orders.
	MigrationBootstrap bool `json:",omitempty"`
	// ExporterTLS binds the HTTPS exporter and the CNPG default SQL queries
	// to the signed profile. Only live installation enrollment may set it.
	ExporterTLS bool `json:",omitempty"`
}

// CNPGOrderPlanConfig installs a public-only approval verifier. ApprovedDirectory
// is a trusted directory of signed per-order artifacts. The approval signer is
// responsible for validating the independently enrolled native dry-run capture.
type CNPGOrderPlanConfig struct {
	Profile           CNPGOrderPlanProfile
	ApprovedDirectory string
	// OpenJournal opens the enrolled private directory for one file operation.
	// A caller closes each returned descriptor. Nil keeps the standalone path.
	OpenJournal   func(string) (*os.File, error)
	ApprovalKey   ed25519.PublicKey
	ReadMigration ReadCNPGMigrationNativeObservation
}

type CNPGOrderPlanRenderer struct {
	profile       CNPGOrderPlanProfile
	profileDigest string
	profiles      map[string]CNPGOrderPlanProfile
	readMigration ReadCNPGMigrationNativeObservation
	directory     string
	openJournal   func(string) (*os.File, error)
	approvalKey   ed25519.PublicKey
}

// CNPGOrderPlanDraft is the bounded submission for independent qualification.
// Its objects are in EffectRegistry order (Cluster, Database, MigrationRole,
// RuntimeRole). They are not approved post-default manifests.
type CNPGOrderPlanDraft struct {
	Order          dborderowner.EffectOrder
	ProfileDigest  string
	ApprovalFile   string
	DraftDigests   [cnpgResourceCount]string
	Objects        []CNPGCreateObject
	MaterialTarget CNPGMaterialTarget
	ServerTrust    CNPGAccountServerTrust         `json:",omitzero"`
	Migration      CNPGMigrationNativeObservation `json:",omitzero"`
}

// CNPGOrderPlan holds only the verified CNPG portion of the existing provider
// plan. The provider obtains its OpenBao descriptor independently.
type CNPGOrderPlan struct {
	ProfileDigest  string
	Objects        []CNPGCreateObject
	MaterialTarget CNPGMaterialTarget
	ServerTrust    CNPGAccountServerTrust         `json:",omitzero"`
	Migration      CNPGMigrationNativeObservation `json:",omitzero"`
	Descriptors    [cnpgResourceCount]dborderowner.EffectDescriptor
}

func NewCNPGOrderPlanRenderer(cfg CNPGOrderPlanConfig) (*CNPGOrderPlanRenderer, error) {
	profileDigest, err := CNPGOrderPlanProfileDigest(cfg.Profile)
	if err != nil || !filepath.IsAbs(cfg.ApprovedDirectory) || filepath.Clean(cfg.ApprovedDirectory) != cfg.ApprovedDirectory ||
		len(cfg.ApprovalKey) != ed25519.PublicKeySize || bytes.Equal(cfg.ApprovalKey, make([]byte, ed25519.PublicKeySize)) {
		return nil, dborderowner.ErrInvalid
	}
	renderer := &CNPGOrderPlanRenderer{profile: cfg.Profile, profileDigest: profileDigest, directory: cfg.ApprovedDirectory,
		openJournal: cfg.OpenJournal, approvalKey: bytes.Clone(cfg.ApprovalKey), readMigration: cfg.ReadMigration}
	// Only the installed profile can qualify new orders. When reopening a
	// frozen plan, recover the exact renderer committed by its signed digest.
	// Older variants share every pin, identity and resource limit.
	renderer.profiles = map[string]CNPGOrderPlanProfile{profileDigest: cfg.Profile}
	previous := cfg.Profile
	savePrevious := func(p CNPGOrderPlanProfile) error {
		digest, err := CNPGOrderPlanProfileDigest(p)
		if err == nil {
			renderer.profiles[digest] = p
		}
		return err
	}
	if previous.ExporterTLS {
		previous.ExporterTLS = false
		if err := savePrevious(previous); err != nil {
			return nil, err
		}
	}
	if previous.MigrationBootstrap {
		previous.MigrationBootstrap = false
		if err := savePrevious(previous); err != nil {
			return nil, err
		}
		if cfg.Profile.ExporterTLS {
			exporter := previous
			exporter.ExporterTLS = true
			if err := savePrevious(exporter); err != nil {
				return nil, err
			}
		}
	}
	if previous.RestrictRuntimeHBA {
		previous.RestrictRuntimeHBA = false
		if err := savePrevious(previous); err != nil {
			return nil, err
		}
	}
	return renderer, nil
}

// CNPGOrderPlanProfileDigest fingerprints the complete canonical profile used
// by a renderer or independently observed by the qualification authority.
func CNPGOrderPlanProfileDigest(p CNPGOrderPlanProfile) (string, error) {
	if !observedNamespaceValid(p.Namespace) || !principal.MatchString(p.Writer.Username) || !jwsv1.ValidJTI(p.Writer.UID) ||
		!p.validSettings() {
		return "", dborderowner.ErrInvalid
	}
	encoded, err := json.Marshal(p)
	if err != nil {
		return "", dborderowner.ErrInvalid
	}
	if p.ExporterTLS {
		return domainDigest("iori/database/cnpg/postgres-small-profile/v4", encoded), nil
	}
	if p.MigrationBootstrap {
		return domainDigest("iori/database/cnpg/postgres-small-profile/v3", encoded), nil
	}
	if p.RestrictRuntimeHBA {
		return domainDigest("iori/database/cnpg/postgres-small-profile/v2", encoded), nil
	}
	return domainDigest("iori/database/cnpg/postgres-small-profile/v1", encoded), nil
}

func (p CNPGOrderPlanProfile) validSettings() bool {
	if !p.validPlanShape() || !workloaddelivery.ValidMaterialDigest(p.AdmissionProfileDigest) {
		return false
	}
	if p.AccountCA == (CNPGAccountCAEnrollment{}) {
		return !p.RestrictRuntimeHBA && !p.MigrationBootstrap && !p.ExporterTLS
	}
	return p.AccountCA.valid(p.Namespace) && (!(p.MigrationBootstrap || p.ExporterTLS) || p.RestrictRuntimeHBA)
}

// ValidCNPGInstallationPlanSettings checks the immutable installation-wide
// inputs before binding the live admission digest and an accepted order scope.
func ValidCNPGInstallationPlanSettings(p CNPGOrderPlanProfile) bool {
	return p.Namespace == (NamespaceTarget{}) && p.Writer == (WriterIdentity{}) &&
		p.AccountCA == (CNPGAccountCAEnrollment{}) && p.AdmissionProfileDigest == "" && !p.RestrictRuntimeHBA && !p.MigrationBootstrap && !p.ExporterTLS && p.validPlanShape()
}

func (p CNPGOrderPlanProfile) validPlanShape() bool {
	operatorTag, operatorOK := cnpgOrderPlanImageTag(p.OperatorImage)
	postgresTag, postgresOK := cnpgOrderPlanImageTag(p.PostgresImage)
	return operatorOK && operatorTag == cnpgOrderPlanVersion && postgresOK && cnpgPostgresImageTag.MatchString(postgresTag) &&
		objectName(p.StorageClass) && p.StorageGiB > 0 &&
		p.CPURequestMilli > 0 && p.CPULimitMilli >= p.CPURequestMilli && p.MemoryRequestMiB > 0 && p.MemoryLimitMiB >= p.MemoryRequestMiB
}

func cnpgOrderPlanImageTag(image string) (string, bool) {
	name, digest, hasDigest := strings.Cut(image, "@")
	tagSeparator := strings.LastIndexByte(name, ':')
	if !hasDigest || tagSeparator <= strings.LastIndexByte(name, '/') || tagSeparator < 0 {
		return "", false
	}
	_, err := spec.ParseImage(name[:tagSeparator] + "@" + digest)
	return name[tagSeparator+1:], err == nil
}

func cnpgOrderPlanClusterName(namespace NamespaceTarget, order dborderowner.EffectOrder) (string, error) {
	if order.Key.Scope != namespace.Scope || !dnsLabel.MatchString(order.Key.RequestID) ||
		!jwsv1.ValidJTI(order.AttemptID) || !jwsv1.ValidJTI(order.DecisionID) {
		return "", dborderowner.ErrInvalid
	}
	coordinates, err := json.Marshal(struct {
		Namespace NamespaceTarget
		Order     dborderowner.EffectOrder
	}{namespace, order})
	if err != nil {
		return "", dborderowner.ErrInvalid
	}
	nameDigest := strings.TrimPrefix(domainDigest("iori/database/cnpg/order-name/v1", coordinates), "sha256:")
	return "iori-" + nameDigest[:24] + "-pg", nil
}

// CNPGMaterialTargetForOrder derives the names used by a native order and
// its exact Kubernetes read grants.
func CNPGMaterialTargetForOrder(namespace NamespaceTarget, order dborderowner.EffectOrder) (CNPGMaterialTarget, error) {
	cluster, err := cnpgOrderPlanClusterName(namespace, order)
	if err != nil {
		return CNPGMaterialTarget{}, err
	}
	return CNPGMaterialTarget{ClusterName: cluster, DatabaseName: cluster + cnpgDatabaseSuffix,
		RuntimeRoleName: cluster + cnpgRuntimeSuffix, Database: cnpgApplicationDB, DatabaseOwner: cnpgMigrationUser, RuntimeRole: cnpgRuntimeUser}, nil
}

// Draft renders the order's deterministic coordinates. Account-root drafts
// require an independent TLS Secret UID read before qualification can submit
// them for dry-run or seal them in a signed approval. V3 exposes coordinates
// here and renders object bodies after the independent migration readback.
func (r *CNPGOrderPlanRenderer) Draft(order dborderowner.EffectOrder) (CNPGOrderPlanDraft, error) {
	return r.draft(order, "")
}

func (r *CNPGOrderPlanRenderer) draft(order dborderowner.EffectOrder, tlsSecretUID string) (CNPGOrderPlanDraft, error) {
	if r == nil {
		return CNPGOrderPlanDraft{}, dborderowner.ErrInvalid
	}
	return r.draftForProfile(order, tlsSecretUID, r.profileDigest)
}

func (r *CNPGOrderPlanRenderer) draftForProfile(order dborderowner.EffectOrder, tlsSecretUID, profileDigest string) (CNPGOrderPlanDraft, error) {
	return r.draftForEvidence(order, tlsSecretUID, profileDigest, CNPGMigrationNativeObservation{}, time.Time{})
}

func (r *CNPGOrderPlanRenderer) migrationProfile(digest string) bool {
	return r.profiles[digest].MigrationBootstrap
}

func (r *CNPGOrderPlanRenderer) draftForEvidence(order dborderowner.EffectOrder, tlsSecretUID, profileDigest string,
	migration CNPGMigrationNativeObservation, now time.Time,
) (CNPGOrderPlanDraft, error) {
	profile, known := r.profiles[profileDigest]
	if !known {
		return CNPGOrderPlanDraft{}, dborderowner.ErrDenied
	}
	migrates := profile.MigrationBootstrap
	if !migrates && migration != (CNPGMigrationNativeObservation{}) {
		return CNPGOrderPlanDraft{}, dborderowner.ErrDenied
	}
	target, err := CNPGMaterialTargetForOrder(profile.Namespace, order)
	if err != nil {
		return CNPGOrderPlanDraft{}, err
	}
	cluster := target.ClusterName
	draft := CNPGOrderPlanDraft{Order: order, ProfileDigest: profileDigest, ApprovalFile: cluster + ".json",
		Objects: make([]CNPGCreateObject, cnpgResourceCount), MaterialTarget: target}
	clusterSpec := profile.clusterSpec()
	if profile.RestrictRuntimeHBA {
		clusterSpec["postgresql"] = map[string]any{"pg_hba": cnpgRuntimeHBARules()}
	}
	var trustAnnotation string
	if profile.AccountCA != (CNPGAccountCAEnrollment{}) {
		trust, err := CNPGAccountServerTrustCoordinates(profile, order)
		if err != nil || (tlsSecretUID != "" && !trust.validTLSSecretUID(tlsSecretUID, profile.Namespace)) {
			return CNPGOrderPlanDraft{}, dborderowner.ErrInvalid
		}
		trust.TLSSecret.UID = tlsSecretUID
		draft.ServerTrust = trust
		clusterSpec["certificates"] = map[string]string{"serverCASecret": trust.CASecret.Name, "serverTLSSecret": trust.TLSSecret.Name}
		encodedTrust, err := json.Marshal(trust)
		if err != nil {
			return CNPGOrderPlanDraft{}, dborderowner.ErrInvalid
		}
		trustAnnotation = string(encodedTrust)
	} else if tlsSecretUID != "" {
		return CNPGOrderPlanDraft{}, dborderowner.ErrInvalid
	}
	submissions := [cnpgResourceCount]struct {
		kind, name string
		spec       map[string]any
	}{
		{kind: "Cluster", name: cluster, spec: clusterSpec},
		{kind: "Database", name: draft.MaterialTarget.DatabaseName, spec: cnpgOrderDatabaseSpec(cluster)},
		{kind: "DatabaseRole", name: cluster + cnpgMigrationSuffix, spec: cnpgOrderRoleSpec(cluster, cnpgMigrationUser)},
		{kind: "DatabaseRole", name: draft.MaterialTarget.RuntimeRoleName, spec: cnpgOrderRoleSpec(cluster, cnpgRuntimeUser)},
	}
	if migrates {
		draft.MaterialTarget.DatabaseOwner = cnpgMigrationDatabaseOwner
		if migration != (CNPGMigrationNativeObservation{}) {
			if tlsSecretUID == "" || migration.ServerTLSSecret != draft.ServerTrust.TLSSecret {
				return CNPGOrderPlanDraft{}, dborderowner.ErrDenied
			}
			objects, err := draftCNPGMigrationNativeObjects(profile, order, migration, now)
			if err != nil {
				return CNPGOrderPlanDraft{}, err
			}
			draft.Migration = migration
			copy(draft.Objects, objects[:])
			for i, object := range draft.Objects {
				draft.DraftDigests[i], err = CreateBodyDigest(object.Target, object.Object)
				if err != nil {
					return CNPGOrderPlanDraft{}, err
				}
			}
			return draft, nil
		}
		if tlsSecretUID != "" {
			return CNPGOrderPlanDraft{}, dborderowner.ErrDenied
		}
	}
	for i, item := range submissions {
		target := CreateTarget{NamespaceTarget: profile.Namespace, Kind: item.kind, Resource: cnpgResource(item.kind), Name: item.name}
		if migrates {
			draft.Objects[i] = CNPGCreateObject{Operation: cnpgRegistryOrder[i], Target: target}
			continue
		}
		metadata := map[string]any{"name": item.name, "namespace": target.Namespace}
		if i == cnpgClusterIndex && trustAnnotation != "" {
			metadata["annotations"] = map[string]string{cnpgAccountServerTrustAnnotation: trustAnnotation}
		}
		body, err := json.Marshal(map[string]any{"apiVersion": cnpgGroup + "/" + cnpgVersion, "kind": item.kind,
			"metadata": metadata, "spec": item.spec})
		if err != nil {
			return CNPGOrderPlanDraft{}, dborderowner.ErrInvalid
		}
		digest, err := CreateBodyDigest(target, body)
		if err != nil {
			return CNPGOrderPlanDraft{}, err
		}
		draft.Objects[i] = CNPGCreateObject{Operation: cnpgRegistryOrder[i], Target: target, Object: body}
		draft.DraftDigests[i] = digest
	}
	return draft, nil
}

func cnpgRuntimeHBARules() []string {
	return []string{
		"hostssl " + cnpgApplicationDB + " " + cnpgRuntimeUser + " all scram-sha-256",
		"host all " + cnpgRuntimeUser + " all reject",
	}
}

func (p CNPGOrderPlanProfile) clusterSpec() map[string]any {
	// Preserve the exact draft bytes of pre-exporter signed plans.
	monitoring := map[string]any{"disableDefaultQueries": true}
	if p.ExporterTLS {
		monitoring = map[string]any{
			"disableDefaultQueries": false, "enablePodMonitor": false, "tls": map[string]bool{"enabled": true},
		}
	}
	return map[string]any{"imageName": p.PostgresImage, "instances": 1, "enableSuperuserAccess": false,
		"bootstrap": map[string]any{"initdb": map[string]string{"database": "bootstrap", "owner": "bootstrap_owner",
			"encoding": "UTF8", "localeCollate": "C", "localeCType": "C"}},
		"storage":    map[string]any{"size": cnpgBinaryQuantity(uint64(p.StorageGiB) * 1024), "storageClass": p.StorageClass, "resizeInUseVolumes": true},
		"monitoring": monitoring,
		"resources": map[string]any{
			"requests": map[string]string{"cpu": cnpgCPUQuantity(p.CPURequestMilli), "memory": cnpgBinaryQuantity(uint64(p.MemoryRequestMiB))},
			"limits":   map[string]string{"cpu": cnpgCPUQuantity(p.CPULimitMilli), "memory": cnpgBinaryQuantity(uint64(p.MemoryLimitMiB))},
		},
	}
}

func cnpgOrderRoleSpec(cluster, user string) map[string]any {
	return map[string]any{"cluster": map[string]string{"name": cluster}, "name": user, "login": true, "superuser": false,
		"createdb": false, "createrole": false, "replication": false, "bypassrls": false,
		"password": map[string]any{"mode": "generate", "criteria": map[string]int{"length": 24}},
		"ensure":   "present", "databaseRoleReclaimPolicy": "retain"}
}

func cnpgOrderDatabaseSpec(cluster string) map[string]any {
	runtimeGrant := map[string]string{"name": cnpgRuntimeUser, "type": "grant"}
	publicRevoke := map[string]string{"name": "public", "type": "revoke"}
	return map[string]any{"cluster": map[string]string{"name": cluster}, "name": cnpgApplicationDB, "owner": cnpgMigrationUser,
		"ensure": "present", "databaseReclaimPolicy": "retain", "permissions": map[string]any{
			"connect": []any{runtimeGrant, publicRevoke}, "temporary": []any{publicRevoke},
		}, "schemas": []any{map[string]any{"name": cnpgApplicationSchema, "owner": cnpgMigrationUser, "ensure": "present",
			"permissions": map[string]any{"usage": []any{runtimeGrant},
				"create": []any{map[string]string{"name": cnpgRuntimeUser, "type": "revoke"}}},
		}}}
}

func cnpgCPUQuantity(milli uint32) string {
	if milli%1000 == 0 {
		return strconv.FormatUint(uint64(milli/1000), 10)
	}
	return strconv.FormatUint(uint64(milli), 10) + "m"
}

func cnpgBinaryQuantity(mebi uint64) string {
	for _, unit := range []struct {
		mebi   uint64
		suffix string
	}{{1 << 40, "Ei"}, {1 << 30, "Pi"}, {1 << 20, "Ti"}, {1 << 10, "Gi"}, {1, "Mi"}} {
		if mebi%unit.mebi == 0 {
			return strconv.FormatUint(mebi/unit.mebi, 10) + unit.suffix
		}
	}
	return ""
}
