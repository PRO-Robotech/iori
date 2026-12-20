// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

const (
	DatabaseEnrollmentKubernetesVersion = 2
	databaseKubernetesAuthRead          = "sys/mounts/auth/" + FoundationAuthMount
)

const (
	databaseKubernetesReader = iota
	databaseKubernetesWriter
	databaseKubernetesObserver
	databaseKubernetesNamespaceReader
	databaseKubernetesBindingMountReader
)

// DatabaseEnrollmentKubernetesReceipt names the exact control-plane
// roles on the parent namespace's Kubernetes auth mount. It holds no tokens.
type DatabaseEnrollmentKubernetesReceipt struct {
	AuthNamespace        string `json:"authNamespace"`
	ReaderRole           string `json:"readerRole"`
	WriterRole           string `json:"writerRole"`
	ObserverRole         string `json:"observerRole"`
	NamespaceReadRole    string `json:"namespaceReadRole"`
	BindingMountReadRole string `json:"bindingMountReadRole"`
}

type databaseKubernetesEnrollmentPlan struct {
	scope         dborderowner.Scope
	generation    string
	names         dbordereffect.OpenBaoDatabaseEnrollmentNames
	namespacePath string
	roles         [5]DatabaseEnrollmentKubernetesRole
	digest        string
}

// DatabaseKubernetesEnrollmentManifest returns the canonical public V2
// role names and plan digest. Live readback is required to authorize use.
func DatabaseKubernetesEnrollmentManifest(scope dborderowner.Scope, generation string) (DatabaseEnrollmentKubernetesReceipt, string, error) {
	plan, err := planDatabaseKubernetesEnrollment(scope, generation)
	if err != nil {
		return DatabaseEnrollmentKubernetesReceipt{}, "", err
	}
	return plan.manifest(), plan.digest, nil
}

func planDatabaseKubernetesEnrollment(scope dborderowner.Scope, generation string) (databaseKubernetesEnrollmentPlan, error) {
	var none databaseKubernetesEnrollmentPlan
	names, err := dbordereffect.DatabaseEnrollmentNames(scope, generation)
	if err != nil || !dborderbridge.ValidNativePublicationScope(scope) {
		return none, dborderowner.ErrInvalid
	}
	const parent = dbordereffect.DatabaseEnrollmentParentNamespace
	child := strings.TrimPrefix(names.Namespace, parent+"/")
	namespace := "sys/namespaces/" + child
	digest := sha256.Sum256([]byte("iori/database/openbao/kubernetes-roles/v2\x00" + names.Namespace + "\x00" + generation))
	suffix := hex.EncodeToString(digest[:16])
	readerName := databaseEnrollmentRoleNamePrefix + suffix + "-r"
	writerName := databaseEnrollmentRoleNamePrefix + suffix + "-w"
	observerName := databaseEnrollmentObserverPrefix + suffix
	probeRoleName := func(path string) string {
		pin := sha256.Sum256([]byte("iori/database/openbao/kubernetes-provider-read/v2\x00" + suffix + "\x00" + path))
		return databaseEnrollmentObserverPrefix + hex.EncodeToString(pin[:16])
	}
	bindingMountPath := child + "/sys/mounts/" + databaseBindingMount
	namespaceReaderName := probeRoleName(namespace)
	bindingMountReaderName := probeRoleName(bindingMountPath)
	reads := map[string]databaseEnrollmentACL{
		namespace:                  databaseEnrollmentRead("sudo"),
		databaseKubernetesAuthRead: databaseEnrollmentRead("sudo"),
	}
	for _, name := range [...]string{readerName, writerName, observerName, namespaceReaderName, bindingMountReaderName} {
		reads["sys/policies/acl/"+name] = databaseEnrollmentRead()
		reads["auth/"+FoundationAuthMount+"/role/"+name] = databaseEnrollmentRead()
	}

	writes := map[string]databaseEnrollmentACL{
		namespace: databaseEnrollmentWrite(map[string][]any{"custom_metadata": {}}, "sudo"),
	}
	for _, mount := range [...]string{databasePrimaryMount, databaseBindingMount} {
		path, config := child+"/sys/mounts/"+mount, child+"/"+mount+"/config"
		reads[path] = databaseEnrollmentRead("sudo")
		reads[config] = databaseEnrollmentRead()
		writes[path] = databaseEnrollmentWrite(map[string][]any{"type": {"kv"}, "options": {}}, "sudo")
		writes[config] = databaseEnrollmentWrite(map[string][]any{"cas_required": {true}})
	}
	// The installer needs the child inventory to establish mount absence.
	// The independent observer only sees the two literal mount paths.
	readerPaths := maps.Clone(reads)
	readerPaths[child+"/sys/mounts"] = databaseEnrollmentRead("sudo")
	reader, err := newDatabaseEnrollmentKubernetesRole(readerName, readerPaths)
	if err != nil {
		return none, err
	}
	writer, err := newDatabaseEnrollmentKubernetesRole(writerName, writes)
	if err != nil {
		return none, err
	}
	observer, err := newDatabaseEnrollmentObserverRole(observerName, reads)
	if err != nil {
		return none, err
	}
	namespaceReader, err := newDatabaseEnrollmentObserverRole(namespaceReaderName, map[string]databaseEnrollmentACL{namespace: reads[namespace]})
	if err != nil {
		return none, err
	}
	bindingMountReader, err := newDatabaseEnrollmentObserverRole(bindingMountReaderName, map[string]databaseEnrollmentACL{bindingMountPath: reads[bindingMountPath]})
	if err != nil {
		return none, err
	}
	roles := [5]DatabaseEnrollmentKubernetesRole{reader, writer, observer, namespaceReader, bindingMountReader}
	raw, err := json.Marshal(roles)
	if err != nil {
		return none, dborderowner.ErrInvalid
	}
	planDigest := sha256.Sum256(append([]byte("iori/database/openbao/kubernetes-enrollment/v2\x00"), raw...))
	return databaseKubernetesEnrollmentPlan{
		scope: scope, generation: generation, names: names, namespacePath: databaseEnrollmentNamespacePath(names.Namespace),
		roles: roles, digest: hex.EncodeToString(planDigest[:]),
	}, nil
}

func (p databaseKubernetesEnrollmentPlan) manifest() DatabaseEnrollmentKubernetesReceipt {
	return DatabaseEnrollmentKubernetesReceipt{
		AuthNamespace:        dbordereffect.DatabaseEnrollmentParentNamespace,
		ReaderRole:           p.roles[databaseKubernetesReader].Name,
		WriterRole:           p.roles[databaseKubernetesWriter].Name,
		ObserverRole:         p.roles[databaseKubernetesObserver].Name,
		NamespaceReadRole:    p.roles[databaseKubernetesNamespaceReader].Name,
		BindingMountReadRole: p.roles[databaseKubernetesBindingMountReader].Name,
	}
}

func (p databaseKubernetesEnrollmentPlan) metadata() map[string]string {
	return map[string]string{
		"iori_database_generation":   p.generation,
		"iori_database_plan_sha256":  p.digest,
		"iori_database_auth_version": "2",
	}
}

// ReconcileBaoDatabaseKubernetesEnrollment installs the exact authorization
// plan and two isolated KV v2 mounts using only Kubernetes credentials.
func ReconcileBaoDatabaseKubernetesEnrollment(ctx context.Context, cfg DatabaseEnrollmentReconcileConfig,
	scope dborderowner.Scope, generation string,
) (DatabaseEnrollmentReceipt, error) {
	var none DatabaseEnrollmentReceipt
	if cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) {
		return none, dborderowner.ErrInvalid
	}
	plan, err := planDatabaseKubernetesEnrollment(scope, generation)
	if err != nil {
		return none, err
	}
	bao, err := newDatabaseEnrollmentBao(ctx, cfg)
	if err != nil {
		return none, err
	}
	defer bao.http.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, databaseEnrollmentReconcileTimeout)
	defer cancel()
	before, err := confirmDatabaseKubernetesEnrollment(ctx, cfg.Confirm, scope, generation)
	if err != nil {
		return none, err
	}
	checkCurrent := func(ctx context.Context) (time.Time, error) {
		fresh, err := confirmDatabaseKubernetesEnrollment(ctx, cfg.Confirm, scope, generation)
		if err != nil || !fresh.sameAssignment(before) {
			return time.Time{}, dborderowner.ErrUnavailable
		}
		return fresh.ValidUntil, nil
	}
	issuer, err := bao.newDatabaseEnrollmentRoleIssuer(ctx, cfg.KubernetesJWT, before)
	if err != nil {
		return none, err
	}
	if err := issuer.issue(ctx, plan.roles[:], checkCurrent); err != nil {
		return none, err
	}
	reader, readerUntil, err := bao.loginDatabaseEnrollment(ctx, cfg.KubernetesJWT, before, plan.roles[databaseKubernetesReader])
	if err != nil {
		return none, err
	}
	writer, writerUntil, err := bao.loginDatabaseEnrollment(ctx, cfg.KubernetesJWT, before, plan.roles[databaseKubernetesWriter])
	if err != nil {
		return none, err
	}
	ctx, expire := context.WithDeadline(ctx, earlierDatabaseEnrollmentDeadline(readerUntil, writerUntil))
	defer expire()
	if err := bao.verifyDatabaseKubernetesRoles(ctx, reader, plan); err != nil {
		return none, err
	}
	installer := databaseEnrollmentClient{baoClient: bao, checkWrite: checkCurrent}
	if err := installer.installDatabaseKubernetesMounts(ctx, reader, writer, plan); err != nil {
		return none, err
	}
	receipt, err := bao.readDatabaseKubernetesEnrollment(ctx, reader, plan)
	if err != nil {
		return none, err
	}
	until, err := checkCurrent(ctx)
	if err != nil || checkDatabaseEnrollmentDeadline(ctx, until) != nil {
		return none, dborderowner.ErrUnavailable
	}
	return receipt, nil
}

func confirmDatabaseKubernetesEnrollment(ctx context.Context, confirm BaoDatabaseEnrollmentConfirmationSource,
	scope dborderowner.Scope, generation string,
) (DatabaseEnrollmentConfirmation, error) {
	var none DatabaseEnrollmentConfirmation
	if ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	started := time.Now()
	fact, err := confirm(ctx, scope, generation)
	if err != nil || ctx.Err() != nil || !fact.ValidEnrollment(scope, generation, started, time.Now()) {
		return none, dborderowner.ErrUnavailable
	}
	return fact, nil
}

func (b databaseEnrollmentClient) installDatabaseKubernetesMounts(ctx context.Context, reader, writer string, plan databaseKubernetesEnrollmentPlan) error {
	metadata := plan.metadata()
	_, err := b.ensureDatabaseEnrollmentRecord(ctx, reader, writer, plan.namespacePath, plan.namespacePath,
		map[string]any{"custom_metadata": metadata}, func(data map[string]any) bool {
			return verifiedDatabaseEnrollmentNamespace(data, plan.names.Namespace, metadata) != ""
		})
	if err != nil {
		return err
	}
	for _, mount := range [...]string{databasePrimaryMount, databaseBindingMount} {
		if _, err := b.ensureDatabaseEnrollmentMount(ctx, reader, writer, plan.names.Namespace+"/", mount); err != nil {
			return err
		}
	}
	return nil
}

func (b baoClient) verifyDatabaseKubernetesRoles(ctx context.Context, token string, plan databaseKubernetesEnrollmentPlan) error {
	for _, role := range plan.roles {
		policy, err := b.readDatabaseEnrollmentRecord(ctx, token, role.PolicyPath)
		if err != nil {
			return errors.Join(dborderowner.ErrUnavailable, err)
		}
		if !matchesDatabaseEnrollmentPolicy(policy, role) {
			return fmt.Errorf("OpenBao database Kubernetes policy %s: %w", role.Name, dborderowner.ErrDenied)
		}
		record, err := b.readDatabaseEnrollmentRecord(ctx, token, role.RolePath)
		if err != nil {
			return errors.Join(dborderowner.ErrUnavailable, err)
		}
		if !matchesDatabaseManagedKubernetesRole(record, role) {
			return fmt.Errorf("OpenBao database Kubernetes role %s: %w", role.Name, dborderowner.ErrDenied)
		}
	}
	return nil
}

// The installer and observer use the same native readback with different
// credentials. Neither accepts any configuration material from a report.
func (b baoClient) readDatabaseKubernetesEnrollment(ctx context.Context, token string, plan databaseKubernetesEnrollmentPlan) (DatabaseEnrollmentReceipt, error) {
	var none DatabaseEnrollmentReceipt
	metadata := plan.metadata()
	readNamespace := func() (string, error) {
		record, err := b.readDatabaseEnrollmentRecord(ctx, token, plan.namespacePath)
		return verifiedDatabaseEnrollmentNamespace(record, plan.names.Namespace, metadata), err
	}
	namespaceID, err := readNamespace()
	if err != nil {
		return none, errors.Join(dborderowner.ErrUnavailable, err)
	}
	if namespaceID == "" {
		return none, fmt.Errorf("OpenBao database Kubernetes namespace metadata: %w", dborderowner.ErrDenied)
	}
	authPath := dbordereffect.DatabaseEnrollmentParentNamespace + "/" + databaseKubernetesAuthRead
	auth, err := b.readDatabaseEnrollmentRecord(ctx, token, authPath)
	authAccessor := databaseEnrollmentMountAccessor(auth, "kubernetes", "auth_kubernetes_")
	if err != nil {
		return none, errors.Join(dborderowner.ErrUnavailable, err)
	}
	if authAccessor == "" {
		return none, fmt.Errorf("OpenBao database Kubernetes auth mount: %w", dborderowner.ErrDenied)
	}
	readMount := func(mount string) (string, error) {
		base := plan.names.Namespace + "/"
		record, err := b.readDatabaseEnrollmentRecord(ctx, token, base+"sys/mounts/"+mount)
		if err != nil {
			return "", err
		}
		config, err := b.readDatabaseEnrollmentRecord(ctx, token, base+mount+"/config")
		return verifiedDatabaseEnrollmentKVMount(record, config), err
	}
	primary, err := readMount(databasePrimaryMount)
	if err != nil {
		return none, errors.Join(dborderowner.ErrUnavailable, err)
	}
	if primary == "" {
		return none, fmt.Errorf("OpenBao database Kubernetes primary mount: %w", dborderowner.ErrDenied)
	}
	binding, err := readMount(databaseBindingMount)
	if err != nil {
		return none, errors.Join(dborderowner.ErrUnavailable, err)
	}
	if binding == "" || primary == binding {
		return none, fmt.Errorf("OpenBao database Kubernetes binding mount: %w", dborderowner.ErrDenied)
	}
	if err := b.verifyDatabaseKubernetesRoles(ctx, token, plan); err != nil {
		return none, err
	}
	currentNamespace, err := readNamespace()
	if err != nil || databaseEnrollmentContextErr(ctx) != nil {
		return none, errors.Join(dborderowner.ErrUnavailable, err)
	}
	if namespaceID != currentNamespace {
		return none, fmt.Errorf("OpenBao database Kubernetes namespace changed during the read: %w", dborderowner.ErrDenied)
	}
	manifest := plan.manifest()
	return DatabaseEnrollmentReceipt{
		Version: DatabaseEnrollmentKubernetesVersion, Scope: plan.scope, Generation: plan.generation,
		Namespace: plan.names.Namespace, NamespaceID: namespaceID, PrimaryMount: databasePrimaryMount, PrimaryAccessor: primary,
		BindingMount: databaseBindingMount, BindingAccessor: binding, AuthMount: FoundationAuthMount, AuthMountAccessor: authAccessor,
		OrderPrefix: plan.names.OrderPrefix, PlanSHA256: plan.digest, Kubernetes: &manifest,
	}, nil
}
