// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package workloaddelivery reads pinned Vault values for an approved Pod.
package workloaddelivery

import (
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	configVersion = 1
	maxBindings   = 32
)

var (
	ErrConfig = errors.New("invalid workload delivery configuration or Pod identity")
	ErrIssuer = errors.New("Kaname workload grant unavailable or invalid")
	ErrVault  = errors.New("Vault workload version unavailable or invalid")

	digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	pathSegment   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
	compactJWT    = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
)

// Scope identifies the exact private delivery plan. In the production profile
// the delivery owner verifies this context independently of the Kaname JWT.
type Scope struct {
	InstallationID       string `json:"installationId"`
	ClusterID            string `json:"clusterId"`
	AccountID            string `json:"accountId"`
	ProjectID            string `json:"projectId"`
	ApplicationID        string `json:"applicationId"`
	EnvironmentID        string `json:"environmentId"`
	ComponentID          string `json:"componentId"`
	NamespaceUID         string `json:"namespaceUid"`
	ServiceAccountUID    string `json:"serviceAccountUid"`
	ProfileID            string `json:"profileId"`
	ProfileDigest        string `json:"profileDigest"`
	LaunchPlanDigest     string `json:"launchPlanDigest"`
	VaultNamespace       string `json:"vaultNamespace"`
	AssignmentGeneration string `json:"assignmentGeneration"`
	Revision             string `json:"revision"`
}

// Valid checks the plan identity independently of the delivery transport.
func (s Scope) Valid() bool {
	return s.validIdentity() && digestPattern.MatchString(s.LaunchPlanDigest)
}

// ValidForPreparation accepts the workload identity before the launch plan
// exists. It cannot identify a sealed plan or be used for direct delivery.
func (s Scope) ValidForPreparation() bool {
	return s.validIdentity() && s.LaunchPlanDigest == ""
}

func (s Scope) validIdentity() bool {
	return jwsv1.ValidID(s.InstallationID) && pathSegment.MatchString(s.ClusterID) && jwsv1.ValidID(s.AccountID) &&
		jwsv1.ValidID(s.ProjectID) && jwsv1.ValidApplicationID(s.ApplicationID) && jwsv1.ValidEnvironmentID(s.EnvironmentID) &&
		pathSegment.MatchString(s.ComponentID) && jwsv1.ValidJTI(s.NamespaceUID) && jwsv1.ValidJTI(s.ServiceAccountUID) &&
		jwsv1.ValidID(s.ProfileID) && digestPattern.MatchString(s.ProfileDigest) &&
		positiveDecimal(s.AssignmentGeneration) && positiveDecimal(s.Revision)
}

// Reference addresses exactly one physical KV v2 version.
type Reference struct {
	Path    string `json:"path"`
	Version string `json:"version"`
}

type Binding struct {
	Reference
	Kind                  string `json:"kind"`
	Key                   string `json:"key"`
	FileName              string `json:"fileName"`
	DatabaseBindingDigest string `json:"databaseBindingDigest,omitempty"`
}

// Config comes from a trusted, read-only delivery plan.
type Config struct {
	Version              int                   `json:"version"`
	Scope                Scope                 `json:"scope"`
	KanameOrigin         string                `json:"kanameOrigin"`
	VaultOrigin          string                `json:"vaultOrigin"`
	SubjectTokenAudience string                `json:"subjectTokenAudience"`
	VaultAudience        string                `json:"vaultAudience"`
	Issuer               string                `json:"issuer"`
	SubjectID            string                `json:"subjectId"`
	KeyID                string                `json:"keyId"`
	Bindings             []Binding             `json:"bindings"`
	JobMigration         JobMigrationSelection `json:"jobMigration,omitzero"`
}

type Trust struct {
	KanameRootCAs *x509.CertPool
	VaultRootCAs  *x509.CertPool
	SigningKey    *rsa.PublicKey
}

type Value struct {
	FileName string
	Version  int64
	Value    string
}

func deliveryReferences(c Config, trust Trust, podUID string, assertion []byte) ([]Reference, error) {
	if !c.JobMigration.IsZero() || !jwsv1.ValidJTI(podUID) || len(assertion) > 16<<10 || !compactJWT.Match(assertion) ||
		!validTrust(trust.KanameRootCAs) || !validTrust(trust.VaultRootCAs) || !validWorkloadGrantKey(trust.SigningKey) {
		return nil, ErrConfig
	}
	return c.references()
}

// Validate checks the delivery configuration independently of a Pod credential.
func (c Config) Validate() error {
	_, err := c.references()
	return err
}

func (c Config) references() ([]Reference, error) {
	if c.Version != configVersion || !c.Scope.Valid() || !validOrigin(c.KanameOrigin, "") || !validOrigin(c.VaultOrigin, c.Scope.VaultNamespace) ||
		!validTrustName(c.SubjectTokenAudience) || !validTrustName(c.VaultAudience) || c.SubjectTokenAudience == c.VaultAudience ||
		!validTrustName(c.Issuer) || !jwsv1.ValidID(c.KeyID) || !ValidSubjectID(c.SubjectID) ||
		c.Bindings == nil || len(c.Bindings) > maxBindings || !c.JobMigration.MatchesBindings(c.Bindings) {
		return nil, ErrConfig
	}
	files := make(map[string]bool, len(c.Bindings))
	kinds := make(map[Reference]string, len(c.Bindings))
	refs := make([]Reference, 0, len(c.Bindings))
	for _, binding := range c.Bindings {
		if !ValidBinding(binding) || files[binding.FileName] {
			return nil, ErrConfig
		}
		files[binding.FileName] = true
		if kind, exists := kinds[binding.Reference]; exists {
			if kind != binding.Kind {
				return nil, ErrConfig
			}
			continue
		}
		kinds[binding.Reference] = binding.Kind
		refs = append(refs, binding.Reference)
	}
	return refs, nil
}

// ValidSubjectID checks a Kaname service account subject.
func ValidSubjectID(subject string) bool {
	id, ok := strings.CutPrefix(subject, "service_account:")
	return ok && jwsv1.ValidID(id)
}

func validTrustName(value string) bool {
	return value != "" && len(value) <= 1024 && utf8.ValidString(value) &&
		strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) == -1
}

func validTrust(roots *x509.CertPool) bool {
	return roots != nil && !roots.Equal(x509.NewCertPool())
}

func validOrigin(origin, namespace string) bool {
	return (vaultkv.Endpoint{Origin: origin, Namespace: namespace, KVMount: "kv", AuthMode: vaultkv.AuthKanameJWT}).Validate() == nil
}

func positiveDecimal(value string) bool {
	parsed, err := strconv.ParseInt(value, 10, 64)
	return err == nil && parsed > 0 && strconv.FormatInt(parsed, 10) == value
}

// Valid checks a literal KV v2 data path and canonical physical version.
func (r Reference) Valid() bool {
	if !positiveDecimal(r.Version) || len(r.Path) > 2048 {
		return false
	}
	first, _, _ := strings.Cut(r.Path, "/")
	if first == "auth" || first == "sys" {
		return false
	}
	mount, relative, ok := strings.Cut(r.Path, "/data/")
	if !ok || mount == "" || relative == "" {
		return false
	}
	for part := range strings.SplitSeq(r.Path, "/") {
		if !pathSegment.MatchString(part) {
			return false
		}
	}
	return true
}

// ValidDatabaseMounts accepts distinct, unambiguous literal KV mounts in the
// same Vault as the primary mount. Empty sets disable database delivery.
func ValidDatabaseMounts(primary vaultkv.Endpoint, mounts []string) bool {
	seen := []string{primary.KVMount}
	for _, mount := range mounts {
		endpoint := primary
		endpoint.KVMount = mount
		first, _, _ := strings.Cut(mount, "/")
		literal, _, _ := strings.Cut(mount+"/data/item", "/data/")
		if endpoint.Validate() != nil || literal != mount || first == "identity" || first == "cubbyhole" {
			return false
		}
		for _, other := range seen {
			if mount == other || strings.HasPrefix(mount, other+"/") || strings.HasPrefix(other, mount+"/") {
				return false
			}
		}
		seen = append(seen, mount)
	}
	return true
}

// ValidBinding applies the same rules at approval and delivery.
func ValidBinding(binding Binding) bool {
	if !pathSegment.MatchString(binding.FileName) || !vaultinput.ValidKey(binding.Key) || !binding.Reference.Valid() {
		return false
	}
	switch binding.Kind {
	case "secret", "config":
		return binding.Version == "1" && binding.DatabaseBindingDigest == ""
	case "database":
		return ValidMaterialDigest(binding.DatabaseBindingDigest)
	default:
		return false
	}
}
