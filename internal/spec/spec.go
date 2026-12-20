// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package spec

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/distribution/reference"
	"github.com/gowebpki/jcs"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// Version1 remains available while receipts created with these rules are readable.
const Version1 int64 = 1

// Version2 adds exact web route references to the version 1 wire schema.
const Version2 int64 = 2

// Version3 adds workers, jobs, and env bindings to the version 1 wire schema.
const Version3 int64 = 3

// Version4 enables database requests in declaration schema 2.
const Version4 int64 = 4

const MaxComponents = 32
const MaxDatabaseRequests = 8
const DatabaseClassPostgresSmall = "postgres-small"

// WriteVersion preserves schema 1 normalization for new writes and opts into
// the database request rules for schema 2.
func WriteVersion(request *ioriv1.ApplicationSpec) int64 {
	if request.GetSchemaVersion() == "2" {
		return Version4
	}
	return Version3
}

var (
	namePattern   = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	imagePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9.:-]*/[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}$`)
	probePattern  = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
	opaquePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)
)

// ValidComponentID applies the declaration grammar to installed component slots.
func ValidComponentID(id string) bool { return namePattern.MatchString(id) }

type Violation struct {
	Field       string
	Reason      string
	Description string
}

func (v *Violation) Error() string { return v.Field + ": " + v.Description }

type Normalized struct {
	Spec                  *ioriv1.ApplicationSpec
	JSON                  json.RawMessage
	Digest                string
	ComponentFingerprints map[string]string
}

// NormalizeDL01 validates the web-only slice and produces the stable inputs for storage and CAS.
func NormalizeDL01(request *ioriv1.ApplicationSpec, version int64) (Normalized, error) {
	if version != Version1 {
		return Normalized{}, fmt.Errorf("normalization version %d is unavailable", version)
	}
	return normalize(request, version)
}

// NormalizeV1 applies the selected rules of the v1 API to the matching declaration schema.
func NormalizeV1(request *ioriv1.ApplicationSpec, version int64) (Normalized, error) {
	switch version {
	case Version1, Version2, Version3, Version4:
		return normalize(request, version)
	default:
		return Normalized{}, fmt.Errorf("normalization version %d is unavailable", version)
	}
}

func normalize(request *ioriv1.ApplicationSpec, version int64) (Normalized, error) {
	if version == Version4 {
		if request.GetSchemaVersion() != "2" {
			return Normalized{}, invalid("/schemaVersion", "use schema version 2")
		}
	} else {
		if request.GetSchemaVersion() != "1" {
			return Normalized{}, invalid("/schemaVersion", "use schema version 1")
		}
		if len(request.GetDatabaseRequests()) != 0 {
			return Normalized{}, invalid("/databaseRequests", "database requests require schema version 2")
		}
	}
	if n := len(request.GetComponents()); n == 0 || n > MaxComponents {
		return Normalized{}, invalid("/components", "provide between one and 32 components")
	}
	normalized := proto.CloneOf(request)
	if version == Version4 {
		if err := normalizeDatabaseRequests(normalized.DatabaseRequests); err != nil {
			return Normalized{}, err
		}
	}
	seen := make(map[string]struct{}, len(normalized.Components))
	seenRoutes := make(map[string]struct{})
	for i, c := range normalized.Components {
		field := fmt.Sprintf("/components/%d", i)
		if c == nil || !ValidComponentID(c.GetComponentId()) {
			return Normalized{}, invalid(field+"/componentId", "use a valid component ID")
		}
		if _, found := seen[c.ComponentId]; found {
			return Normalized{}, invalid(field+"/componentId", "use a unique component ID")
		}
		if migration := c.GetDatabaseMigration(); migration != nil {
			if c.GetKind() != "job" || version != Version3 || len(normalized.Components) != 1 ||
				len(migration.ProtoReflect().GetUnknown()) != 0 {
				return Normalized{}, invalid(field+"/databaseMigration", "use one migration Job in a separate schema 1 environment")
			}
			if !jwsv1.ValidEnvironmentID(migration.GetEnvironmentId()) {
				return Normalized{}, invalid(field+"/databaseMigration/environmentId", "use the environment ID of the database order")
			}
			if !databaseidentity.ValidRequestID(migration.GetRequestId()) {
				return Normalized{}, invalid(field+"/databaseMigration/requestId", "use a valid database request ID")
			}
			if _, ok := databaseidentity.RegistrationTime(migration.GetRegisteredVersion()); !ok {
				return Normalized{}, invalid(field+"/databaseMigration/registeredVersion", "use the registered version of the database order")
			}
			for index, binding := range c.GetBindings() {
				if binding.GetKind() == "database" || binding.GetEnvName() == "MIGRATION_DATABASE_URL" ||
					binding.GetEnvName() == "MIGRATION_DATABASE_CA" {
					return Normalized{}, invalid(fmt.Sprintf("%s/bindings/%d", field, index), "a migration Job receives a dedicated database login")
				}
			}
		}
		if c.GetSuspended() && (version < Version3 || len(normalized.Components) != 1 || c.GetRoute() != nil ||
			(c.GetKind() != "web" && c.GetKind() != "worker")) {
			return Normalized{}, invalid(field+"/suspended", "suspend a single ordinary web or worker without an explicit route")
		}
		seen[c.ComponentId] = struct{}{}
		if err := normalizeComponent(c, field, version, seenRoutes); err != nil {
			return Normalized{}, err
		}
	}
	slices.SortFunc(normalized.Components, func(a, b *ioriv1.ComponentSpec) int {
		return strings.Compare(a.ComponentId, b.ComponentId)
	})
	return encode(normalized)
}

func normalizeDatabaseRequests(requests []*ioriv1.DatabaseRequest) error {
	if len(requests) == 0 || len(requests) > MaxDatabaseRequests {
		return invalid("/databaseRequests", fmt.Sprintf("provide between one and %d database requests", MaxDatabaseRequests))
	}
	seen := make(map[string]struct{}, len(requests))
	for i, request := range requests {
		field := fmt.Sprintf("/databaseRequests/%d", i)
		if request == nil || len(request.ProtoReflect().GetUnknown()) != 0 {
			return invalid(field, "provide only an ID and an offered database class")
		}
		if !namePattern.MatchString(request.GetId()) {
			return invalid(field+"/id", "use a valid database request ID")
		}
		if _, found := seen[request.GetId()]; found {
			return &Violation{Field: field + "/id", Reason: "DUPLICATE", Description: "use a unique database request ID"}
		}
		if request.GetClass() != DatabaseClassPostgresSmall {
			return invalid(field+"/class", "use the supported database class")
		}
		seen[request.GetId()] = struct{}{}
	}
	slices.SortFunc(requests, func(a, b *ioriv1.DatabaseRequest) int {
		return strings.Compare(a.GetId(), b.GetId())
	})
	return nil
}

func normalizeComponent(c *ioriv1.ComponentSpec, field string, version int64, seenRoutes map[string]struct{}) error {
	switch c.Kind {
	case "web":
	case "worker", "job":
		if version < Version3 {
			return unsupported(field + "/kind")
		}
	default:
		return invalid(field+"/kind", "use a supported component kind")
	}
	if _, err := ParseImage(c.Image); err != nil {
		return invalid(field+"/image", "use registry/repository@sha256:<digest>")
	}
	if err := normalizeReferences(c, field, version, seenRoutes); err != nil {
		return err
	}
	if c.Kind != "job" && c.RunKey != nil {
		return invalid(field+"/runKey", "runKey is reserved for job components")
	}
	if err := validateValues(c.Command, field+"/command", false); err != nil {
		return err
	}
	if err := validateValues(c.Args, field+"/args", true); err != nil {
		return err
	}
	if c.Kind == "job" {
		return validateJob(c, field)
	}
	return normalizeReplicatedComponent(c, field)
}

func normalizeReferences(c *ioriv1.ComponentSpec, field string, version int64, seenRoutes map[string]struct{}) error {
	if c.Route != nil {
		if version == Version1 {
			return unsupported(field + "/route")
		}
		if c.Kind != "web" {
			return invalid(field+"/route", "route is reserved for web components")
		}
		if err := validateRoute(c.Route, field+"/route", seenRoutes); err != nil {
			return err
		}
	}
	if len(c.Bindings) == 0 {
		return nil
	}
	if version < Version3 {
		return unsupported(field + "/bindings/0")
	}
	return normalizeBindings(c.Bindings, field+"/bindings")
}

func normalizeReplicatedComponent(c *ioriv1.ComponentSpec, field string) error {
	if c.Replicas == nil {
		c.Replicas = proto.Int32(1)
	}
	if c.GetReplicas() < 1 || c.GetReplicas() > 50 {
		return invalid(field+"/replicas", "use a value between 1 and 50")
	}
	if c.Kind == "worker" {
		return normalizeWorker(c, field)
	}
	port := c.GetContainerPort()
	if port < 1 || port > 65535 {
		return invalid(field+"/containerPort", "use a port between 1 and 65535")
	}
	if c.ReadinessProbe == nil {
		return invalid(field+"/readinessProbe", "provide an HTTP readiness probe")
	}
	if c.ReadinessProbe.Port != port {
		return invalid(field+"/readinessProbe/port", "match the container port")
	}
	return normalizeProbe(c.ReadinessProbe, field+"/readinessProbe")
}

func validateRoute(route *ioriv1.ExternalRef, field string, seen map[string]struct{}) error {
	if !opaquePattern.MatchString(route.Id) {
		return invalid(field+"/id", "use a valid route ID")
	}
	if !opaquePattern.MatchString(route.Version) {
		return invalid(field+"/version", "use a valid route version")
	}
	if _, found := seen[route.Id]; found {
		return &Violation{
			Field:       field + "/id",
			Reason:      "DUPLICATE",
			Description: "assign the route ID to only one component",
		}
	}
	seen[route.Id] = struct{}{}
	return nil
}

func normalizeWorker(c *ioriv1.ComponentSpec, field string) error {
	if c.ContainerPort != nil {
		return invalid(field+"/containerPort", "containerPort is reserved for web components")
	}
	if c.ReadinessProbe == nil {
		return nil
	}
	if port := c.ReadinessProbe.Port; port < 1 || port > 65535 {
		return invalid(field+"/readinessProbe/port", "use a port between 1 and 65535")
	}
	return normalizeProbe(c.ReadinessProbe, field+"/readinessProbe")
}

func validateJob(c *ioriv1.ComponentSpec, field string) error {
	switch {
	case !opaquePattern.MatchString(c.GetRunKey()):
		return invalid(field+"/runKey", "provide a valid run key")
	case c.Replicas != nil:
		return invalid(field+"/replicas", "replicas are reserved for web and worker components")
	case c.ContainerPort != nil:
		return invalid(field+"/containerPort", "containerPort is reserved for web components")
	case c.ReadinessProbe != nil:
		return invalid(field+"/readinessProbe", "readinessProbe is reserved for web and worker components")
	default:
		return nil
	}
}

func normalizeProbe(probe *ioriv1.Probe, field string) error {
	if len(probe.Path) > 256 || !probePattern.MatchString(probe.Path) {
		return invalid(field+"/path", "use an absolute HTTP path of at most 256 characters")
	}
	for segment := range strings.SplitSeq(probe.Path, "/") {
		if segment == "." || segment == ".." {
			return invalid(field+"/path", "use a path without dot segments")
		}
	}
	if probe.PeriodSeconds == nil {
		probe.PeriodSeconds = proto.Int32(5)
	}
	if probe.TimeoutSeconds == nil {
		probe.TimeoutSeconds = proto.Int32(2)
	}
	if probe.FailureThreshold == nil {
		probe.FailureThreshold = proto.Int32(3)
	}
	if probe.GetPeriodSeconds() < 2 || probe.GetPeriodSeconds() > 60 {
		return invalid(field+"/periodSeconds", "use a period between 2 and 60 seconds")
	}
	if timeout := probe.GetTimeoutSeconds(); timeout < 1 || timeout > 30 || timeout > probe.GetPeriodSeconds() {
		return invalid(field+"/timeoutSeconds", "use 1 to 30 seconds, no longer than the probe period")
	}
	if probe.GetFailureThreshold() < 1 || probe.GetFailureThreshold() > 10 {
		return invalid(field+"/failureThreshold", "use a value between 1 and 10")
	}
	return nil
}

func validateValues(values *ioriv1.StringValues, field string, allowEmpty bool) error {
	if values == nil {
		return nil
	}
	if n := len(values.Values); n > 32 || (n == 0 && !allowEmpty) {
		return invalid(field+"/values", "provide a supported number of elements")
	}
	for i, value := range values.Values {
		if !utf8.ValidString(value) || utf8.RuneCountInString(value) > 1024 ||
			strings.ContainsFunc(value, func(r rune) bool {
				return unicode.IsControl(r) && r != '\t' && r != '\n'
			}) {
			return invalid(fmt.Sprintf("%s/values/%d", field, i), "use valid UTF-8 text without forbidden control characters")
		}
	}
	return nil
}

type Image struct {
	Registry   string
	Repository string
	Digest     string
}

func ParseImage(value string) (Image, error) {
	if len(value) > 512 || !imagePattern.MatchString(value) {
		return Image{}, fmt.Errorf("invalid digest-pinned OCI reference")
	}
	parsed, err := reference.Parse(value)
	if err != nil {
		return Image{}, fmt.Errorf("invalid digest-pinned OCI reference")
	}
	registry, qualified, _ := strings.Cut(value, "/")
	repository, _, _ := strings.Cut(qualified, "@")
	if _, port, found := strings.Cut(registry, ":"); found {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return Image{}, fmt.Errorf("invalid registry port")
		}
	}
	digest, ok := parsed.(reference.Digested)
	if !ok {
		return Image{}, fmt.Errorf("OCI reference requires a digest")
	}
	return Image{Registry: registry, Repository: repository, Digest: digest.Digest().String()}, nil
}

func encode(spec *ioriv1.ApplicationSpec) (Normalized, error) {
	components := make([]json.RawMessage, 0, len(spec.Components))
	fingerprints := make(map[string]string, len(spec.Components))
	for _, component := range spec.Components {
		raw, err := protojson.Marshal(component)
		if err != nil {
			return Normalized{}, err
		}
		if component.Args != nil && len(component.Args.Values) == 0 {
			var object map[string]json.RawMessage
			if err := json.Unmarshal(raw, &object); err != nil {
				return Normalized{}, err
			}
			object["args"] = json.RawMessage(`{"values":[]}`)
			raw, err = json.Marshal(object)
			if err != nil {
				return Normalized{}, err
			}
		}
		canonical, err := jcs.Transform(raw)
		if err != nil {
			return Normalized{}, err
		}
		components = append(components, canonical)
		fingerprints[component.ComponentId] = digest(canonical)
	}
	databaseRequests := make([]json.RawMessage, 0, len(spec.DatabaseRequests))
	for _, request := range spec.DatabaseRequests {
		raw, err := protojson.Marshal(request)
		if err != nil {
			return Normalized{}, err
		}
		databaseRequests = append(databaseRequests, raw)
	}
	raw, err := json.Marshal(struct {
		SchemaVersion    string            `json:"schemaVersion"`
		Components       []json.RawMessage `json:"components"`
		DatabaseRequests []json.RawMessage `json:"databaseRequests,omitempty"`
	}{spec.SchemaVersion, components, databaseRequests})
	if err != nil {
		return Normalized{}, err
	}
	canonical, err := jcs.Transform(raw)
	if err != nil {
		return Normalized{}, err
	}
	return Normalized{
		Spec: spec, JSON: canonical, Digest: digest(canonical), ComponentFingerprints: fingerprints,
	}, nil
}

func digest(raw []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) }

func unsupported(field string) *Violation {
	return &Violation{Field: field, Reason: "UNSUPPORTED", Description: "this field is outside the DL01 capability"}
}

func invalid(field, description string) *Violation {
	return &Violation{Field: field, Reason: "FORMAT", Description: description}
}
