// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"unicode/utf8"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/gowebpki/jcs"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	environmentListPath    = "/iori/v1/environments"
	environmentsPath       = environmentListPath + "/"
	replaceSpecReceiptType = "type.googleapis.com/kacho.cloud.iori.v1.ReplaceSpecReceipt"
)

var (
	wireJSON         = protojson.UnmarshalOptions{RecursionLimit: 32}
	specDigest       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	operationTimeUTC = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$`)
)

func tokenValid(token string) bool {
	return len(token) >= 16 && len(token) <= 2048 && opaqueToken.MatchString(token)
}

func completeAddress(address *ioriv1.EnvironmentAddress) bool {
	return environmentID.MatchString(address.GetEnvironmentId()) && applicationID.MatchString(address.GetApplicationId()) &&
		kanameID.MatchString(address.GetAccountId()) && kanameID.MatchString(address.GetProjectId())
}

func expectedAddress(address *ioriv1.EnvironmentAddress) bool {
	return environmentID.MatchString(address.GetEnvironmentId()) &&
		(address.GetApplicationId() == "" || applicationID.MatchString(address.GetApplicationId())) &&
		(address.GetAccountId() == "" || kanameID.MatchString(address.GetAccountId())) &&
		(address.GetProjectId() == "" || kanameID.MatchString(address.GetProjectId()))
}

// GetEnvironment is for consumers that require the full confirmed view.
// A summary must never be mistaken for a missing deployment or an empty order list.
func (c *Client) GetEnvironment(ctx context.Context, id string) (*ioriv1.EnvironmentView, ResponseMeta, error) {
	view, meta, err := c.GetEnvironmentForDisplay(ctx, id)
	if err == nil && view.GetSpecState() == "restricted" {
		return nil, meta, &requestError{message: "this account can only see environment metadata. Ask the owner for readEnvironment access to the current spec", code: 4}
	}
	return view, meta, err
}

// GetEnvironmentForDisplay accepts the metadata-only view used by get and
// describe. Neither this client nor the CLI infers spec presence from it.
func (c *Client) GetEnvironmentForDisplay(ctx context.Context, id string) (*ioriv1.EnvironmentView, ResponseMeta, error) {
	if !environmentID.MatchString(id) {
		return nil, ResponseMeta{}, inputError("invalid Iori environment ID")
	}
	raw, meta, err := c.do(ctx, http.MethodGet, environmentsPath+id, nil, nil, "")
	if err != nil {
		return nil, meta, err
	}
	result := new(ioriv1.EnvironmentView)
	if wireJSON.Unmarshal(raw, result) != nil || !validView(id, result) {
		return nil, meta, protocolError("invalid Iori environment response")
	}
	if result.GetSpecState() == "restricted" {
		// ProtoJSON ignores explicit nulls. Enforce the actual field set too.
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || len(fields) != 2 || fields["environment"] == nil || fields["specState"] == nil {
			return nil, meta, protocolError("invalid Iori environment summary")
		}
	}
	return result, meta, nil
}

func validView(id string, view *ioriv1.EnvironmentView) bool {
	env := view.GetEnvironment()
	if env.GetId() != id || !validOrderTargets(view) || !kanameID.MatchString(env.GetAccountId()) ||
		!kanameID.MatchString(env.GetProjectId()) || !applicationID.MatchString(env.GetApplicationId()) {
		return false
	}
	switch env.GetRegistration() {
	case "pending":
		return view.SpecState == nil && view.WritePrecondition == nil && view.Current == nil
	case "confirmed":
		if view.GetSpecState() == "restricted" {
			return view.WritePrecondition == nil && view.Current == nil && len(view.DatabaseOrderTargets) == 0 &&
				validCatalogResource(env.GetName(), env.GetRegistration()) && env.GetCreatedAt().CheckValid() == nil
		}
		if !tokenValid(view.GetWritePrecondition()) {
			return false
		}
		switch view.GetSpecState() {
		case "absent":
			return view.Current == nil
		case "present":
			return validSnapshot(view.GetCurrent())
		}
	}
	return false
}

// Targets can be absent on an installation without the native database
// owner. A published list must exactly match the normalized orders in order.
func validOrderTargets(view *ioriv1.EnvironmentView) bool {
	targets := view.GetDatabaseOrderTargets()
	if len(targets) == 0 {
		return true
	}
	current := view.GetCurrent().GetSpec()
	orders := current.GetDatabaseRequests()
	if current.GetSchemaVersion() != "2" || len(targets) != len(orders) || len(targets) > spec.MaxDatabaseRequests {
		return false
	}
	seen := make(map[string]bool, len(targets))
	for i, target := range targets {
		name, id := target.GetRequestId(), target.GetSourceId()
		if !databaseidentity.ValidRequestID(name) || name != orders[i].GetId() || orders[i].GetClass() != spec.DatabaseClassPostgresSmall ||
			!databaseidentity.ValidSourceID(id) || seen[id] || (i > 0 && name <= targets[i-1].GetRequestId()) {
			return false
		}
		seen[id] = true
	}
	return true
}

func EncodeSpec(spec *ioriv1.ApplicationSpec) ([]byte, error) {
	if spec == nil {
		return nil, inputError("Iori application spec is required")
	}
	raw, err := protojson.Marshal(spec)
	if err != nil {
		return nil, inputError("cannot encode Iori application spec")
	}
	var document struct {
		SchemaVersion    string                       `json:"schemaVersion"`
		Components       []map[string]json.RawMessage `json:"components"`
		DatabaseRequests []json.RawMessage            `json:"databaseRequests,omitempty"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, inputError("cannot encode Iori application spec")
	}
	if document.Components == nil {
		document.Components = make([]map[string]json.RawMessage, 0)
	}
	for i, component := range spec.GetComponents() {
		if component.GetArgs() != nil && len(component.GetArgs().GetValues()) == 0 {
			document.Components[i]["args"] = json.RawMessage(`{"values":[]}`)
		}
	}
	raw, err = json.Marshal(document)
	if err != nil || len(raw) > maxRequestBytes {
		return nil, inputError("invalid Iori application spec size or encoding")
	}
	return raw, nil
}

// EncodeReplaceSpec возвращает стабильные байты запроса для хеша намерения и отправки.
func EncodeReplaceSpec(input *ioriv1.ReplaceSpecInput) ([]byte, error) {
	if !tokenValid(input.GetWritePrecondition()) {
		return nil, inputError("invalid Iori write precondition")
	}
	spec, err := EncodeSpec(input.GetSpec())
	if err != nil {
		return nil, err
	}
	body := struct {
		WritePrecondition string          `json:"writePrecondition"`
		Spec              json.RawMessage `json:"spec"`
	}{WritePrecondition: input.GetWritePrecondition(), Spec: spec}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, inputError("cannot encode Iori replace request")
	}
	canonical, err := jcs.Transform(raw)
	if err != nil || len(canonical) > maxRequestBytes {
		return nil, inputError("invalid Iori replace request size or encoding")
	}
	return canonical, nil
}

func (c *Client) ValidateSpec(ctx context.Context, id string, spec *ioriv1.ApplicationSpec) (*ioriv1.ValidateSpecReply, ResponseMeta, error) {
	if !environmentID.MatchString(id) {
		return nil, ResponseMeta{}, inputError("invalid Iori environment ID")
	}
	body, err := EncodeSpec(spec)
	if err != nil {
		return nil, ResponseMeta{}, err
	}
	call := c.doVault
	var encoded ioriv1.ApplicationSpec
	if wireJSON.Unmarshal(body, &encoded) == nil && proto.Equal(spec, &encoded) && knownSpecWithoutBindings(spec) {
		call = c.do
	}
	raw, meta, err := call(ctx, http.MethodPost, environmentsPath+id+":validateSpec", nil, body, "")
	if err != nil {
		return nil, meta, err
	}
	result := new(ioriv1.ValidateSpecReply)
	if wireJSON.Unmarshal(raw, result) != nil || !result.GetValid() || result.GetSpec() == nil ||
		result.GetNormalizationVersion() <= 0 {
		return nil, meta, protocolError("invalid Iori spec validation response")
	}
	return result, meta, nil
}

// Both operations require an exact wire round trip before this check.
// Unknown protobuf fields can disappear in JSON, including fields of the
// replacement envelope. In that case retain the normal Vault credential path.
func knownSpecWithoutBindings(input *ioriv1.ApplicationSpec) bool {
	for _, component := range input.GetComponents() {
		if component == nil || len(component.GetBindings()) != 0 {
			return false
		}
	}
	// Use the fast path only for a known valid declaration. The API still
	// validates the original bytes and authorizes every dependency itself.
	_, err := spec.NormalizeV1(input, spec.WriteVersion(input))
	return err == nil
}

func (c *Client) ReplaceSpec(
	ctx context.Context, target *ioriv1.EnvironmentAddress, input *ioriv1.ReplaceSpecInput, idempotencyKey string,
) (*operation.Operation, ResponseMeta, error) {
	if !expectedAddress(target) {
		return nil, ResponseMeta{}, inputError("invalid Iori environment address")
	}
	if !idempotency.MatchString(idempotencyKey) {
		return nil, ResponseMeta{}, inputError("invalid Iori idempotency key")
	}
	body, err := EncodeReplaceSpec(input)
	if err != nil {
		return nil, ResponseMeta{}, err
	}
	call := c.doVault
	var encoded ioriv1.ReplaceSpecInput
	if wireJSON.Unmarshal(body, &encoded) == nil && proto.Equal(input, &encoded) && knownSpecWithoutBindings(input.GetSpec()) {
		call = c.do
	}
	raw, meta, err := call(ctx, http.MethodPost, environmentsPath+target.GetEnvironmentId()+":replaceSpec", nil, body, idempotencyKey)
	if err != nil {
		return nil, meta, err
	}
	result, err := readOperation(raw)
	if err != nil {
		return nil, meta, ambiguousMutation()
	}
	if _, err := DecodeReplaceSpecReceipt(result, target); err != nil {
		return nil, meta, ambiguousMutation()
	}
	return result, meta, nil
}

func (c *Client) GetOperation(ctx context.Context, id string) (*operation.Operation, ResponseMeta, error) {
	if !ids.IsValid(id, "ior") {
		return nil, ResponseMeta{}, inputError("invalid Iori operation ID")
	}
	raw, meta, err := c.do(ctx, http.MethodGet, "/operations/"+id, nil, nil, "")
	if err != nil {
		return nil, meta, err
	}
	result, err := readExactOperation(raw, id)
	return result, meta, err
}

func readExactOperation(raw []byte, id string) (*operation.Operation, error) {
	result, err := readOperation(raw)
	if err != nil {
		return nil, err
	}
	if result.GetId() != id {
		return nil, protocolError("Iori returned a different operation")
	}
	return result, nil
}

func readOperation(raw []byte) (*operation.Operation, error) {
	result := new(operation.Operation)
	var shape struct {
		CreatedAt            string          `json:"createdAt"`
		ModifiedAt           string          `json:"modifiedAt"`
		Metadata             json.RawMessage `json:"metadata"`
		Error                json.RawMessage `json:"error"`
		PrincipalDisplayName json.RawMessage `json:"principalDisplayName"`
		Response             struct {
			CommittedAt string          `json:"committedAt"`
			Revision    json.RawMessage `json:"revision"`
			Generation  json.RawMessage `json:"generation"`
			Item        struct {
				Version json.RawMessage `json:"version"`
			} `json:"item"`
		} `json:"response"`
	}
	if wireJSON.Unmarshal(raw, result) != nil || !validOperationEnvelope(result) || json.Unmarshal(raw, &shape) != nil ||
		!operationTimeUTC.MatchString(shape.CreatedAt) || !operationTimeUTC.MatchString(shape.ModifiedAt) ||
		shape.Metadata != nil || shape.Error != nil || (shape.PrincipalDisplayName != nil && string(shape.PrincipalDisplayName) != `""`) {
		return nil, protocolError("invalid Iori operation receipt")
	}
	switch result.GetResponse().GetTypeUrl() {
	case replaceSpecReceiptType:
		receipt := new(ioriv1.ReplaceSpecReceipt)
		if result.GetResponse().UnmarshalTo(receipt) != nil ||
			!canonicalNumber(shape.Response.Revision, receipt.GetRevision()) ||
			!validReplaceSpecReceipt(receipt) {
			return nil, protocolError("invalid Iori replace receipt")
		}
	case vaultReceiptType:
		receipt, err := parseVaultReceipt(result)
		if err != nil || !canonicalNumber(shape.Response.Item.Version, receipt.GetItem().GetVersion()) {
			return nil, protocolError("invalid Iori Vault operation receipt")
		}
		// Vault output contains the documented receipt and fixed description.
		result.Description = "Write Vault item"
	case vaultRegistrationReceiptType:
		if _, err := parseVaultRegistrationReceipt(result); err != nil || !operationTimeUTC.MatchString(shape.Response.CommittedAt) {
			return nil, protocolError("invalid Iori Vault registration receipt")
		}
		result.Description = "Confirm Vault item registration"
	case applicationReservationReceiptType, environmentReservationReceiptType:
		if _, err := parseReservationReceipt(result); err != nil || !operationTimeUTC.MatchString(shape.Response.CommittedAt) {
			return nil, protocolError("invalid Iori reservation receipt")
		}
		if result.GetResponse().GetTypeUrl() == applicationReservationReceiptType {
			result.Description = "Reserve application"
		} else {
			result.Description = "Reserve environment"
		}
	case environmentDeletionReceiptType:
		receipt, err := parseEnvironmentDeletionReceipt(result)
		if err != nil || !canonicalDeletionRevision(shape.Response.Revision, receipt) || !operationTimeUTC.MatchString(shape.Response.CommittedAt) {
			return nil, protocolError("invalid Iori environment deletion receipt")
		}
		result.Description = "Delete environment reservation"
		if receipt.GetResult() == "retired" {
			result.Description = "Delete stopped environment"
		}
	case assignmentReceiptType:
		receipt, err := parseAssignmentReceipt(result)
		if err != nil || !canonicalNumber(shape.Response.Generation, receipt.GetGeneration()) ||
			!operationTimeUTC.MatchString(shape.Response.CommittedAt) {
			return nil, protocolError("invalid Iori controller assignment receipt")
		}
		result.Description = "Request controller assignment"
	case registrationReceiptType:
		if _, err := parseRegistrationReceipt(result); err != nil || !operationTimeUTC.MatchString(shape.Response.CommittedAt) {
			return nil, protocolError("invalid Iori registration confirmation receipt")
		}
		result.Description = "Confirm resource registration"
	case workloadEnrollmentReceiptType:
		if _, err := parseWorkloadEnrollmentReceipt(result); err != nil || !operationTimeUTC.MatchString(shape.Response.CommittedAt) {
			return nil, protocolError("invalid Iori workload enrollment receipt")
		}
		result.Description = "Enroll workload identity"
	default:
		return nil, protocolError("unsupported Iori operation receipt")
	}
	return result, nil
}

func validOperationEnvelope(op *operation.Operation) bool {
	if !ids.IsValid(op.GetId(), "ior") || !op.GetDone() || op.GetResponse() == nil || op.GetMetadata() != nil ||
		op.GetCreatedAt().CheckValid() != nil || op.GetModifiedAt().CheckValid() != nil || op.GetPrincipalDisplayName() != "" ||
		utf8.RuneCountInString(op.GetDescription()) > 256 || utf8.RuneCountInString(op.GetCreatedBy()) > 128 ||
		utf8.RuneCountInString(op.GetPrincipalId()) > 128 {
		return false
	}
	switch op.GetPrincipalType() {
	case "", "user", "service_account", "system":
		return true
	default:
		return false
	}
}

func validReplaceSpecReceipt(receipt *ioriv1.ReplaceSpecReceipt) bool {
	return completeAddress(receipt.GetAddress()) && receipt.GetCommittedAt().CheckValid() == nil &&
		receipt.GetRevision() > 0 && (receipt.GetResult() == "saved" || receipt.GetResult() == "already_current")
}

// DecodeReplaceSpecReceipt проверяет тип квитанции и совпадение с закреплённой целью.
// ID окружения обязателен. Заданные идентификаторы родительских ресурсов также сверяются.
func DecodeReplaceSpecReceipt(
	op *operation.Operation, expected *ioriv1.EnvironmentAddress,
) (*ioriv1.ReplaceSpecReceipt, error) {
	if !expectedAddress(expected) {
		return nil, inputError("invalid Iori environment address")
	}
	receipt := new(ioriv1.ReplaceSpecReceipt)
	response := op.GetResponse()
	if !validOperationEnvelope(op) || response.GetTypeUrl() != replaceSpecReceiptType ||
		response.UnmarshalTo(receipt) != nil || !validReplaceSpecReceipt(receipt) {
		return nil, protocolError("invalid Iori replace receipt")
	}
	actual := receipt.GetAddress()
	if actual.GetEnvironmentId() != expected.GetEnvironmentId() ||
		(expected.GetAccountId() != "" && actual.GetAccountId() != expected.GetAccountId()) ||
		(expected.GetProjectId() != "" && actual.GetProjectId() != expected.GetProjectId()) ||
		(expected.GetApplicationId() != "" && actual.GetApplicationId() != expected.GetApplicationId()) {
		return nil, protocolError("Iori replace receipt belongs to a different environment address")
	}
	return receipt, nil
}

func (c *Client) GetRevisionStatus(ctx context.Context, id string, revision *int64) (*ioriv1.RevisionStatus, ResponseMeta, error) {
	if !environmentID.MatchString(id) {
		return nil, ResponseMeta{}, inputError("invalid Iori environment ID")
	}
	query := url.Values{}
	if revision != nil {
		if *revision <= 0 {
			return nil, ResponseMeta{}, inputError("Iori revision must be positive")
		}
		query.Set("revision", strconv.FormatInt(*revision, 10))
	}
	raw, meta, err := c.do(ctx, http.MethodGet, environmentsPath+id+"/status", query, nil, "")
	if err != nil {
		return nil, meta, err
	}
	result := new(ioriv1.RevisionStatus)
	var shape struct {
		Revision        json.RawMessage   `json:"revision"`
		DesiredRevision json.RawMessage   `json:"desiredRevision"`
		Diagnostics     []json.RawMessage `json:"diagnostics"`
	}
	if wireJSON.Unmarshal(raw, result) != nil || json.Unmarshal(raw, &shape) != nil || shape.Diagnostics == nil ||
		!canonicalNumber(shape.Revision, result.GetRevision()) || !canonicalNumber(shape.DesiredRevision, result.GetDesiredRevision()) ||
		!validStatus(id, revision, result) {
		return nil, meta, protocolError("invalid Iori revision status")
	}
	return result, meta, nil
}

func validStatus(id string, requested *int64, status *ioriv1.RevisionStatus) bool {
	revision, desired := status.GetRevision(), status.GetDesiredRevision()
	if !completeAddress(status.GetAddress()) || status.GetAddress().GetEnvironmentId() != id ||
		status.EvaluatedAt.CheckValid() != nil || status.PendingRouteRetirements == nil ||
		status.GetPendingRouteRetirements() < 0 || status.GetPendingRouteRetirements() > 128 ||
		(requested != nil && revision != *requested) || (requested == nil && revision != desired) {
		return false
	}
	switch status.GetNextAction() {
	case "wait", "contact_platform_operator", "fix_spec", "contact_dependency_owner", "inspect_desired_revision", "none":
	default:
		return false
	}
	if status.GetState() == "spec_absent" {
		return revision == 0 && desired == 0 && status.GetResult() == "wait" && len(status.GetDiagnostics()) == 0 &&
			status.GetPendingRouteRetirements() == 0 && status.GetRecordedOutcome() == nil
	}
	if revision <= 0 || desired < revision || (status.GetState() == "superseded") != (desired > revision) {
		return false
	}
	if (status.GetResult() == "attempt_failed") != (status.GetRecordedOutcome() != nil) {
		return false
	}
	switch status.GetState() {
	case "unassigned", "handoff", "fence_plan_changed", "waiting_first_report", "first_report_overdue", "reconciling", "partial":
		return status.GetResult() == "wait"
	case "ready":
		generation := status.GetCurrentAssignmentGeneration()
		last := status.GetLastObservation()
		verified := status.GetLastVerified()
		return status.GetResult() == "ready" && status.GetPendingRouteRetirements() == 0 && generation > 0 &&
			status.GetFreshUntil().CheckValid() == nil &&
			last.GetSpecRevision() == revision && last.GetAssignmentGeneration() == generation &&
			verified.GetSpecRevision() == revision && verified.GetAssignmentGeneration() == generation
	case "suspended":
		return ValidSuspension(status)
	case "stale":
		return status.GetResult() == "wait" || status.GetResult() == "attempt_failed" && status.GetLastObservation() != nil
	case "needs_intervention":
		return status.GetResult() == "attempt_failed" && status.GetLastObservation() != nil
	case "superseded":
		return status.GetResult() == "superseded"
	default:
		return false
	}
}

func canonicalNumber(raw json.RawMessage, value int64) bool {
	return string(raw) == strconv.Quote(strconv.FormatInt(value, 10))
}

func (c *Client) ListSpecRevisions(
	ctx context.Context, id string, pageSize int32, pageToken string,
) (*ioriv1.ListSpecRevisionsResponse, ResponseMeta, error) {
	if !environmentID.MatchString(id) {
		return nil, ResponseMeta{}, inputError("invalid Iori environment ID")
	}
	if pageSize < 0 || pageSize > 100 || (pageToken != "" && !tokenValid(pageToken)) {
		return nil, ResponseMeta{}, inputError("invalid Iori revision pagination")
	}
	query := url.Values{}
	if pageSize > 0 {
		query.Set("pageSize", strconv.FormatInt(int64(pageSize), 10))
	}
	if pageToken != "" {
		query.Set("pageToken", pageToken)
	}
	raw, meta, err := c.do(ctx, http.MethodGet, environmentsPath+id+"/specRevisions", query, nil, "")
	if err != nil {
		return nil, meta, err
	}
	result := new(ioriv1.ListSpecRevisionsResponse)
	var shape struct {
		Entries []struct {
			Revision json.RawMessage `json:"revision"`
		} `json:"specRevisions"`
	}
	if wireJSON.Unmarshal(raw, result) != nil || json.Unmarshal(raw, &shape) != nil || shape.Entries == nil ||
		len(shape.Entries) != len(result.GetSpecRevisions()) || len(shape.Entries) > 100 ||
		(result.NextPageToken != nil && !tokenValid(result.GetNextPageToken())) {
		return nil, meta, protocolError("invalid Iori revision history")
	}
	for i, entry := range result.GetSpecRevisions() {
		number := entry.GetRevision()
		if number <= 0 || !canonicalNumber(shape.Entries[i].Revision, number) ||
			entry.GetCreatedAt().CheckValid() != nil || !specDigest.MatchString(entry.GetSpecDigest()) ||
			(i > 0 && number >= result.GetSpecRevisions()[i-1].GetRevision()) {
			return nil, meta, protocolError("invalid Iori revision history entry")
		}
	}
	return result, meta, nil
}

func (c *Client) GetSpecRevision(ctx context.Context, id string, revision int64) (*ioriv1.SpecSnapshot, ResponseMeta, error) {
	if !environmentID.MatchString(id) || revision <= 0 {
		return nil, ResponseMeta{}, inputError("invalid Iori environment ID or revision")
	}
	raw, meta, err := c.do(ctx, http.MethodGet, environmentsPath+id+"/specRevisions/"+strconv.FormatInt(revision, 10), nil, nil, "")
	if err != nil {
		return nil, meta, err
	}
	result := new(ioriv1.SpecSnapshot)
	var shape struct {
		Revision json.RawMessage `json:"revision"`
	}
	if wireJSON.Unmarshal(raw, result) != nil || json.Unmarshal(raw, &shape) != nil ||
		!canonicalNumber(shape.Revision, revision) || result.GetRevision() != revision || !validSnapshot(result) {
		return nil, meta, protocolError("invalid Iori revision snapshot")
	}
	return result, meta, nil
}

func validSnapshot(snapshot *ioriv1.SpecSnapshot) bool {
	return snapshot.GetRevision() > 0 && snapshot.GetNormalizationVersion() > 0 &&
		specDigest.MatchString(snapshot.GetSpecDigest()) && snapshot.GetCreatedAt().CheckValid() == nil && snapshot.GetSpec() != nil
}
