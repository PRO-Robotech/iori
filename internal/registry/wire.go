package registry

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/store"
)

const (
	imageManifestType = "application/vnd.oci.image.manifest.v1+json"
	imageIndexType    = "application/vnd.oci.image.index.v1+json"
	wireTimeLayout    = "2006-01-02T15:04:05.000000000Z"
	clockSkew         = 5 * time.Second
)

var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type wireAddress struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
}

func addressFromStore(address store.Address) wireAddress { return wireAddress(address) }

func (a wireAddress) valid() bool {
	return resourceID.MatchString(a.AccountID) && resourceID.MatchString(a.ProjectID) &&
		resourceID.MatchString(a.ApplicationID) && resourceID.MatchString(a.EnvironmentID)
}

type manifestRequest struct {
	Version            int                 `json:"version"`
	RequestID          string              `json:"requestId"`
	InstallationID     string              `json:"installationId"`
	Address            wireAddress         `json:"address"`
	RegistryID         string              `json:"registryId"`
	PlatformProfileID  string              `json:"platformProfileId"`
	TrustedBuild       *TrustedBuildPolicy `json:"trustedBuild,omitempty"`
	TrustedBuildDigest string              `json:"trustedBuildDigest,omitempty"`
	Items              []manifestItem      `json:"items"`
}

type manifestItem struct {
	ItemID      string        `json:"itemId"`
	ComponentID string        `json:"componentId"`
	Repository  string        `json:"repository"`
	Digest      string        `json:"digest"`
	Command     *stringValues `json:"command,omitempty"`
	Args        *stringValues `json:"args,omitempty"`
}

type stringValues struct {
	Values []string `json:"values"`
}

type manifestReply struct {
	Version            int                 `json:"version"`
	RequestID          string              `json:"requestId"`
	InstallationID     string              `json:"installationId"`
	Address            wireAddress         `json:"address"`
	RegistryID         string              `json:"registryId"`
	PlatformProfileID  string              `json:"platformProfileId"`
	TrustedBuild       *TrustedBuildPolicy `json:"trustedBuild,omitempty"`
	TrustedBuildDigest string              `json:"trustedBuildDigest,omitempty"`
	Results            []manifestResult    `json:"results"`
}

type manifestResult struct {
	ItemID     string           `json:"itemId"`
	Result     string           `json:"result"`
	Digest     *string          `json:"digest,omitempty"`
	MediaType  *string          `json:"mediaType,omitempty"`
	MeasuredAt *string          `json:"measuredAt,omitempty"`
	Platforms  []platformResult `json:"platforms,omitempty"`
	Provenance *provenance      `json:"provenance,omitempty"`
}

type platformResult struct {
	OS             string  `json:"os"`
	Architecture   string  `json:"architecture"`
	Variant        *string `json:"variant"`
	ManifestDigest string  `json:"manifestDigest"`
	ConfigDigest   string  `json:"configDigest"`
	ArgvValid      bool    `json:"argvValid"`
}

type provenance struct {
	PolicyID          string  `json:"policyId"`
	PolicyRevision    string  `json:"policyRevision"`
	SubjectDigest     string  `json:"subjectDigest"`
	Outcome           string  `json:"outcome"`
	EvaluatedAt       string  `json:"evaluatedAt"`
	AttestationDigest string  `json:"attestationDigest"`
	UsableUntil       string  `json:"usableUntil"`
	VerificationRef   *string `json:"verificationRef,omitempty"`
}

func validateReply(request manifestRequest, response manifestReply, profile PlatformProfile, missing map[string]bool, requested, now time.Time, record func(manifestItem, manifestResult, time.Time)) (time.Time, error) {
	if response.Version != request.Version || response.RequestID != request.RequestID ||
		response.InstallationID != request.InstallationID || response.Address != request.Address ||
		response.RegistryID != request.RegistryID || response.PlatformProfileID != request.PlatformProfileID ||
		!sameTrustedBuild(profile.TrustedBuild, request.TrustedBuild) || !sameTrustedBuild(request.TrustedBuild, response.TrustedBuild) ||
		profile.TrustedBuildDigest != request.TrustedBuildDigest || request.TrustedBuildDigest != response.TrustedBuildDigest ||
		len(response.Results) != len(request.Items) {
		return time.Time{}, unavailable("response scope or coverage")
	}
	remaining := make(map[string]manifestItem, len(request.Items))
	for _, item := range request.Items {
		remaining[item.ItemID] = item
	}
	var usableUntil time.Time
	for _, result := range response.Results {
		item, known := remaining[result.ItemID]
		if !known {
			return time.Time{}, unavailable("response item mismatch")
		}
		delete(remaining, result.ItemID)
		switch result.Result {
		case "confirmed":
			validThrough, err := result.verify(item.Digest, profile, requested, now)
			if err != nil {
				return time.Time{}, err
			}
			if !validThrough.IsZero() && (usableUntil.IsZero() || validThrough.Before(usableUntil)) {
				usableUntil = validThrough
			}
			if record != nil {
				record(item, result, validThrough)
			}
		case "missing_or_mismatch":
			if result.Digest != nil || result.MediaType != nil || result.MeasuredAt != nil || result.Platforms != nil || result.Provenance != nil {
				return time.Time{}, unavailable("inconsistent negative result")
			}
			missing[item.ComponentID] = true
		default:
			return time.Time{}, unavailable("item decision unavailable")
		}
	}
	return usableUntil, nil
}

func sameTrustedBuild(a, b *TrustedBuildPolicy) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (r manifestResult) verify(requestedDigest string, profile PlatformProfile, requested, now time.Time) (time.Time, error) {
	if r.Digest == nil || *r.Digest != requestedDigest || r.MediaType == nil || r.MeasuredAt == nil ||
		(*r.MediaType != imageManifestType && *r.MediaType != imageIndexType) || len(r.Platforms) != len(profile.Platforms) {
		return time.Time{}, unavailable("incomplete manifest decision")
	}
	measuredAt, err := time.Parse(wireTimeLayout, *r.MeasuredAt)
	if err != nil || measuredAt.IsZero() || measuredAt.Before(requested.Add(-clockSkew)) || measuredAt.After(now.Add(clockSkew)) {
		return time.Time{}, unavailable("invalid manifest measurement time")
	}
	platforms := make([]string, 0, len(r.Platforms))
	for _, platform := range r.Platforms {
		if platform.Variant == nil || !platformPart.MatchString(platform.OS) || !platformPart.MatchString(platform.Architecture) ||
			!platform.ArgvValid || !digestPattern.MatchString(platform.ManifestDigest) || !digestPattern.MatchString(platform.ConfigDigest) {
			return time.Time{}, unavailable("incomplete platform decision")
		}
		if (*r.MediaType == imageManifestType) != (platform.ManifestDigest == requestedDigest) {
			return time.Time{}, unavailable("manifest digest relationship")
		}
		name := platform.OS + "/" + platform.Architecture
		if *platform.Variant != "" {
			if !platformPart.MatchString(*platform.Variant) {
				return time.Time{}, unavailable("invalid platform variant")
			}
			name += "/" + *platform.Variant
		}
		platforms = append(platforms, name)
	}
	slices.Sort(platforms)
	if !slices.Equal(platforms, profile.Platforms) || (*r.MediaType == imageManifestType && len(platforms) != 1) {
		return time.Time{}, unavailable("platform coverage mismatch")
	}
	if profile.TrustedBuild == nil {
		return time.Time{}, nil
	}
	return r.Provenance.verify(*profile.TrustedBuild, requestedDigest, measuredAt, requested, now)
}

func (p *provenance) verify(policy TrustedBuildPolicy, requestedDigest string, measuredAt, requested, now time.Time) (time.Time, error) {
	if p == nil || p.PolicyID != policy.ID || p.PolicyRevision != policy.Revision ||
		p.SubjectDigest != requestedDigest || p.Outcome != "verified" || !digestPattern.MatchString(p.AttestationDigest) ||
		(p.VerificationRef != nil && !wireID.MatchString(*p.VerificationRef)) {
		return time.Time{}, unavailable("trusted-build decision mismatch")
	}
	evaluatedAt, evaluationErr := time.Parse(wireTimeLayout, p.EvaluatedAt)
	usableUntil, expiryErr := time.Parse(wireTimeLayout, p.UsableUntil)
	if evaluationErr != nil || expiryErr != nil || evaluatedAt.IsZero() || evaluatedAt.Before(requested.Add(-clockSkew)) ||
		evaluatedAt.After(measuredAt.Add(clockSkew)) || evaluatedAt.After(now.Add(clockSkew)) {
		return time.Time{}, unavailable("trusted-build decision time")
	}
	lifetime := usableUntil.Sub(evaluatedAt)
	elapsed := now.Sub(requested)
	// Time.Sub saturates for intervals outside the time.Duration range.
	if elapsed < 0 || lifetime <= elapsed || !evaluatedAt.Add(lifetime).Equal(usableUntil) {
		return time.Time{}, unavailable("trusted-build decision time")
	}
	// Spend the lifetime from request start so a fast owner clock cannot
	// extend it. Project the absolute expiry onto the same monotonic clock.
	remaining := min(lifetime-elapsed, usableUntil.Sub(now))
	if remaining <= 0 {
		return time.Time{}, unavailable("trusted-build decision time")
	}
	return now.Add(remaining), nil
}

// The lexical pass rejects nulls, duplicate keys and alternate spellings of
// field names. The typed pass checks each field's placement and type.
func decodeReply(payload []byte) (manifestReply, error) {
	lexical := json.NewDecoder(bytes.NewReader(payload))
	lexical.UseNumber()
	if !utf8.Valid(payload) || !scanReplyJSON(lexical, 0) {
		return manifestReply{}, unavailable("response JSON fields")
	}
	if _, err := lexical.Token(); err != io.EOF {
		return manifestReply{}, unavailable("trailing response data")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var response manifestReply
	if err := decoder.Decode(&response); err != nil {
		return manifestReply{}, unavailable("response JSON shape")
	}
	return response, nil
}

func scanReplyJSON(decoder *json.Decoder, depth int) bool {
	if depth > 7 {
		return false
	}
	token, err := decoder.Token()
	if err != nil || token == nil {
		return false
	}
	switch token {
	case json.Delim('{'):
		seen := make(map[string]bool)
		for decoder.More() {
			key, err := decoder.Token()
			name, isString := key.(string)
			if err != nil || !isString || !recognizedReplyKey(name) || seen[name] || !scanReplyJSON(decoder, depth+1) {
				return false
			}
			seen[name] = true
		}
		end, err := decoder.Token()
		return err == nil && end == json.Delim('}')
	case json.Delim('['):
		for decoder.More() {
			if !scanReplyJSON(decoder, depth+1) {
				return false
			}
		}
		end, err := decoder.Token()
		return err == nil && end == json.Delim(']')
	default:
		return true
	}
}

func recognizedReplyKey(key string) bool {
	switch key {
	case "version", "requestId", "installationId", "address", "registryId", "platformProfileId", "trustedBuild", "trustedBuildDigest", "results",
		"accountId", "projectId", "applicationId", "environmentId", "itemId", "result", "digest", "mediaType",
		"measuredAt", "platforms", "provenance", "os", "architecture", "variant", "manifestDigest", "configDigest",
		"argvValid", "policyId", "policyRevision", "subjectDigest", "outcome", "evaluatedAt", "attestationDigest",
		"usableUntil", "verificationRef":
		return true
	default:
		return false
	}
}
