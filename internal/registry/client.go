package registry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	maxItems = 32
	// A v1 batch can contain 32 components, each with two arrays of 32
	// strings of 1024 runes. A JSON Unicode escape takes up to six bytes here.
	maxRequestBody  = 13 << 20
	maxResponseBody = 512 << 10
	maxLaunchValues = 32
	maxLaunchBytes  = 1024 * utf8.UTFMax
)

var ErrUnavailable = errors.New("manifest authority unavailable")

// Check returns the first component whose image is definitively unavailable or
// incompatible. An empty result and nil error confirms every required image.
func (c *Client) Check(ctx context.Context, env store.Environment, application *ioriv1.ApplicationSpec) (string, error) {
	failed, _, err := c.CheckWithEvidence(ctx, env, application)
	return failed, err
}

// CheckWithEvidence also reports the earliest trusted-build proof expiry for a
// fully confirmed specification. The expiry is zero for a base profile or when
// the specification could not be confirmed.
func (c *Client) CheckWithEvidence(ctx context.Context, env store.Environment, application *ioriv1.ApplicationSpec) (string, time.Time, error) {
	failed, until, _, err := c.check(ctx, env, application, false)
	return failed, until, err
}

// ManifestEvidence identifies the OCI metadata verified for one component.
// ImageReference is the exact requested manifest or index reference.
type ManifestEvidence struct {
	ComponentID    string
	ImageReference string
	MediaType      string
	Platforms      []PlatformEvidence
	TrustedBuild   *TrustedBuildEvidence
}

// TrustedBuildEvidence describes the verified decision for one exact OCI image.
type TrustedBuildEvidence struct {
	Policy            TrustedBuildPolicy
	PolicyDigest      string
	SubjectDigest     string
	AttestationDigest string
	UsableUntil       time.Time
}

// PlatformEvidence binds a platform manifest to its OCI config digest.
type PlatformEvidence struct {
	OS             string
	Architecture   string
	Variant        string
	ManifestDigest string
	ConfigDigest   string
}

// CheckWithPlatformEvidence returns the CheckWithEvidence decision and expiry
// with verified descriptors and any required trusted-build decisions. Evidence is returned only when every
// component and platform was confirmed by its configured owner.
func (c *Client) CheckWithPlatformEvidence(ctx context.Context, env store.Environment, application *ioriv1.ApplicationSpec) (failedComponent string, usableUntil time.Time, evidence []ManifestEvidence, err error) {
	return c.check(ctx, env, application, true)
}

func (c *Client) check(ctx context.Context, env store.Environment, application *ioriv1.ApplicationSpec, includePlatforms bool) (string, time.Time, []ManifestEvidence, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	address := addressFromStore(env.Address)
	profileID := c.defaultProfileID
	if pinned, exists := c.environmentProfiles[env.Address]; exists {
		profileID = pinned
	}
	profile, known := c.profiles[profileID]
	platforms, valid := normalizePlatforms(env.Platforms)
	if !address.valid() || !known || !valid || !slices.Equal(profile.Platforms, platforms) {
		return "", time.Time{}, nil, unavailable("environment platform profile")
	}
	var configuredPolicy store.TrustedBuildPolicy
	if profile.TrustedBuild != nil {
		configuredPolicy = store.TrustedBuildPolicy{ID: profile.TrustedBuild.ID, Revision: profile.TrustedBuild.Revision}
	}
	if env.TrustedBuild != configuredPolicy {
		return "", time.Time{}, nil, unavailable("environment trusted-build policy")
	}
	if env.TrustedBuildPolicyDigest != "" && env.TrustedBuildPolicyDigest != profile.TrustedBuildDigest {
		return "", time.Time{}, nil, unavailable("environment trusted-build policy digest")
	}
	components := application.GetComponents()
	batches, disallowed, err := c.prepare(components)
	if err != nil {
		return "", time.Time{}, nil, err
	}
	if ctx.Err() != nil {
		return "", time.Time{}, nil, unavailable("attempt ended")
	}
	if disallowed != "" {
		return disallowed, time.Time{}, nil, nil
	}
	missing := make(map[string]bool)
	var usableUntil time.Time
	var evidence []ManifestEvidence
	if includePlatforms {
		evidence = make([]ManifestEvidence, 0, len(components))
	}
	for _, batch := range batches {
		request := manifestRequest{
			Version:            1,
			RequestID:          rand.Text(),
			InstallationID:     c.installationID,
			Address:            address,
			RegistryID:         batch.owner.id,
			PlatformProfileID:  profileID,
			TrustedBuild:       profile.TrustedBuild,
			TrustedBuildDigest: profile.TrustedBuildDigest,
			Items:              batch.items,
		}
		measuredFrom := time.Now()
		response, err := batch.owner.check(ctx, request)
		if err != nil {
			return "", time.Time{}, nil, err
		}
		var record func(manifestItem, manifestResult, time.Time)
		if includePlatforms {
			record = func(item manifestItem, result manifestResult, verifiedThrough time.Time) {
				evidence = append(evidence, projectManifestEvidence(batch.host, item, result, profile.TrustedBuildDigest, verifiedThrough))
			}
		}
		validThrough, err := validateReply(request, response, profile, missing, measuredFrom, time.Now(), record)
		if err != nil {
			return "", time.Time{}, nil, err
		}
		if !validThrough.IsZero() && (usableUntil.IsZero() || validThrough.Before(usableUntil)) {
			usableUntil = validThrough
		}
	}
	if ctx.Err() != nil || (!usableUntil.IsZero() && !time.Now().Before(usableUntil)) {
		return "", time.Time{}, nil, unavailable("attempt or manifest decision expired")
	}
	for _, component := range components {
		if missing[component.GetComponentId()] {
			return component.GetComponentId(), time.Time{}, nil, nil
		}
	}
	return "", usableUntil, evidence, nil
}

func projectManifestEvidence(host string, item manifestItem, checked manifestResult, policyDigest string, verifiedThrough time.Time) ManifestEvidence {
	evidence := ManifestEvidence{
		ComponentID:    item.ComponentID,
		ImageReference: host + "/" + item.Repository + "@" + item.Digest,
		MediaType:      *checked.MediaType,
		Platforms:      make([]PlatformEvidence, len(checked.Platforms)),
	}
	if !verifiedThrough.IsZero() {
		decision := checked.Provenance
		evidence.TrustedBuild = &TrustedBuildEvidence{
			Policy:        TrustedBuildPolicy{ID: decision.PolicyID, Revision: decision.PolicyRevision},
			PolicyDigest:  policyDigest,
			SubjectDigest: decision.SubjectDigest, AttestationDigest: decision.AttestationDigest,
			UsableUntil: verifiedThrough,
		}
	}
	for i, platform := range checked.Platforms {
		evidence.Platforms[i] = PlatformEvidence{
			OS: platform.OS, Architecture: platform.Architecture, Variant: *platform.Variant,
			ManifestDigest: platform.ManifestDigest, ConfigDigest: platform.ConfigDigest,
		}
	}
	return evidence
}

type manifestBatch struct {
	host  string
	owner registryOwner
	items []manifestItem
}

func (c *Client) prepare(components []*ioriv1.ComponentSpec) ([]manifestBatch, string, error) {
	if len(components) == 0 || len(components) > maxItems {
		return nil, "", unavailable("invalid component count")
	}
	var batches []manifestBatch
	var disallowed string
	seen := make(map[string]bool, len(components))
	byRegistry := make(map[string]int, len(c.registries))
	for i, component := range components {
		id := component.GetComponentId()
		if !wireID.MatchString(id) || seen[id] {
			return nil, "", unavailable("invalid component identity")
		}
		seen[id] = true
		image, err := spec.ParseImage(component.GetImage())
		if err != nil {
			return nil, "", unavailable("invalid normalized image")
		}
		command, validCommand := launchValues(component.GetCommand())
		args, validArgs := launchValues(component.GetArgs())
		if !validCommand || !validArgs || (command != nil && len(command.Values) == 0) {
			return nil, "", unavailable("invalid normalized launch values")
		}
		owner, allowed := c.registries[image.Registry]
		if !allowed {
			if disallowed == "" {
				disallowed = id
			}
			continue
		}
		index, exists := byRegistry[image.Registry]
		if !exists {
			index = len(batches)
			byRegistry[image.Registry] = index
			batches = append(batches, manifestBatch{host: image.Registry, owner: owner})
		}
		batches[index].items = append(batches[index].items, manifestItem{
			ItemID: strconv.Itoa(i + 1), ComponentID: id, Repository: image.Repository, Digest: image.Digest,
			Command: command, Args: args,
		})
	}
	return batches, disallowed, nil
}

func launchValues(values *ioriv1.StringValues) (*stringValues, bool) {
	if values == nil {
		return nil, true
	}
	if len(values.Values) > maxLaunchValues {
		return nil, false
	}
	for _, value := range values.Values {
		if len(value) > maxLaunchBytes || !utf8.ValidString(value) || utf8.RuneCountInString(value) > 1024 || strings.ContainsRune(value, 0) {
			return nil, false
		}
	}
	return &stringValues{Values: append([]string{}, values.Values...)}, true
}

func (r registryOwner) check(ctx context.Context, request manifestRequest) (manifestReply, error) {
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(request); err != nil || body.Len() > maxRequestBody {
		return manifestReply{}, unavailable("request format or size")
	}
	if r.pinned != nil {
		payload, err := r.pinned.Post(ctx, body.Bytes())
		if err != nil {
			return manifestReply{}, unavailable("pinned owner transport")
		}
		return decodeReply(payload)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, &body)
	if err != nil {
		return manifestReply{}, unavailable("request initialization")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	response, err := r.http.Do(req)
	if err != nil {
		return manifestReply{}, unavailable("transport")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return manifestReply{}, unavailable("transport status")
	}
	mediaType, parameters, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" ||
		(parameters["charset"] != "" && !strings.EqualFold(parameters["charset"], "UTF-8")) {
		return manifestReply{}, unavailable("response media type")
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBody+1))
	if err != nil || len(payload) > maxResponseBody || ctx.Err() != nil {
		return manifestReply{}, unavailable("response unreadable")
	}
	return decodeReply(payload)
}

func unavailable(reason string) error { return fmt.Errorf("%w: %s", ErrUnavailable, reason) }
