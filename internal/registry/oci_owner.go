package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/spec"
)

const (
	ociConfigType      = "application/vnd.oci.image.config.v1+json"
	maxOCIBody         = 4 << 20
	maxBearerTokenSize = 16 << 10

	ociConfirmed   = "confirmed"
	ociMismatch    = "missing_or_mismatch"
	ociUnavailable = "unavailable"
)

var ociBearerJWT = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// OCIConfig configures a read-only connection to one OCI registry. BearerToken
// reads the current projected JWT and is mutually exclusive with Basic auth.
type OCIConfig struct {
	Origin             string
	RootCAs            *x509.CertPool
	Timeout            time.Duration
	Username, Password string
	BearerToken        func(context.Context) (string, error)
}

type OCIBackend struct {
	origin             url.URL
	http               *http.Client
	timeout            time.Duration
	username, password string
	bearerToken        func(context.Context) (string, error)
}

func NewOCIBackend(cfg OCIConfig) (*OCIBackend, error) {
	origin, err := url.Parse(cfg.Origin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil ||
		origin.Path != "" || origin.RawPath != "" || origin.RawQuery != "" || origin.ForceQuery ||
		origin.Fragment != "" || origin.String() != cfg.Origin {
		return nil, errors.New("OCI metadata requires an exact HTTPS registry origin")
	}
	if _, err := spec.ParseImage(origin.Host + "/probe@sha256:" + strings.Repeat("0", 64)); err != nil {
		return nil, errors.New("OCI metadata requires a supported registry host")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	if cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) || cfg.Timeout <= 0 || cfg.Timeout > 5*time.Second {
		return nil, errors.New("OCI metadata requires explicit TLS trust and a bounded timeout")
	}
	if (cfg.Username == "") != (cfg.Password == "") || strings.Contains(cfg.Username, ":") ||
		len(cfg.Username) > 1024 || len(cfg.Password) > 4096 {
		return nil, errors.New("OCI metadata requires a complete Basic credential")
	}
	if cfg.BearerToken != nil && cfg.Username != "" {
		return nil, errors.New("OCI metadata requires a single authentication method")
	}
	return &OCIBackend{
		origin: *origin, timeout: cfg.Timeout, username: cfg.Username, password: cfg.Password, bearerToken: cfg.BearerToken,
		http: &http.Client{
			Transport: &http.Transport{
				TLSClientConfig:   &tls.Config{RootCAs: cfg.RootCAs.Clone(), MinVersion: tls.VersionTLS12},
				ForceAttemptHTTP2: true, DisableCompression: true, IdleConnTimeout: 30 * time.Second,
				MaxResponseHeaderBytes: 16 << 10,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (o *OCIBackend) Host() string { return o.origin.Host }

func (o *OCIBackend) Close() { o.http.CloseIdleConnections() }

type ociDescriptor struct {
	digest, mediaType string
	size              int64
}

// LaunchImage identifies the verified platform manifest and its OCI config.
// Reference is the original immutable reference, which may name an OCI index.
type LaunchImage struct {
	Reference, Platform          string
	ManifestDigest, ConfigDigest string
	Config                       []byte
}

// ReadLaunchImage resolves the exact configured registry, immutable reference
// and platform for a renderer. Image config bytes are only returned after the
// index, manifest and descriptor checks used by the manifest owner.
func (o *OCIBackend) ReadLaunchImage(ctx context.Context, reference, platform string) (LaunchImage, error) {
	if o == nil || o.http == nil {
		return LaunchImage{}, ErrUnavailable
	}
	image, err := spec.ParseImage(reference)
	platforms, valid := normalizePlatforms([]string{platform})
	if err != nil || image.Registry != o.Host() || !valid {
		return LaunchImage{}, ErrInvalidLaunch
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	raw, mediaType, result := o.read(ctx, image.Repository, "manifests", ociDescriptor{digest: image.Digest})
	if result != ociConfirmed {
		return LaunchImage{}, launchImageError(result)
	}
	document, result := ociDocument(raw, mediaType)
	if result != ociConfirmed {
		return LaunchImage{}, launchImageError(result)
	}
	manifestDigest := image.Digest
	indexed := mediaType == imageIndexType
	if indexed {
		selected, ok := selectPlatforms(document, platforms, image.Digest)
		if !ok {
			return LaunchImage{}, ErrInvalidLaunch
		}
		child := selected[platform]
		manifestDigest = child.digest
		raw, mediaType, result = o.read(ctx, image.Repository, "manifests", child)
		if result != ociConfirmed {
			return LaunchImage{}, launchImageError(result)
		}
		document, result = ociDocument(raw, mediaType)
		if result != ociConfirmed {
			return LaunchImage{}, launchImageError(result)
		}
	}
	if mediaType != imageManifestType {
		return LaunchImage{}, ErrInvalidLaunch
	}
	config, configDigest, _, result := o.readImageConfig(ctx, image.Repository, platform, document, indexed)
	if result != ociConfirmed {
		return LaunchImage{}, launchImageError(result)
	}
	if ctx.Err() != nil {
		return LaunchImage{}, ErrUnavailable
	}
	return LaunchImage{Reference: reference, Platform: platform, ManifestDigest: manifestDigest, ConfigDigest: configDigest, Config: config}, nil
}

func launchImageError(result string) error {
	if result == ociMismatch {
		return ErrInvalidLaunch
	}
	return ErrUnavailable
}

func (o *OCIBackend) Check(ctx context.Context, item manifestItem, profile PlatformProfile) manifestResult {
	negative := func(result string) manifestResult { return manifestResult{ItemID: item.ItemID, Result: result} }
	platforms, valid := normalizePlatforms(profile.Platforms)
	image, err := spec.ParseImage(o.Host() + "/" + item.Repository + "@" + item.Digest)
	if !valid || profile.TrustedBuild != nil || err != nil || image.Registry != o.Host() ||
		image.Repository != item.Repository || image.Digest != item.Digest ||
		(item.Command != nil && len(item.Command.Values) == 0) || (item.Args != nil && item.Args.Values == nil) {
		return negative(ociUnavailable)
	}

	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	raw, mediaType, result := o.read(ctx, image.Repository, "manifests", ociDescriptor{digest: image.Digest})
	if result != ociConfirmed {
		return negative(result)
	}
	measuredAt := time.Now().UTC().Format(wireTimeLayout)
	document, result := ociDocument(raw, mediaType)
	if result != ociConfirmed {
		return negative(result)
	}

	var results []platformResult
	switch mediaType {
	case imageManifestType:
		if len(platforms) != 1 {
			return negative(ociMismatch)
		}
		platform, result := o.checkImage(ctx, image.Repository, image.Digest, platforms[0], document, false, item)
		if result != ociConfirmed {
			return negative(result)
		}
		results = []platformResult{platform}
	case imageIndexType:
		selected, valid := selectPlatforms(document, platforms, image.Digest)
		if !valid {
			return negative(ociMismatch)
		}
		for _, platform := range platforms {
			child := selected[platform]
			raw, mediaType, result := o.read(ctx, image.Repository, "manifests", child)
			if result != ociConfirmed {
				return negative(result)
			}
			document, result := ociDocument(raw, mediaType)
			if result != ociConfirmed {
				return negative(result)
			}
			evidence, result := o.checkImage(ctx, image.Repository, child.digest, platform, document, true, item)
			if result != ociConfirmed {
				return negative(result)
			}
			results = append(results, evidence)
		}
	default:
		return negative(ociMismatch)
	}
	if ctx.Err() != nil {
		return negative(ociUnavailable)
	}
	return manifestResult{
		ItemID: item.ItemID, Result: ociConfirmed, Digest: &image.Digest, MediaType: &mediaType,
		MeasuredAt: &measuredAt, Platforms: results,
	}
}

func (o *OCIBackend) read(ctx context.Context, repo, kind string, descriptor ociDescriptor) ([]byte, string, string) {
	endpoint := o.origin
	endpoint.Path = "/v2/" + repo + "/" + kind + "/" + descriptor.digest
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, "", ociUnavailable
	}
	if kind == "manifests" {
		req.Header.Set("Accept", imageManifestType+", "+imageIndexType)
	}
	if o.username != "" {
		req.SetBasicAuth(o.username, o.password)
	} else if o.bearerToken != nil {
		token, err := o.bearerToken(ctx)
		if err != nil || len(token) > maxBearerTokenSize || !ociBearerJWT.MatchString(token) {
			return nil, "", ociUnavailable
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}

	response, err := o.http.Do(req)
	if err != nil {
		return nil, "", ociUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound && namedOCIAbsence(response, kind) {
		return nil, "", ociMismatch
	}
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" ||
		response.ContentLength > maxOCIBody ||
		(descriptor.size != 0 && response.ContentLength >= 0 && descriptor.size != response.ContentLength) {
		return nil, "", ociUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxOCIBody+1))
	if err != nil || ctx.Err() != nil || len(raw) == 0 || len(raw) > maxOCIBody ||
		(descriptor.size != 0 && descriptor.size != int64(len(raw))) ||
		descriptor.digest != ociDigest(raw) {
		return nil, "", ociUnavailable
	}
	types := response.Header.Values("Content-Type")
	if len(types) != 1 {
		return nil, "", ociUnavailable
	}
	mediaType, _, err := mime.ParseMediaType(types[0])
	if err != nil {
		return nil, "", ociUnavailable
	}
	if kind == "blobs" {
		if mediaType != ociConfigType && mediaType != "application/octet-stream" && mediaType != "application/json" {
			return nil, "", ociUnavailable
		}
	} else if descriptor.mediaType != "" && descriptor.mediaType != mediaType {
		return nil, "", ociUnavailable
	}
	return raw, mediaType, ociConfirmed
}

func namedOCIAbsence(response *http.Response, kind string) bool {
	if len(response.Header.Values("WWW-Authenticate")) != 0 {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil || len(raw) > 4096 {
		return false
	}
	failure, valid := decodeOCIObject(raw)
	issues, ok := ociField[[]map[string]json.RawMessage](failure, "errors")
	if !valid || !ok || len(issues) == 0 {
		return false
	}
	missingCode := "MANIFEST_UNKNOWN"
	if kind == "blobs" {
		missingCode = "BLOB_UNKNOWN"
	}
	for _, issue := range issues {
		code, _ := ociField[string](issue, "code")
		if code != missingCode && code != "NAME_UNKNOWN" {
			return false
		}
	}
	return true
}

func ociDocument(raw []byte, contentType string) (map[string]json.RawMessage, string) {
	document, valid := decodeOCIObject(raw)
	version, versionOK := ociField[int](document, "schemaVersion")
	if !valid || !versionOK || version != 2 {
		return nil, ociMismatch
	}
	if _, declared := document["mediaType"]; declared {
		mediaType, ok := ociField[string](document, "mediaType")
		if !ok {
			return nil, ociMismatch
		}
		if mediaType != contentType {
			return nil, ociUnavailable
		}
	}
	return document, ociConfirmed
}

func decodeOCIDescriptor(raw json.RawMessage, mediaType string) (ociDescriptor, bool) {
	descriptor, valid := readOCIDescriptor(raw)
	return descriptor, valid && descriptor.mediaType == mediaType && descriptor.size <= maxOCIBody
}

func readOCIDescriptor(raw json.RawMessage) (ociDescriptor, bool) {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil {
		return ociDescriptor{}, false
	}
	kind, _ := ociField[string](object, "mediaType")
	digest, _ := ociField[string](object, "digest")
	size, _ := ociField[int64](object, "size")
	descriptor := ociDescriptor{digest: digest, mediaType: kind, size: size}
	return descriptor, kind != "" && digestPattern.MatchString(digest) && size > 0
}

func selectPlatforms(document map[string]json.RawMessage, platforms []string, rootDigest string) (map[string]ociDescriptor, bool) {
	items, ok := ociField[[]json.RawMessage](document, "manifests")
	if !ok || len(items) == 0 || len(items) > 1024 {
		return nil, false
	}
	selected := make(map[string]ociDescriptor, len(platforms))
	for _, platform := range platforms {
		selected[platform] = ociDescriptor{}
	}
	for _, item := range items {
		var object map[string]json.RawMessage
		if json.Unmarshal(item, &object) != nil || object == nil {
			return nil, false
		}
		fields, _ := ociField[map[string]json.RawMessage](object, "platform")
		platform, _ := readOCIPlatform(fields)
		name := strings.Join(platform, "/")
		current, needed := selected[name]
		if !needed {
			continue
		}
		descriptor, valid := decodeOCIDescriptor(item, imageManifestType)
		if !valid || current.digest != "" || descriptor.digest == rootDigest {
			return nil, false
		}
		selected[name] = descriptor
	}
	for _, descriptor := range selected {
		if descriptor.digest == "" {
			return nil, false
		}
	}
	return selected, true
}

func (o *OCIBackend) checkImage(ctx context.Context, repo, digest, platform string,
	document map[string]json.RawMessage, indexed bool, item manifestItem) (platformResult, string) {
	_, configDigest, image, result := o.readImageConfig(ctx, repo, platform, document, indexed)
	if result != ociConfirmed {
		return platformResult{}, result
	}
	if _, ok := ociLaunchArgv(image["config"], item.Command, item.Args); !ok {
		return platformResult{}, ociMismatch
	}
	expected := strings.Split(platform, "/")
	variant := strings.Join(expected[2:], "/")
	return platformResult{
		OS: expected[0], Architecture: expected[1], Variant: &variant, ManifestDigest: digest,
		ConfigDigest: configDigest, ArgvValid: true,
	}, ociConfirmed
}

func (o *OCIBackend) readImageConfig(ctx context.Context, repo, platform string,
	document map[string]json.RawMessage, indexed bool) ([]byte, string, map[string]json.RawMessage, string) {
	config, valid := decodeOCIDescriptor(document["config"], ociConfigType)
	layers, validLayers := ociManifestLayers(document)
	if !valid || !validLayers {
		return nil, "", nil, ociMismatch
	}
	raw, _, result := o.read(ctx, repo, "blobs", config)
	if result != ociConfirmed {
		return nil, "", nil, result
	}
	image, valid := decodeOCIObject(raw)
	identity, explicitVariant := readOCIPlatform(image)
	expected := strings.Split(platform, "/")
	if !valid || len(identity) < 2 || identity[0] != expected[0] || identity[1] != expected[1] ||
		!ociImageHasRootFS(image, layers) {
		return nil, "", nil, ociMismatch
	}
	variant := strings.Join(expected[2:], "/")
	if (explicitVariant || !indexed) && strings.Join(identity[2:], "/") != variant {
		return nil, "", nil, ociMismatch
	}
	return raw, config.digest, image, ociConfirmed
}

func ociManifestLayers(document map[string]json.RawMessage) ([]ociDescriptor, bool) {
	raw, valid := ociField[[]json.RawMessage](document, "layers")
	if !valid {
		return nil, false
	}
	layers := make([]ociDescriptor, 0, len(raw))
	for _, layer := range raw {
		descriptor, valid := readOCIDescriptor(layer)
		if !valid {
			return nil, false
		}
		switch descriptor.mediaType {
		case "application/vnd.oci.image.layer.v1.tar",
			"application/vnd.oci.image.layer.v1.tar+gzip",
			"application/vnd.oci.image.layer.v1.tar+zstd",
			"application/vnd.oci.image.layer.nondistributable.v1.tar",
			"application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
			"application/vnd.oci.image.layer.nondistributable.v1.tar+zstd":
		default:
			return nil, false
		}
		layers = append(layers, descriptor)
	}
	return layers, true
}

func ociImageHasRootFS(image map[string]json.RawMessage, layers []ociDescriptor) bool {
	root, valid := ociField[map[string]json.RawMessage](image, "rootfs")
	kind, _ := ociField[string](root, "type")
	diffs, validDiffs := ociField[[]string](root, "diff_ids")
	if !valid || kind != "layers" || !validDiffs || len(diffs) != len(layers) {
		return false
	}
	for i, layer := range layers {
		diffID := diffs[i]
		// For uncompressed layers the descriptor and DiffID hash the same tar.
		if !digestPattern.MatchString(diffID) || (strings.HasSuffix(layer.mediaType, ".tar") && layer.digest != diffID) {
			return false
		}
	}
	return true
}

func readOCIPlatform(object map[string]json.RawMessage) (parts []string, explicitVariant bool) {
	os, _ := ociField[string](object, "os")
	arch, _ := ociField[string](object, "architecture")
	if !platformPart.MatchString(os) || !platformPart.MatchString(arch) {
		return nil, false
	}
	if _, present := object["variant"]; !present {
		return []string{os, arch}, false
	}
	variant, ok := ociField[string](object, "variant")
	if !ok || (variant != "" && !platformPart.MatchString(variant)) {
		return nil, false
	}
	if variant == "" {
		return []string{os, arch}, true
	}
	return []string{os, arch, variant}, true
}

func ociDigest(raw []byte) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
}

func ociField[T any](document map[string]json.RawMessage, field string) (T, bool) {
	raw := document[field]
	var value T
	valid := len(raw) != 0 && !bytes.Equal(raw, []byte("null")) && json.Unmarshal(raw, &value) == nil
	return value, valid
}

func decodeOCIObject(raw []byte) (map[string]json.RawMessage, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if !utf8.Valid(raw) || !scanOCIJSON(decoder, 0) {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return nil, false
	}
	return object, true
}

func scanOCIJSON(decoder *json.Decoder, depth int) bool {
	if depth > 32 {
		return false
	}
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	switch token {
	case json.Delim('{'):
		seen := make(map[string]bool)
		for decoder.More() {
			key, err := decoder.Token()
			name, isString := key.(string)
			if err != nil || !isString || seen[name] || !scanOCIJSON(decoder, depth+1) {
				return false
			}
			seen[name] = true
		}
		end, err := decoder.Token()
		return err == nil && end == json.Delim('}')
	case json.Delim('['):
		for decoder.More() {
			if !scanOCIJSON(decoder, depth+1) {
				return false
			}
		}
		end, err := decoder.Token()
		return err == nil && end == json.Delim(']')
	default:
		return true
	}
}
