// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const (
	maxManifest       = 4 << 20
	zotTokenRealmPath = "/zot/auth/token"
	zotTokenService   = "zot.prt-zot.svc.cluster.local"
)

type publisherRegistry struct {
	host, tokenService string
	auth               authn.Authenticator
	http               http.RoundTripper
}

func openPublisherRegistry(host, tokenService string, roots *x509.CertPool, auth authn.Authenticator) (publisherRegistry, func()) {
	client := &http.Transport{
		DialContext:       (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true, DisableCompression: true,
		TLSHandshakeTimeout: 5 * time.Second,
		IdleConnTimeout:     30 * time.Second, MaxResponseHeaderBytes: 16 << 10,
	}
	return publisherRegistry{host: host, tokenService: tokenService, auth: auth, http: client}, client.CloseIdleConnections
}

func (r publisherRegistry) reference(value string) (name.Reference, error) {
	ref, err := name.ParseReference(value, name.StrictValidation)
	if err != nil || ref.Name() != value || ref.Context().RegistryStr() != r.host {
		return nil, errors.New("image reference is outside the pinned registry")
	}
	return ref, nil
}

func (r publisherRegistry) options(ctx context.Context, ref name.Reference, write bool, referrerSubject string) []remote.Option {
	return []remote.Option{
		remote.WithContext(ctx), remote.WithAuth(r.auth), remote.WithJobs(1),
		remote.WithTransport(registryTransport{publisherRegistry: r, ref: ref, write: write, referrerSubject: referrerSubject}),
		remote.WithRetryPredicate(func(error) bool { return false }),
		remote.WithRetryStatusCodes(),
	}
}

func (r publisherRegistry) readManifest(ctx context.Context, image, digest string) (*remote.Descriptor, error) {
	ref, err := r.reference(image)
	if err != nil || !carrierSHA256.MatchString(digest) || ref.Identifier() != digest {
		return nil, errors.New("invalid immutable image reference")
	}
	manifest, err := remote.Get(ref, r.options(ctx, ref, false, "")...)
	if err != nil {
		return nil, errors.New("could not read the pinned registry image manifest")
	}
	if manifest.MediaType != types.OCIManifestSchema1 || manifest.Digest.String() != digest ||
		"sha256:"+hashBytes(manifest.Manifest) != digest {
		return nil, errors.New("registry did not return the exact OCI image manifest")
	}
	return manifest, nil
}

func (r publisherRegistry) pushImage(ctx context.Context, target, digest string, image v1.Image) error {
	ref, err := r.reference(target)
	if err != nil {
		return err
	}
	switch ref.(type) {
	case name.Digest:
		if ref.Identifier() != digest {
			return errors.New("destination reference differs from the image digest")
		}
	case name.Tag:
		if ref.Identifier() != "carrier-"+strings.TrimPrefix(digest, "sha256:") {
			return errors.New("destination tag does not pin the carrier digest")
		}
	}
	raw, err := image.RawManifest()
	if err != nil || len(raw) == 0 || len(raw) > maxManifest || "sha256:"+hashBytes(raw) != digest {
		return errors.New("image manifest differs from the authorized digest")
	}
	mediaType, err := image.MediaType()
	if err != nil || mediaType != types.OCIManifestSchema1 {
		return errors.New("publication requires an OCI image manifest")
	}
	manifest, err := image.Manifest()
	if err != nil || manifest.Subject != nil || len(manifest.Config.URLs) != 0 {
		return errors.New("publication requires a standalone OCI image without foreign URLs")
	}
	for _, layer := range manifest.Layers {
		if len(layer.URLs) != 0 {
			return errors.New("publication requires layers from the pinned source")
		}
	}
	options := append(r.options(ctx, ref, true, ""), remote.WithNondistributable, remote.WithReferrersTagFallback(false))
	if err := remote.Write(ref, image, options...); err != nil {
		return errors.New("could not copy the exact image to Zot")
	}
	return nil
}

// carrierImage opens the digest already verified by validateCarrierLayout on
// the read-only release mount.
func carrierImage(directory, digest string) (v1.Image, error) {
	hash, err := v1.NewHash(digest)
	if err != nil || !carrierSHA256.MatchString(digest) {
		return nil, errors.New("invalid carrier digest")
	}
	index, err := layout.ImageIndexFromPath(directory)
	if err != nil {
		return nil, errors.New("could not open the pinned carrier OCI layout")
	}
	image, err := index.Image(hash)
	if err != nil {
		return nil, errors.New("could not open the pinned carrier OCI manifest")
	}
	return image, nil
}

// The registry client's own redirect checks and upload locations can admit
// additional hosts. Enforce the installation's exact routes before each
// request reaches the network, including token exchange and layer upload.
type registryTransport struct {
	publisherRegistry
	ref             name.Reference
	write           bool
	referrerSubject string
}

func (t registryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	u := req.URL
	if u.Scheme != "https" || u.Host != t.host || u.User != nil || u.Opaque != "" ||
		u.RawPath != "" || u.ForceQuery || u.Fragment != "" || (req.Host != "" && req.Host != t.host) || !t.allows(req) {
		return nil, errors.New("registry request is outside the pinned endpoint or repository")
	}
	if !t.authorizes(req) {
		return nil, errors.New("registry request does not use the pinned authentication flow")
	}
	res, err := t.http.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if (res.StatusCode >= 300 && res.StatusCode < 400) || res.Header.Get("Content-Encoding") != "" {
		res.Body.Close()
		return nil, errors.New("registry response redirected or encoded the requested OCI content")
	}
	resource := strings.TrimPrefix(u.Path, "/v2/"+t.ref.Context().RepositoryStr()+"/")
	if req.Method != http.MethodGet || res.StatusCode != http.StatusOK || !strings.HasPrefix(resource, "blobs/") {
		// Successful blob downloads are already streamed and verified against
		// their descriptor. Limit all metadata and error responses.
		res.Body = http.MaxBytesReader(nil, res.Body, maxManifest)
	}
	if strings.HasPrefix(resource, "manifests/") || strings.HasPrefix(resource, "referrers/") {
		if media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type")); err == nil {
			res.Header.Set("Content-Type", media)
		}
	}
	return res, nil
}

func (t registryTransport) authorizes(req *http.Request) bool {
	authorization := req.Header.Values("Authorization")
	if t.tokenService == "" || req.URL.Path == "/v2/" {
		return len(authorization) == 0
	}
	scheme := "Bearer "
	if req.URL.Path == zotTokenRealmPath {
		scheme = "Basic "
	}
	return len(authorization) == 1 && strings.HasPrefix(authorization[0], scheme) && len(authorization[0]) > len(scheme)
}

func (t registryTransport) allows(req *http.Request) bool {
	method, path, query := req.Method, req.URL.Path, req.URL.RawQuery
	if path == "/v2/" {
		return method == http.MethodGet && query == ""
	}
	if path == zotTokenRealmPath {
		params, err := url.ParseQuery(query)
		action := transport.PullScope
		if t.write {
			action = transport.PushScope
		}
		return t.tokenService != "" && method == http.MethodGet && err == nil && len(params) == 2 &&
			len(params["service"]) == 1 && params.Get("service") == t.tokenService &&
			len(params["scope"]) == 1 && params.Get("scope") == t.ref.Scope(action)
	}

	resource, ok := strings.CutPrefix(path, "/v2/"+t.ref.Context().RepositoryStr()+"/")
	if !ok {
		return false
	}
	if resource == "manifests/"+t.ref.Identifier() {
		return query == "" && (method == http.MethodGet || method == http.MethodHead || t.write && method == http.MethodPut)
	}
	if t.referrerSubject != "" && resource == "referrers/"+t.referrerSubject {
		return method == http.MethodGet && query == ""
	}
	blob, ok := strings.CutPrefix(resource, "blobs/")
	if !ok {
		return false
	}
	if carrierSHA256.MatchString(blob) {
		return query == "" && (method == http.MethodGet || method == http.MethodHead)
	}
	upload, ok := strings.CutPrefix(blob, "uploads/")
	if !t.write || !ok {
		return false
	}
	if upload == "" {
		return method == http.MethodPost && query == ""
	}
	return upload != "." && upload != ".." && !strings.Contains(upload, "/") &&
		(method == http.MethodPatch || method == http.MethodPut)
}
