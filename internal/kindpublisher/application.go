// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"regexp"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/registry"
	"github.com/PRO-Robotech/iori/internal/spec"
)

const (
	applicationSourcePrefix = "iori/imports/"
	applicationNamespace    = "prt-oci-publish"
	applicationAudience     = "https://" + destinationHost + "/publisher"
	applicationIssuer       = "https://kubernetes.default.svc.cluster.local"
	applicationAnnotation   = "iori.application-image"
	notesImportRepository   = applicationSourcePrefix + "notes"
	notesLayoutDirectory    = "/usr/share/iori/examples/notes"
)

var workloadUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ApplicationConfig specifies an authorized import from the trusted bootstrap
// registry. Registry must come from the installation, independently of Source.
type ApplicationConfig struct {
	AccountID         string
	ApplicationID     string
	Source            string
	Registry          string
	ServiceAccountUID string
}

// ApplicationImage derives the one permitted digest-pinned Zot reference.
func ApplicationImage(cfg ApplicationConfig) (string, error) {
	expected, err := cfg.subject()
	return expected.image, err
}

// RunApplication publishes an authorized import using the application signing
// certificate and the short-lived Zot identity projected into the publisher Pod.
func RunApplication(ctx context.Context, cfg ApplicationConfig) error {
	if !workloadUID.MatchString(cfg.ServiceAccountUID) {
		return errors.New("application publication requires the observed ServiceAccount UID")
	}
	expected, err := cfg.subject()
	if err != nil {
		return err
	}
	image, closeSource, err := openApplicationSource(ctx, cfg.Registry, expected)
	if err != nil {
		return err
	}
	defer closeSource()
	publisher, release, err := openImagePublisher(kindidentity.VerifyApplicationPublisherCertificate, func(token []byte) error {
		return validateApplicationToken(token, cfg.AccountID+"--"+cfg.ApplicationID, cfg.ServiceAccountUID)
	})
	if err != nil {
		return err
	}
	defer release()
	return publisher.publishApplication(ctx, expected, image)
}

func openApplicationSource(ctx context.Context, authority string, expected subject) (v1.Image, func(), error) {
	if expected.source == authority+"/"+notesImportRepository+"@"+expected.digest {
		image, err := loadNotesImage(ctx, notesLayoutDirectory, expected.digest, true)
		return image, func() {}, err
	}
	ca, err := readLocal(sourceCA, 64<<10)
	if err != nil {
		return nil, nil, errors.New("could not read the bootstrap registry CA")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, nil, errors.New("invalid bootstrap registry CA")
	}
	config, err := verifyApplicationSource(ctx, authority, expected, roots)
	if err != nil {
		return nil, nil, err
	}
	source, closeSource := openPublisherRegistry(authority, "", roots, authn.Anonymous)
	image, err := source.applicationImage(ctx, expected, config)
	if err != nil {
		closeSource()
		return nil, nil, err
	}
	return image, closeSource, nil
}

func (cfg ApplicationConfig) subject() (subject, error) {
	repository, ok := registry.WorkloadApplicationRepository(cfg.AccountID, cfg.ApplicationID)
	if !ok {
		return subject{}, errors.New("application publication requires canonical account and application IDs")
	}
	image, err := spec.ParseImage(cfg.Source)
	_, _, authorityErr := net.SplitHostPort(cfg.Registry)
	name, imported := strings.CutPrefix(image.Repository, applicationSourcePrefix)
	if err != nil || authorityErr != nil || cfg.Registry != image.Registry || cfg.Registry == destinationHost ||
		!imported || name == "" || strings.Contains(name, "/") {
		return subject{}, errors.New("application source must pin one bootstrap import repository and SHA-256 digest")
	}
	return subject{source: cfg.Source, digest: image.Digest, image: destinationHost + "/" + repository + "@" + image.Digest,
		referenceAnnotation: applicationAnnotation}, nil
}

func verifyApplicationSource(ctx context.Context, authority string, expected subject, roots *x509.CertPool) ([]byte, error) {
	invalid := errors.New("could not confirm the single Linux/amd64 OCI manifest at the pinned bootstrap digest")
	source, err := registry.NewOCIBackend(registry.OCIConfig{Origin: "https://" + authority, RootCAs: roots})
	if err != nil {
		return nil, invalid
	}
	defer source.Close()
	image, err := source.ReadLaunchImage(ctx, expected.source, "linux/amd64")
	// For an index the reader returns the selected child's digest. Require
	// the exact requested digest to identify the platform manifest directly.
	if err != nil || image.ManifestDigest != expected.digest {
		return nil, invalid
	}
	return image.Config, nil
}

func (r publisherRegistry) applicationImage(ctx context.Context, expected subject, config []byte) (v1.Image, error) {
	descriptor, err := r.readManifest(ctx, expected.source, expected.digest)
	if err != nil {
		return nil, err
	}
	image, err := descriptor.Image()
	if err != nil {
		return nil, errors.New("could not open the pinned application OCI manifest")
	}
	manifest, err := image.Manifest()
	if err != nil || int64(len(config)) != manifest.Config.Size || "sha256:"+hashBytes(config) != manifest.Config.Digest.String() {
		return nil, errors.New("OCI manifest does not identify the approved application configuration")
	}
	return applicationImage{Image: image, config: config}, nil
}

type applicationImage struct {
	v1.Image
	config []byte
}

func (i applicationImage) RawConfigFile() ([]byte, error) {
	return i.config, nil
}

func (i applicationImage) Layers() ([]v1.Layer, error) {
	layers, err := i.Image.Layers()
	if err != nil {
		return nil, err
	}
	// Stream bytes from the approved source and keep Zot's upload credentials
	// scoped to the destination repository.
	for index, layer := range layers {
		if mounted, ok := layer.(*remote.MountableLayer); ok {
			layers[index] = mounted.Layer
		}
	}
	return layers, nil
}

func (p imagePublisher) publishApplication(ctx context.Context, expected subject, image v1.Image) error {
	if err := p.zot.pushImage(ctx, expected.image, expected.digest, image); err != nil {
		return err
	}
	_, err := p.signAndVerify(ctx, expected)
	return err
}

func validateApplicationToken(token []byte, serviceAccount, uid string) error {
	if !workloadUID.MatchString(uid) {
		return errors.New("invalid application publisher ServiceAccount UID")
	}
	return validatePublisherToken(token, applicationNamespace, serviceAccount, applicationAudience, uid)
}

func validatePublisherToken(token []byte, namespace, serviceAccount, audience, uid string) error {
	invalid := errors.New("invalid projected Zot publisher identity")
	token = bytes.TrimSpace(token)
	if len(token) > 16<<10 || !projectedJWT.Match(token) {
		return invalid
	}
	_, encoded, _ := bytes.Cut(token, []byte("."))
	encoded, _, _ = bytes.Cut(encoded, []byte("."))
	claims := make([]byte, base64.RawURLEncoding.DecodedLen(len(encoded)))
	defer clear(claims)
	size, err := base64.RawURLEncoding.Strict().Decode(claims, encoded)
	var identity struct {
		Issuer     string   `json:"iss"`
		Subject    string   `json:"sub"`
		Audience   []string `json:"aud"`
		Kubernetes struct {
			Namespace      string `json:"namespace"`
			ServiceAccount struct {
				Name string `json:"name"`
				UID  string `json:"uid"`
			} `json:"serviceaccount"`
			Pod struct {
				UID string `json:"uid"`
			} `json:"pod"`
		} `json:"kubernetes.io"`
	}
	// This local scope check keeps a wrong projection out of the auth file.
	// Zot authenticates the token and enforces the repository access policy.
	if err != nil || json.Unmarshal(claims[:size], &identity) != nil || identity.Issuer != applicationIssuer ||
		len(identity.Audience) != 1 || identity.Audience[0] != audience ||
		identity.Subject != "system:serviceaccount:"+namespace+":"+serviceAccount ||
		identity.Kubernetes.Namespace != namespace || identity.Kubernetes.ServiceAccount.Name != serviceAccount ||
		!workloadUID.MatchString(identity.Kubernetes.Pod.UID) || !workloadUID.MatchString(identity.Kubernetes.ServiceAccount.UID) ||
		(uid != "" && uid != identity.Kubernetes.ServiceAccount.UID) {
		return invalid
	}
	return nil
}
