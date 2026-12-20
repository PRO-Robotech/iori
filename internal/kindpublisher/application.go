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
	ca, err := readLocal(sourceCA, 64<<10)
	if err != nil {
		return errors.New("could not read the bootstrap registry CA")
	}
	if err := verifyApplicationSource(ctx, cfg.Registry, expected, ca); err != nil {
		return err
	}
	tools, release, err := openTooling(kindidentity.VerifyApplicationPublisherCertificate, func(token []byte) error {
		return validateApplicationToken(token, cfg.AccountID+"--"+cfg.ApplicationID, cfg.ServiceAccountUID)
	})
	if err != nil {
		return err
	}
	defer release()
	return tools.publishApplication(ctx, expected)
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

func verifyApplicationSource(ctx context.Context, authority string, expected subject, ca []byte) error {
	invalid := errors.New("could not confirm the single Linux/amd64 OCI manifest at the pinned bootstrap digest")
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return errors.New("invalid bootstrap registry CA")
	}
	source, err := registry.NewOCIBackend(registry.OCIConfig{Origin: "https://" + authority, RootCAs: roots})
	if err != nil {
		return invalid
	}
	defer source.Close()
	image, err := source.ReadLaunchImage(ctx, expected.source, "linux/amd64")
	// For an index the reader returns the selected child's digest. Require
	// the exact requested digest to identify the platform manifest directly.
	if err != nil || image.ManifestDigest != expected.digest {
		return invalid
	}
	return nil
}

func (t tooling) publishApplication(ctx context.Context, expected subject) error {
	if err := t.verifyVersion(ctx); err != nil {
		return err
	}
	if err := t.copyImage(ctx, expected.source, expected.image, "--src-no-creds", "--remove-signatures"); err != nil {
		return err
	}
	if err := t.verifyZotManifest(ctx, expected.image, expected.digest); err != nil {
		return err
	}
	if _, err := t.signAndVerify(ctx, expected); err != nil {
		return err
	}
	return t.verifyZotManifest(ctx, expected.image, expected.digest)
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
