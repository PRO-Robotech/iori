// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package kindpublisher publishes signed workload images to the installed Zot registry.
package kindpublisher

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"net/netip"
	"regexp"
	"strings"

	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

const (
	namespace        = "prt-zot"
	publicationName  = "iori-launch-publisher"
	destinationHost  = "zot.prt-zot.svc.cluster.local:5000"
	destinationRepo  = destinationHost + "/iori/system/iori-launch-init"
	carrierDir       = "/inputs/carrier"
	carrierName      = "iori-launch-init"
	privateKeyPath   = "/inputs/signer/tls.key"
	certificatePath  = "/inputs/signer/tls.crt"
	signerIssuerPath = "/inputs/signer-trust/ca.crt"
	signerRootPath   = "/inputs/signer-trust/root.crt"
	sourceCA         = "/inputs/source/ca.crt"
	zotCA            = "/inputs/zot/ca.crt"
	zotTokenPath     = "/inputs/zot-identity/token"
	imageField       = "carrier-image"
	publicKeyField   = "publisher-public.pem"
	keyDigestField   = "publisher-key.sha256"
	bundleField      = "signature-bundle.json"
	signatureType    = "https://sigstore.dev/cosign/sign/v1"
	bundleMedia      = "application/vnd.dev.sigstore.bundle.v0.3+json"
	carrierAudience  = "https://" + destinationHost + "/platform-publisher"
)

var (
	errCarrierInput = errors.New("invalid local carrier input")
	projectedJWT    = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	carrierSHA256   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

type subject struct {
	source, image, digest, destinationTag string
	referenceAnnotation                   string
}

// ReconcileCarrier publishes the pinned local launcher or checks the live
// registry against the existing immutable receipt.
func ReconcileCarrier(ctx context.Context, digest, apiEndpoint string) error {
	if err := ValidateCarrierPublication(digest, apiEndpoint); err != nil {
		return err
	}
	expected := carrierSubject(digest)
	// The local release is verified even on retries that find a sealed receipt.
	if err := verifyCarrierInput(ctx, expected.digest); err != nil {
		return errors.Join(errCarrierInput, err)
	}
	target, err := openDestination(apiEndpoint)
	if err != nil {
		return err
	}
	defer target.client.CloseIdleConnections()
	current, err := target.read(ctx)
	if err != nil {
		return err
	}
	publisher, release, err := openImagePublisher(kindidentity.VerifyLaunchPublisherCertificate, func(token []byte) error {
		return validatePublisherToken(token, applicationNamespace, "application-publisher", carrierAudience, "")
	})
	if err != nil {
		return err
	}
	defer release()
	return reconcileCarrierReceipt(ctx, target, current, expected, publisher)
}

// ValidateCarrierPublication checks the two immutable controller inputs.
func ValidateCarrierPublication(digest, apiEndpoint string) error {
	endpoint, err := netip.ParseAddrPort(apiEndpoint)
	if err != nil || endpoint.String() != apiEndpoint || endpoint.Port() != 6443 ||
		!endpoint.Addr().Is4() || !endpoint.Addr().IsPrivate() || !carrierSHA256.MatchString(digest) {
		return errors.New("invalid carrier digest or pinned Kubernetes endpoint")
	}
	return nil
}

func carrierSubject(digest string) subject {
	return subject{digest: digest, image: destinationRepo + "@" + digest,
		destinationTag: destinationRepo + ":carrier-" + strings.TrimPrefix(digest, "sha256:")}
}

type carrierPublication interface {
	copyAndSign(context.Context, subject) (map[string]string, error)
	matchesReceipt(subject, map[string]string) bool
	verifyPublished(context.Context, subject, []byte) error
}

func reconcileCarrierReceipt(ctx context.Context, destination *destination, current destinationMap, expected subject, publisher carrierPublication) error {
	if current.Immutable {
		if !publisher.matchesReceipt(expected, current.Data) {
			return errors.New("the sealed carrier receipt differs from this pinned image or signer")
		}
		return publisher.verifyPublished(ctx, expected, []byte(current.Data[bundleField]))
	}
	if len(current.Data) != 0 {
		return errors.New("the mutable carrier receipt must be empty before publication")
	}
	data, err := publisher.copyAndSign(ctx, expected)
	if err != nil {
		return err
	}
	writeErr := destination.seal(ctx, current, data)
	saved, err := destination.read(ctx)
	if err != nil || !saved.Immutable || saved.Metadata.UID != current.Metadata.UID || !publisher.matchesReceipt(expected, saved.Data) {
		return errors.Join(errors.New("could not confirm the immutable carrier publication receipt"), err, writeErr)
	}
	if !maps.Equal(saved.Data, data) {
		// A concurrent reconciler may have sealed a different valid signature
		// for the same image and key. Verify the winning receipt as on restart.
		return publisher.verifyPublished(ctx, expected, []byte(saved.Data[bundleField]))
	}
	return nil
}

func hashBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
