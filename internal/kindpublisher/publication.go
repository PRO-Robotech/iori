// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindpublisher

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

type imagePublisher struct {
	key publisherKey
	zot publisherRegistry
}

func openImagePublisher(verify certificateVerifier, validateToken func([]byte) error) (imagePublisher, func(), error) {
	key, err := readLocal(privateKeyPath, 16<<10)
	if err != nil {
		return imagePublisher{}, nil, errors.New("could not read the cert-manager publisher private key")
	}
	defer clear(key)
	certificate, err := readLocal(certificatePath, 32<<10)
	if err != nil {
		return imagePublisher{}, nil, errors.New("could not read the cert-manager publisher certificate")
	}
	issuer, err := readLocal(signerIssuerPath, 16<<10)
	if err != nil {
		return imagePublisher{}, nil, errors.New("could not read the OpenBao image-signing intermediate")
	}
	root, err := readLocal(signerRootPath, 16<<10)
	if err != nil {
		return imagePublisher{}, nil, errors.New("could not read the OpenBao publisher root")
	}
	signer, err := loadPublisherKey(key, certificate, issuer, root, time.Now(), verify)
	if err != nil {
		return imagePublisher{}, nil, err
	}
	token, err := readLocal(zotTokenPath, 16<<10)
	if err != nil {
		return imagePublisher{}, nil, errors.New("could not read the projected Zot publisher identity")
	}
	defer clear(token)
	if err := validateToken(token); err != nil {
		return imagePublisher{}, nil, err
	}
	ca, err := readLocal(zotCA, 64<<10)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return imagePublisher{}, nil, errors.New("invalid Zot registry CA")
	}
	auth := authn.FromConfig(authn.AuthConfig{Username: "zot", Password: string(bytes.TrimSpace(token))})
	zot, closeZot := openPublisherRegistry(destinationHost, zotTokenService, roots, auth)
	return imagePublisher{key: signer, zot: zot}, closeZot, nil
}

func readLocal(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		clear(data)
		return nil, errors.New("invalid publisher material size")
	}
	return data, nil
}

func (p imagePublisher) copyAndSign(ctx context.Context, expected subject) (map[string]string, error) {
	image, err := carrierImage(carrierDir, expected.digest)
	if err != nil {
		return nil, err
	}
	if err := p.zot.pushImage(ctx, expected.destinationTag, expected.digest, image); err != nil {
		return nil, err
	}
	bundle, err := p.signAndVerify(ctx, expected)
	if err != nil {
		return nil, err
	}
	return map[string]string{imageField: expected.image, publicKeyField: string(p.key.public),
		keyDigestField: hashBytes(p.key.public), bundleField: string(bundle)}, nil
}

func (p imagePublisher) signAndVerify(ctx context.Context, expected subject) ([]byte, error) {
	current, err := p.zot.readManifest(ctx, expected.image, expected.digest)
	if err != nil {
		return nil, err
	}
	bundle, err := p.zot.readVerifiedBundle(ctx, expected, current.Descriptor, "", p.key)
	if errors.Is(err, errPublisherBundleMissing) {
		bundle, err = p.publishNewBundle(ctx, expected, current.Descriptor)
	}
	if err != nil {
		return nil, err
	}
	if _, err := p.zot.readManifest(ctx, expected.image, expected.digest); err != nil {
		return nil, err
	}
	return bundle, nil
}

func (p imagePublisher) publishNewBundle(ctx context.Context, expected subject, image v1.Descriptor) ([]byte, error) {
	bundle, err := p.key.signBundle(ctx, expected)
	if err != nil {
		return nil, errors.New("could not create the publisher Sigstore bundle")
	}
	if err := p.key.verifyBundle(ctx, bundle, expected); err != nil {
		return nil, errors.New("could not verify the publisher Sigstore bundle")
	}
	issued, err := p.zot.pushBundle(ctx, expected, image, bundle)
	if err != nil {
		return nil, err
	}
	return p.zot.readVerifiedBundle(ctx, expected, image, issued, p.key)
}

func (p imagePublisher) matchesReceipt(expected subject, data map[string]string) bool {
	_, hint, err := parseImageBundle([]byte(data[bundleField]), expected)
	return len(data) == 4 && data[imageField] == expected.image && data[publicKeyField] == string(p.key.public) &&
		data[keyDigestField] == hashBytes(p.key.public) && err == nil && hint == p.key.hint
}

func (p imagePublisher) verifyPublished(ctx context.Context, expected subject, bundle []byte) error {
	current, err := p.zot.readManifest(ctx, expected.image, expected.digest)
	if err != nil {
		return err
	}
	if err := p.key.verifyBundle(ctx, bundle, expected); err != nil {
		return errors.New("could not verify the sealed carrier bundle")
	}
	_, err = p.zot.readVerifiedBundle(ctx, expected, current.Descriptor, "", p.key)
	return err
}
