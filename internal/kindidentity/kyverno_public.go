// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"time"
)

const (
	kyvernoProfileNamespace = "prt-kyverno"
	kyvernoProfileManager   = "bao-kyverno-profile"
	kyvernoProfileDirectory = "/var/run/iori/bao-kyverno-profile"
	kyvernoSecretCollection = "/api/v1/namespaces/" + kyvernoProfileNamespace + "/secrets"
)

type kyvernoPublicCA struct {
	authority   string
	secretName  string
	certificate []byte
}

// PublishKyvernoProfile installs the two public OpenBao issuers for the Kind webhooks.
func PublishKyvernoProfile(ctx context.Context, namespace string) error {
	if namespace != kyvernoProfileNamespace {
		return errors.New("unsupported Kyverno profile namespace")
	}
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.String() != host || !usableAPIAddress(ip) {
		return errors.New("invalid Kubernetes Service IP for the Kyverno profile")
	}
	authorities, err := verifiedKyvernoPublicCAs(time.Now(), func(name string) ([]byte, error) {
		return readProjected(kyvernoProfileDirectory + "/trust/" + name)
	})
	if err != nil {
		return err
	}
	api, err := openAPI(host)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	// A replay can need a kubelet volume refresh before the existing CA is visible.
	publication, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return api.publishKyvernoCAs(publication, authorities, func(name string) ([]byte, error) {
		return readProjected(kyvernoProfileDirectory + "/published/" + name)
	})
}

func verifiedKyvernoPublicCAs(now time.Time, read func(string) ([]byte, error)) ([]kyvernoPublicCA, error) {
	rootPEM, err := read("root.crt")
	if err != nil {
		return nil, errors.New("missing OpenBao platform root for the Kyverno profile")
	}
	root, err := kindRoot(string(rootPEM), now)
	if err != nil {
		return nil, err
	}
	authorities := []kyvernoPublicCA{
		{authority: "kyverno-admission", secretName: "iori-kyverno-svc.prt-kyverno.svc.kyverno-tls-ca"},
		{authority: "kyverno-cleanup", secretName: "kyverno-cleanup-controller.prt-kyverno.svc.kyverno-tls-ca"},
	}
	seen := make(map[string]bool, len(authorities))
	for i, ca := range authorities {
		issuerPEM, err := read(ca.authority + ".ca.crt")
		if err != nil {
			return nil, fmt.Errorf("missing OpenBao issuer for %s", ca.authority)
		}
		issuer, err := kindIntermediate(root, string(issuerPEM), ca.authority, now)
		if err != nil {
			return nil, err
		}
		canonical := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Raw})
		if !bytes.Equal(issuerPEM, canonical) {
			return nil, fmt.Errorf("OpenBao issuer for %s must be a single canonical PEM certificate", ca.authority)
		}
		key := string(issuer.RawSubjectPublicKeyInfo)
		if seen[key] {
			return nil, errors.New("OpenBao Kyverno issuing key shared across roles")
		}
		seen[key] = true
		authorities[i].certificate = canonical
	}
	return authorities, nil
}

func (api *kubernetesAPI) publishKyvernoCAs(ctx context.Context, authorities []kyvernoPublicCA, read func(string) ([]byte, error)) error {
	for _, ca := range authorities {
		conflict, err := api.createKyvernoCA(ctx, ca)
		if err != nil {
			return err
		}
		if conflict {
			if err := awaitKyvernoPublicCA(ctx, ca, read); err != nil {
				return err
			}
		}
	}
	return nil
}

func (api *kubernetesAPI) createKyvernoCA(ctx context.Context, ca kyvernoPublicCA) (conflict bool, err error) {
	object := struct {
		APIVersion string            `json:"apiVersion"`
		Kind       string            `json:"kind"`
		Metadata   configMetadata    `json:"metadata"`
		Type       string            `json:"type"`
		Immutable  bool              `json:"immutable"`
		Data       map[string][]byte `json:"data"`
	}{
		APIVersion: "v1", Kind: "Secret", Type: "Opaque", Immutable: true,
		Metadata: configMetadata{Name: ca.secretName, Namespace: kyvernoProfileNamespace,
			Labels: map[string]string{"app.kubernetes.io/managed-by": kyvernoProfileManager}},
		Data: map[string][]byte{"tls.crt": ca.certificate},
	}
	payload, err := json.Marshal(object)
	if err != nil {
		return false, errors.New("could not encode the public Kyverno CA")
	}
	endpoint := api.origin
	endpoint.Path = kyvernoSecretCollection
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(payload))
	if err != nil {
		return false, errors.New("could not build the public Kyverno CA request")
	}
	request.Header.Set("Authorization", "Bearer "+api.token)
	request.Header.Set("Content-Type", "application/json")
	response, err := api.client.Do(request)
	if err != nil {
		return false, fmt.Errorf("could not publish public Kyverno CA %s", ca.secretName)
	}
	defer response.Body.Close()
	if response.Request.URL.String() != endpoint.String() {
		return false, errors.New("the pinned Kubernetes API rejected the Kyverno CA request")
	}
	switch response.StatusCode {
	case http.StatusCreated:
		return false, ctx.Err()
	case http.StatusConflict:
		return true, ctx.Err()
	default:
		return false, fmt.Errorf("could not publish public Kyverno CA %s (HTTP %d)", ca.secretName, response.StatusCode)
	}
}

func awaitKyvernoPublicCA(ctx context.Context, ca kyvernoPublicCA, read func(string) ([]byte, error)) error {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		saved, err := read(ca.authority + ".ca.crt")
		if err == nil {
			if !bytes.Equal(saved, ca.certificate) {
				return fmt.Errorf("existing Kyverno CA %s differs from the verified public issuer", ca.secretName)
			}
			return ctx.Err()
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("could not read the projected Kyverno CA %s", ca.secretName)
		}
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
	return fmt.Errorf("existing Kyverno CA %s did not reach its public projection: %w", ca.secretName, ctx.Err())
}
