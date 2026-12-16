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
	"maps"
	"net/http"
	"net/netip"
	"os"
	"time"
)

const (
	cnpgProfileTrustDirectory = "/var/run/iori/bao-cnpg-profile"
	cnpgProfileManager        = "bao-cnpg-profile"
	cnpgPasswordPassthrough   = "cnpg.io/passwordPassthrough"
)

type cnpgPublicProfile struct {
	namespace string
	app       string
	owner     string
}

func cnpgProfileForNamespace(namespace string) (cnpgPublicProfile, error) {
	switch namespace {
	case "prt-iori":
		return cnpgPublicProfile{namespace: namespace, app: "iori", owner: "iori_migrate"}, nil
	case "prt-kaname":
		return cnpgPublicProfile{namespace: namespace, app: "kaname", owner: "kaname_migrator"}, nil
	default:
		return cnpgPublicProfile{}, errors.New("unsupported CNPG profile namespace")
	}
}

// PublishCNPGProfile publishes the public CNPG bootstrap inputs in one platform namespace.
func PublishCNPGProfile(ctx context.Context, namespace string) error {
	profile, err := cnpgProfileForNamespace(namespace)
	if err != nil {
		return err
	}
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.String() != host || !usableAPIAddress(ip) {
		return errors.New("invalid Kubernetes Service IP for the CNPG profile")
	}

	root, err := readProjected(cnpgProfileTrustDirectory + "/root.crt")
	if err != nil {
		return errors.New("missing OpenBao platform root for the CNPG profile")
	}
	issuer, err := readProjected(cnpgProfileTrustDirectory + "/issuer.crt")
	if err != nil {
		return errors.New("missing OpenBao PostgreSQL issuer for the CNPG profile")
	}
	anchor, err := readProjected(cnpgProfileTrustDirectory + "/anchor.crt")
	if err != nil {
		return errors.New("missing OpenBao PostgreSQL trust anchor for the CNPG profile")
	}
	authority, err := cnpgPublicAuthority(root, issuer, anchor, profile.app+"-postgres", time.Now())
	if err != nil {
		return err
	}

	api, err := openAPI(host)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	return api.publishCNPGProfile(ctx, profile, authority)
}

func cnpgPublicAuthority(rootPEM, issuerPEM, anchorPEM []byte, authority string, now time.Time) ([]byte, error) {
	root, err := kindRoot(string(rootPEM), now)
	if err != nil {
		return nil, err
	}
	issuer, err := kindIntermediate(root, string(issuerPEM), authority, now)
	if err != nil {
		return nil, err
	}
	anchor, err := kindDatabaseAnchor(issuer, string(anchorPEM), now)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: anchor.Raw}), nil
}

type cnpgPublicMetadata struct {
	configMetadata
	GenerateName string   `json:"generateName,omitempty"`
	Finalizers   []string `json:"finalizers,omitempty"`
}

type cnpgPublicSecret struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Metadata   cnpgPublicMetadata `json:"metadata"`
	Type       string             `json:"type"`
	Immutable  bool               `json:"immutable"`
	Data       projectedFiles     `json:"data"`
}

func (p cnpgPublicProfile) secret(name, secretType string, data projectedFiles, annotations map[string]string) cnpgPublicSecret {
	return cnpgPublicSecret{
		APIVersion: "v1",
		Kind:       "Secret",
		Metadata: cnpgPublicMetadata{configMetadata: configMetadata{
			Name:        name,
			Namespace:   p.namespace,
			Labels:      map[string]string{"app.kubernetes.io/managed-by": cnpgProfileManager},
			Annotations: annotations,
		}},
		Type:      secretType,
		Immutable: true,
		Data:      data,
	}
}

func (want cnpgPublicSecret) matches(got cnpgPublicSecret) bool {
	m := got.Metadata
	return got.APIVersion == want.APIVersion && got.Kind == want.Kind && got.Type == want.Type && got.Immutable &&
		m.Name == want.Metadata.Name && m.Namespace == want.Metadata.Namespace && m.UID != "" && m.ResourceVersion != "" &&
		m.GenerateName == "" && m.DeletionTimestamp == nil && len(m.OwnerReferences) == 0 && len(m.Finalizers) == 0 &&
		maps.Equal(m.Labels, want.Metadata.Labels) && maps.Equal(m.Annotations, want.Metadata.Annotations) &&
		maps.EqualFunc(got.Data, want.Data, bytes.Equal)
}

func (api *kubernetesAPI) publishCNPGProfile(ctx context.Context, profile cnpgPublicProfile, authority []byte) error {
	collection := "/api/v1/namespaces/" + profile.namespace + "/secrets"
	desired := [...]cnpgPublicSecret{
		profile.secret(profile.app+"-postgres-ca", "Opaque", projectedFiles{"ca.crt": authority}, nil),
		profile.secret(profile.app+"-cnpg-owner", "kubernetes.io/basic-auth",
			projectedFiles{"username": []byte(profile.owner), "password": {}},
			map[string]string{cnpgPasswordPassthrough: "enabled"}),
	}

	missing := make([]cnpgPublicSecret, 0, len(desired))
	for _, want := range desired {
		absent, err := api.checkCNPGPublicSecret(ctx, collection, want, "")
		if err != nil {
			return err
		}
		if absent {
			missing = append(missing, want)
		}
	}
	for _, want := range missing {
		payload, err := json.Marshal(want)
		if err != nil {
			return errors.New("could not encode the public CNPG profile")
		}
		var created cnpgPublicSecret
		writeErr := api.request(ctx, http.MethodPost, collection, payload, &created)
		created.Data.wipe()
		// A conflict or lost response can leave the intended object in storage.
		// Resolve that outcome through a fresh read, without repeating the write.
		absent, readErr := api.checkCNPGPublicSecret(ctx, collection, want, created.Metadata.UID)
		if readErr != nil || absent || (writeErr == nil && created.Metadata.UID == "") {
			return errors.Join(fmt.Errorf("could not confirm the public CNPG profile object %s", want.Metadata.Name), writeErr, readErr)
		}
	}
	return nil
}

func (api *kubernetesAPI) checkCNPGPublicSecret(ctx context.Context, collection string, want cnpgPublicSecret, uid string) (bool, error) {
	var saved cnpgPublicSecret
	err := api.get(ctx, collection+"/"+want.Metadata.Name, &saved)
	defer saved.Data.wipe()
	if errors.Is(err, errKubernetesNotFound) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("could not read the public CNPG profile object %s: %w", want.Metadata.Name, err)
	}
	if !want.matches(saved) || (uid != "" && saved.Metadata.UID != uid) {
		return false, fmt.Errorf("existing CNPG profile object %s differs from the verified public data", want.Metadata.Name)
	}
	return false, nil
}
