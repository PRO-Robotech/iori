// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"errors"
	"maps"
	"time"
)

type cnpgPublicProfile struct {
	app string
}

func cnpgProfileForNamespace(namespace string) (cnpgPublicProfile, error) {
	switch namespace {
	case "prt-iori":
		return cnpgPublicProfile{app: "iori"}, nil
	case "prt-kaname":
		return cnpgPublicProfile{app: "kaname"}, nil
	default:
		return cnpgPublicProfile{}, errors.New("unsupported CNPG profile namespace")
	}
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
	canonical := trustManagerPEM(anchor)
	if !bytes.Equal(anchorPEM, canonical) {
		return nil, errors.New("noncanonical PostgreSQL CA in trust catalogue")
	}
	return canonical, nil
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

func (want cnpgPublicSecret) matches(got cnpgPublicSecret) bool {
	m := got.Metadata
	return got.APIVersion == want.APIVersion && got.Kind == want.Kind && got.Type == want.Type && got.Immutable &&
		m.Name == want.Metadata.Name && m.Namespace == want.Metadata.Namespace && m.UID != "" && m.ResourceVersion != "" &&
		m.GenerateName == "" && m.DeletionTimestamp == nil && len(m.OwnerReferences) == 0 && len(m.Finalizers) == 0 &&
		maps.Equal(m.Labels, want.Metadata.Labels) && maps.Equal(m.Annotations, want.Metadata.Annotations) &&
		maps.EqualFunc(got.Data, want.Data, bytes.Equal)
}
