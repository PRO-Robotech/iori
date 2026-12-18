// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/netip"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/walauthority"
)

const (
	kindWALIntakeName     = "iori-wal-genesis-intake"
	maxKindWALIntakeBytes = 32 << 10
)

// KindWALIntake is the immutable, same-release data projected to CNPG.
type KindWALIntake struct {
	JSON             string
	AdmissionUID     string
	AdmissionVersion ResourceVersion
	Identity         string
}

type kindWALIntakeObject struct {
	metadata json.RawMessage
	object   genesisObject
	intake   KindWALIntake
	sealed   bool
}

// ReadKindWALIntake reads the sealed intake from the one installed data source.
// If build is supplied, it may fill the existing empty ConfigMap once, using its
// exact UID and resourceVersion. The ConfigMap carries data only.
func ReadKindWALIntake(ctx context.Context, cfg WALAdmissionConfig, templateIdentity string,
	build func(context.Context, ClosedWALBootstrap) (KindWALIntake, error),
) (KindWALIntake, error) {
	if ctx == nil || cfg.Namespace != "prt-iori" || cfg.Profile != walauthority.ProfileKindSingleNode ||
		!publishedGenesisIntake.MatchString(templateIdentity) {
		return KindWALIntake{}, ErrInvalidConfig
	}
	origin, client, err := newPinnedKubernetesClient(cfg.Origin, cfg.RootCAs, cfg.Credentials, cfg.Timeout)
	if err != nil {
		return KindWALIntake{}, err
	}
	defer client.CloseIdleConnections()
	if address, err := netip.ParseAddr(origin.Hostname()); err != nil || address.Zone() != "" || address.IsUnspecified() {
		return KindWALIntake{}, ErrInvalidConfig
	}

	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	credential, err := readCredential(ctx, cfg.Credentials)
	if err != nil {
		return KindWALIntake{}, err
	}
	origin.Path = "/api/v1/namespaces/" + cfg.Namespace + "/configmaps/" + kindWALIntakeName
	read := func() (kindWALIntakeObject, error) {
		raw, _, err := readKubernetesJSON(ctx, client, origin, credential, maxKindWALIntakeBytes)
		if err != nil {
			return kindWALIntakeObject{}, err
		}
		return readKindWALIntakeObject(raw, cfg.Namespace, templateIdentity)
	}
	current, err := read()
	if err != nil || current.sealed {
		return current.intake, err
	}
	if build == nil {
		return KindWALIntake{}, ErrUnavailable
	}

	closed, err := verifyInitialClosedWALAdmission(ctx, cfg, templateIdentity)
	if err != nil {
		return KindWALIntake{}, err
	}
	intake, err := build(ctx, closed)
	if err != nil {
		return KindWALIntake{}, err
	}
	if !intake.valid() || intake.AdmissionUID != closed.UID || intake.AdmissionVersion != closed.ResourceVersion {
		return KindWALIntake{}, ErrInvalidConfig
	}

	body, err := json.Marshal(struct {
		APIVersion string            `json:"apiVersion"`
		Kind       string            `json:"kind"`
		Metadata   json.RawMessage   `json:"metadata"`
		Immutable  bool              `json:"immutable"`
		Data       map[string]string `json:"data"`
	}{
		APIVersion: "v1", Kind: "ConfigMap", Metadata: current.metadata, Immutable: true,
		Data: map[string]string{"intake.json": intake.JSON, "admission-uid": intake.AdmissionUID,
			"admission-rv": string(intake.AdmissionVersion), "identity": intake.Identity},
	})
	if err != nil || len(body) > maxKindWALIntakeBytes {
		return KindWALIntake{}, ErrInvalidResponse
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, origin.String(), bytes.NewReader(body))
	if err != nil {
		return KindWALIntake{}, ErrInvalidConfig
	}
	req.GetBody = nil
	req.Header.Set("Authorization", "Bearer "+credential)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-cache, no-store")
	client.CloseIdleConnections()
	if ctx.Err() != nil {
		return KindWALIntake{}, unavailable(ctx)
	}
	// A response can be lost after the write commits. Confirm the durable
	// immutable result without resending the write.
	if response, err := client.Do(req); err == nil {
		response.Body.Close()
	}
	result, err := read()
	if err != nil {
		return KindWALIntake{}, err
	}
	if !result.sealed || result.object.uid != current.object.uid || result.object.version == current.object.version ||
		!maps.Equal(result.object.annotations, current.object.annotations) || !maps.Equal(result.object.labels, current.object.labels) ||
		result.intake.AdmissionUID != closed.UID || result.intake.AdmissionVersion != closed.ResourceVersion {
		return KindWALIntake{}, ErrUnavailable
	}
	return result.intake, nil
}

func (i KindWALIntake) valid() bool {
	return len(i.JSON) > 0 && len(i.JSON) <= 16<<10 && genesisUID(i.AdmissionUID) &&
		validVersion(i.AdmissionVersion) && publishedGenesisIntake.MatchString(i.Identity)
}

func readKindWALIntakeObject(raw []byte, namespace, templateIdentity string) (kindWALIntakeObject, error) {
	if _, err := jcs.Transform(raw); err != nil {
		return kindWALIntakeObject{}, ErrInvalidResponse
	}
	object, err := decodeGenesisObject(raw, "v1", "ConfigMap", namespace, kindWALIntakeName, false)
	if err != nil || object.deleting != nil || len(object.owners) != 0 ||
		!kindHelmGenesisObject(object.labels, object.annotations, namespace, templateIdentity) {
		return kindWALIntakeObject{}, ErrInvalidResponse
	}

	result := kindWALIntakeObject{object: object}
	var data, binaryData map[string]string
	if readObject(raw, map[string]any{"metadata": &result.metadata, "immutable": &result.sealed,
		"data": &data, "binaryData": &binaryData}) != nil || len(binaryData) != 0 {
		return kindWALIntakeObject{}, ErrInvalidResponse
	}
	if !result.sealed && len(data) == 0 {
		return result, nil
	}
	result.intake = KindWALIntake{JSON: data["intake.json"], AdmissionUID: data["admission-uid"],
		AdmissionVersion: ResourceVersion(data["admission-rv"]), Identity: data["identity"]}
	if !result.sealed || len(data) != 4 || !result.intake.valid() {
		return kindWALIntakeObject{}, ErrInvalidResponse
	}
	return result, nil
}

func kindHelmGenesisObject(labels, annotations map[string]string, namespace, identity string) bool {
	return labels["app.kubernetes.io/managed-by"] == "Helm" &&
		annotations["meta.helm.sh/release-name"] == "iori" &&
		annotations["meta.helm.sh/release-namespace"] == namespace &&
		annotations[genesisIntakeAnnotation] == identity
}
