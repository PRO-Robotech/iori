// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type kanameDatabasePin struct {
	ClusterUID       string `json:"clusterUID"`
	SystemIdentifier string `json:"systemIdentifier"`
	DatabaseOID      string `json:"databaseOID"`
}

type kanameModelState struct {
	Phase    string            `json:"phase"`
	Database kanameDatabasePin `json:"database"`
}

type kanameModelRevision struct {
	Revision         int64  `json:"revision"`
	Digest           string `json:"digest"`
	CatalogID        string `json:"catalogId"`
	ProjectorVersion string `json:"projectorVersion,omitempty"`
}

type kanameModelReceipt struct {
	Profile        string              `json:"profile"`
	Database       kanameDatabasePin   `json:"database"`
	MigrationHead  int64               `json:"migrationHead"`
	Delivery       kanameModelDelivery `json:"delivery"`
	DeliveryDigest string              `json:"deliveryDigest"`
	Origin         kanameModelRevision `json:"origin"`
	Active         kanameModelRevision `json:"active"`
}

func (r kanameModelRevision) valid() bool {
	hash, ok := strings.CutPrefix(r.Digest, "sha256:")
	return ok && kanameModelHash.MatchString(hash) && kanameModelHash.MatchString(r.CatalogID)
}

func (r *kanameModelReceipt) load(raw []byte, pin kanameDatabasePin, delivery kanameModelDelivery) bool {
	return len(raw) > 0 && len(raw) <= 4096 && exactKanameModelJSON(raw, r) &&
		r.Profile == kanameModelProfile && r.Database == pin && r.MigrationHead == kanameModelHead && r.Delivery == delivery &&
		r.DeliveryDigest == "sha256:"+digest([]byte(kanameModelJSON(delivery))) &&
		r.Origin.Revision == 1 && r.Origin.ProjectorVersion == "" && r.Origin.valid() && r.Active.valid() &&
		r.Active.ProjectorVersion == "granteffect/v2" && (r.Active.Revision > 1 ||
		r.Active.Revision == 1 && r.Origin.Digest == r.Active.Digest && r.Origin.CatalogID == r.Active.CatalogID)
}

var errKanameModelPending = errors.New("waiting for Kaname to publish the initial FULL model")

// ReconcileKanameModel owns the two reserved public ConfigMaps. It never
// migrates SQL or writes to Kaname. The migrator only reads the projections.
func ReconcileKanameModel(ctx context.Context, origin string) error {
	api, err := openPlatformAPIOrigin(origin)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	active, err := api.consumerCANamespaceActive(ctx, Namespace)
	if err != nil || !active {
		return err
	}
	return api.reconcileKanameModel(ctx, readKanameModelDatabase)
}

func (api *kubernetesAPI) reconcileKanameModel(ctx context.Context, observe func(context.Context) (kanameDatabaseView, error)) error {
	selected, err := api.kanameModelInputs(ctx)
	if err != nil {
		return err
	}
	database, err := api.kanameModelMap(ctx, kanameModelDB, selected.Fingerprint)
	if err != nil {
		return err
	}
	record, err := api.kanameModelMap(ctx, kanameModelRecord, selected.Fingerprint)
	if err != nil {
		return err
	}
	view, err := observe(ctx)
	if err != nil {
		return err
	}
	oid, err := strconv.ParseUint(view.DatabaseOID, 10, 32)
	if err != nil || oid == 0 || strconv.FormatUint(oid, 10) != view.DatabaseOID || view.SystemIdentifier != selected.SystemIdentifier {
		return errors.New("Kaname database identity differs from the CNPG primary")
	}
	pin := kanameDatabasePin{selected.ClusterUID, selected.SystemIdentifier, view.DatabaseOID}
	expectedDB := map[string]string{"database.json": kanameModelJSON(pin)}
	initial := map[string]string{"state.json": kanameModelJSON(kanameModelState{"initial", pin})}
	sealed := kanameModelJSON(kanameModelState{"sealed", pin})
	if database.Immutable && !maps.Equal(database.Data, expectedDB) {
		return errors.New("Kaname PostgreSQL differs from its sealed installation identity")
	}
	empty := len(record.Data) == 0 && !record.Immutable
	if !database.Immutable && (len(database.Data) != 0 || !empty) || empty && len(view.Receipt) != 0 {
		return errors.New("refusing to recreate a Kaname installation from incomplete external evidence")
	}
	var current kanameModelReceipt
	if len(view.Receipt) > 0 && !current.load(view.Receipt, pin, selected.Delivery) {
		return errors.New("Kaname PostgreSQL model receipt does not match its installation")
	}
	if record.Immutable {
		var saved kanameModelReceipt
		if len(record.Data) != 2 || record.Data["state.json"] != sealed ||
			!saved.load([]byte(record.Data["receipt.json"]), pin, selected.Delivery) ||
			saved.Origin != current.Origin || current.Active.Revision < saved.Active.Revision ||
			current.Active.Revision == saved.Active.Revision && current.Active != saved.Active {
			return errors.New("Kaname PostgreSQL model no longer confirms the sealed external receipt")
		}
		return api.confirmKanameModel(ctx, selected, database, record)
	}
	if !empty && !maps.Equal(record.Data, initial) {
		return errors.New("unexpected mutable Kaname publication record")
	}
	// A historical sealed receipt remains valid after initial federation
	// enrollment expires. A new installation must prove today's live issuer.
	if empty {
		if err := api.confirmInitialKanameFederation(ctx, selected); err != nil {
			return err
		}
	}
	if err := api.confirmKanameModel(ctx, selected, database, record); err != nil {
		return err
	}
	if !database.Immutable {
		database, err = api.setKanameModelMap(ctx, database, expectedDB, true)
		if err != nil {
			return err
		}
		if err := api.confirmKanameModel(ctx, selected, database, record); err != nil {
			return err
		}
	}
	if empty {
		if _, err := api.setKanameModelMap(ctx, record, initial, false); err != nil {
			return err
		}
		return errKanameModelPending
	}
	if len(view.Receipt) == 0 {
		return errKanameModelPending
	}
	data := map[string]string{"state.json": sealed, "receipt.json": kanameModelJSON(current)}
	record, err = api.setKanameModelMap(ctx, record, data, true)
	if err != nil {
		return err
	}
	return api.confirmKanameModel(ctx, selected, database, record)
}

func (api *kubernetesAPI) confirmInitialKanameFederation(ctx context.Context, selected kanameModelSelection) error {
	cfg, _, err := api.federationSelection(ctx, api.origin.Host)
	if err != nil {
		return err
	}
	identity, err := api.observeIdentity(ctx, cfg)
	if err != nil {
		return err
	}
	current, err := api.readDestination(ctx)
	if err != nil || !current.Immutable || current.Metadata.UID != selected.FederationUID ||
		current.Data[intentDigest] != selected.Delivery.FederationSHA256 ||
		current.Data[aclIntentDigest] != selected.Delivery.ACLFederationSHA256 || !identity.matches(current.Data, cfg, time.Now()) {
		return errors.New("Kaname installation requires the sealed current Kubernetes federation")
	}
	return nil
}

func (api *kubernetesAPI) confirmKanameModel(ctx context.Context, selected kanameModelSelection, database, record publishedConfigMap) error {
	confirmed, err := api.kanameModelInputs(ctx)
	if err != nil || confirmed != selected {
		return errors.New("Kaname model inputs or primary changed during reconciliation")
	}
	for _, saved := range []publishedConfigMap{database, record} {
		cm, err := api.kanameModelMap(ctx, saved.Metadata.Name, selected.Fingerprint)
		if err != nil || cm.Metadata.UID != saved.Metadata.UID || cm.Metadata.ResourceVersion != saved.Metadata.ResourceVersion ||
			cm.Immutable != saved.Immutable || !maps.Equal(cm.Data, saved.Data) {
			return errors.New("Kaname model publication changed during reconciliation")
		}
	}
	return nil
}

func (api *kubernetesAPI) setKanameModelMap(ctx context.Context, old publishedConfigMap, data map[string]string, seal bool) (publishedConfigMap, error) {
	meta := old.Metadata
	payload, err := json.Marshal(struct {
		Metadata  map[string]string `json:"metadata"`
		Data      map[string]string `json:"data"`
		Immutable bool              `json:"immutable"`
	}{map[string]string{"uid": meta.UID, "resourceVersion": meta.ResourceVersion}, data, seal})
	if err != nil || old.Immutable || (meta.Name != kanameModelDB && meta.Name != kanameModelRecord) {
		return publishedConfigMap{}, errors.New("invalid Kaname model transition")
	}
	writeErr := api.request(ctx, http.MethodPatch, kanameConfigPath+meta.Name, payload, nil)
	got, readErr := api.kanameModelMap(ctx, meta.Name, meta.Annotations[kanameFingerprintAnnotation])
	if readErr != nil || got.Metadata.UID != meta.UID || got.Metadata.ResourceVersion == meta.ResourceVersion ||
		got.Immutable != seal || !maps.Equal(got.Data, data) {
		return publishedConfigMap{}, errors.Join(errors.New("could not confirm the Kaname model transition"), writeErr, readErr)
	}
	return got, nil
}
