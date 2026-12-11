// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"slices"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
)

var (
	sha256Pattern      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	dnsLabel           = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	runMarkerPattern   = regexp.MustCompile(`^run-[0-9a-f]{64}$`)
	fenceMarkerPattern = regexp.MustCompile(`^fence-[0-9a-f]{64}$`)
)

type addressWire struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
}

type scopeWire struct {
	InstallationID string      `json:"installationId"`
	OwnerID        string      `json:"ownerId"`
	TargetID       string      `json:"targetId"`
	Address        addressWire `json:"address"`
}

type keyWire struct {
	InstallationID string      `json:"installationId"`
	Address        addressWire `json:"address"`
	ComponentID    string      `json:"componentId"`
	RunKey         string      `json:"runKey"`
}

type pairWire struct {
	Generation    int64  `json:"generation,string"`
	Revision      int64  `json:"revision,string"`
	TargetsDigest string `json:"targetsDigest"`
}

type gateWire struct {
	Scope        scopeWire `json:"scope"`
	Pair         pairWire  `json:"pair"`
	ControllerID string    `json:"controllerId"`
	Open         bool      `json:"open"`
}

type slotWire struct {
	ClusterID    string `json:"clusterId"`
	Namespace    string `json:"namespace"`
	NamespaceUID string `json:"namespaceUid"`
	Name         string `json:"name"`
}

type ticketWire struct {
	Key              keyWire   `json:"key"`
	Scope            scopeWire `json:"scope"`
	Pair             pairWire  `json:"pair"`
	ControllerID     string    `json:"controllerId"`
	DefinitionDigest string    `json:"definitionDigest"`
	ChangeDigest     string    `json:"changeDigest"`
	ImageDigest      string    `json:"imageDigest"`
	Slot             slotWire  `json:"slot"`
	RunMarker        string    `json:"runMarker"`
	FenceMarker      string    `json:"fenceMarker"`
}

func wireScope(s jobledger.Scope) scopeWire {
	return scopeWire{InstallationID: s.InstallationID, OwnerID: s.OwnerID, TargetID: s.TargetID, Address: addressWire(s.Address)}
}

func wireKey(k jobledger.Key) keyWire {
	return keyWire{InstallationID: k.InstallationID, ComponentID: k.ComponentID, RunKey: k.RunKey, Address: addressWire(k.Address)}
}

func wireGate(g jobledger.Gate) gateWire {
	return gateWire{Scope: wireScope(g.Scope), Pair: pairWire(g.Pair), ControllerID: g.ControllerID, Open: g.Open}
}

func wireTicket(t jobledger.Ticket) ticketWire {
	return ticketWire{
		Key: wireKey(t.Key), Scope: wireScope(t.Scope), Pair: pairWire(t.Pair), ControllerID: t.ControllerID,
		DefinitionDigest: t.DefinitionDigest, ChangeDigest: t.ChangeDigest, ImageDigest: t.ImageDigest,
		Slot: slotWire(t.Slot), RunMarker: t.RunMarker, FenceMarker: t.FenceMarker,
	}
}

func validRunIdentity(gate jobledger.Gate, key jobledger.Key, definition string) bool {
	scope, address := gate.Scope, key.Address
	return gate.Open && key.InstallationID == scope.InstallationID && address == scope.Address &&
		jwsv1.ValidID(scope.InstallationID) && jwsv1.ValidID(scope.OwnerID) && jwsv1.ValidID(scope.TargetID) &&
		validAddress(address) && dnsLabel.MatchString(key.ComponentID) && jwsv1.ValidID(key.RunKey) &&
		jwsv1.ValidID(gate.ControllerID) && gate.Pair.Generation > 0 && gate.Pair.Revision > 0 &&
		sha256Pattern.MatchString(gate.Pair.TargetsDigest) && sha256Pattern.MatchString(definition)
}

func validAddress(a store.Address) bool {
	return dnsLabel.MatchString(a.AccountID) && jwsv1.ValidID(a.ProjectID) &&
		jwsv1.ValidID(a.ApplicationID) && jwsv1.ValidID(a.EnvironmentID)
}

func validSlot(slot jobledger.Slot, key jobledger.Key) bool {
	return jwsv1.ValidID(slot.ClusterID) && jwsv1.ValidID(slot.NamespaceUID) &&
		slot.Namespace == key.Address.AccountID && (slot.Name == "" || slot.Name == jobledger.JobName(key))
}

func validTicket(ticket jobledger.Ticket) bool {
	gate := jobledger.Gate{Scope: ticket.Scope, Pair: ticket.Pair, ControllerID: ticket.ControllerID, Open: true}
	return validRunIdentity(gate, ticket.Key, ticket.DefinitionDigest) && validSlot(ticket.Slot, ticket.Key) &&
		ticket.Slot.Name != "" && sha256Pattern.MatchString(ticket.ChangeDigest) && sha256Pattern.MatchString(ticket.ImageDigest) &&
		runMarkerPattern.MatchString(ticket.RunMarker) && fenceMarkerPattern.MatchString(ticket.FenceMarker)
}

// decodeObject requires each declared field exactly once, rejects null, and
// accepts only the declared case-sensitive spellings.
func decodeObject(raw []byte, target any, keys ...string) bool {
	reader := json.NewDecoder(bytes.NewReader(raw))
	if token, err := reader.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool, len(keys))
	for reader.More() {
		token, err := reader.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] || !slices.Contains(keys, key) {
			return false
		}
		seen[key] = true
		var value json.RawMessage
		if err := reader.Decode(&value); err != nil || bytes.Equal(value, []byte("null")) {
			return false
		}
	}
	if token, err := reader.Token(); err != nil || token != json.Delim('}') || len(seen) != len(keys) {
		return false
	}
	_, err := reader.Token()
	return err == io.EOF && json.Unmarshal(raw, target) == nil
}
