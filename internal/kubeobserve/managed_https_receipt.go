// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const maxManagedHTTPSReceipt = 128 << 10

var ErrManagedHTTPSReceipt = fmt.Errorf("%w: managed HTTPS receipt unavailable", ErrUnavailable)

// ManagedHTTPSRevision identifies the exact authorized assignment and spec.
type ManagedHTTPSRevision struct {
	Generation, Revision int64
	TargetsDigest        string
}

func (r ManagedHTTPSRevision) valid() bool {
	return r.Generation > 0 && r.Revision > 0 && validWorkloadMarker(r.TargetsDigest, "sha256:")
}

func (r ManagedHTTPSRevision) advances(previous ManagedHTTPSRevision) bool {
	return (r.Generation > previous.Generation && r.Revision >= previous.Revision) ||
		(r.Generation == previous.Generation && r.Revision > previous.Revision && r.TargetsDigest == previous.TargetsDigest)
}

type managedHTTPSReceipt struct {
	Schema int `json:"schema"`
	// Resolve renewals from the protected route receipt, never from a
	// namespace, owner label or project supplied by the requester.
	Address      RouteReferenceAddress        `json:"address,omitzero"`
	Binding      string                       `json:"binding"`
	Version      ManagedHTTPSRevision         `json:"version"`
	ManifestHash string                       `json:"manifestHash"`
	IssuerUID    string                       `json:"issuerUid"`
	Retiring     bool                         `json:"retiring,omitempty"`
	Retired      bool                         `json:"retired,omitempty"`
	Resources    map[string]managedHTTPSClaim `json:"resources"`
}

type managedHTTPSClaim struct {
	UID               string               `json:"uid,omitempty"`
	AuditID           string               `json:"auditId,omitempty"`
	HTTPRouteCreateID string               `json:"httpRouteCreateId,omitempty"`
	CreateVersion     ManagedHTTPSRevision `json:"createVersion,omitzero"`
	CreateBefore      time.Time            `json:"createBefore,omitzero"`
	Auditless         bool                 `json:"auditless,omitempty"`
	Applied           json.RawMessage      `json:"applied,omitempty"`
	Pending           json.RawMessage      `json:"pendingCreate,omitempty"`
	UpdateVersion     ResourceVersion      `json:"updateVersion,omitempty"`
	Updates           []json.RawMessage    `json:"updates,omitempty"`
}

// A schema 1 receipt can only be upgraded under an independent assignment.
// Its binding already commits to the canonical route name, deployment and SA.
// Never recover an address from a CertificateRequest.
func (r managedHTTPSReceipt) matchesRoute(address RouteReferenceAddress, binding string) bool {
	return r.Binding == binding && (r.Schema == 1 || r.Address == address)
}

func (r managedHTTPSReceipt) valid() bool {
	switch r.Schema {
	case 1:
		if r.Address != (RouteReferenceAddress{}) {
			return false
		}
	case 2:
		if !nameform.OK(r.Address.AccountID) || !jwsv1.ValidID(r.Address.ProjectID) ||
			!jwsv1.ValidApplicationID(r.Address.ApplicationID) || !jwsv1.ValidEnvironmentID(r.Address.EnvironmentID) {
			return false
		}
	default:
		return false
	}
	if !validWorkloadMarker(r.Binding, "sha256:") || !r.Version.valid() ||
		!validWorkloadMarker(r.ManifestHash, "sha256:") || !routeReferenceUID(r.IssuerUID) ||
		r.Resources == nil || (r.Retired && (!r.Retiring || len(r.Resources) != 0)) {
		return false
	}
	validKinds := (ManagedHTTPSUIDs{}).byKind()
	for kind, claim := range r.Resources {
		if _, known := validKinds[kind]; !known || kind == "Issuer" || !claim.valid(kind) {
			return false
		}
	}
	return true
}

func (c managedHTTPSClaim) valid(kind string) bool {
	if c.UID == "" {
		return jwsv1.ValidJTI(c.AuditID) && c.CreateVersion.valid() && c.CreateBefore.Unix() > 0 && managedHTTPSReceiptSpec(c.Pending) &&
			c.HTTPRouteCreateID == "" && len(c.Applied) == 0 && c.UpdateVersion == "" && len(c.Updates) == 0
	}
	if (kind == "HTTPRoute" && !jwsv1.ValidJTI(c.HTTPRouteCreateID)) || (kind != "HTTPRoute" && c.HTTPRouteCreateID != "") {
		return false
	}
	if !routeReferenceUID(c.UID) || c.AuditID != "" || c.CreateVersion != (ManagedHTTPSRevision{}) || !c.CreateBefore.IsZero() || c.Auditless ||
		!managedHTTPSReceiptSpec(c.Applied) || len(c.Pending) != 0 || len(c.Updates) > 8 ||
		(len(c.Updates) == 0 && c.UpdateVersion != "") || (len(c.Updates) != 0 && !validVersion(c.UpdateVersion)) {
		return false
	}
	for _, update := range c.Updates {
		if !managedHTTPSReceiptSpec(update) {
			return false
		}
	}
	return true
}

func managedHTTPSReceiptSpec(raw json.RawMessage) bool {
	return len(raw) > 0 && len(raw) <= maxRouteReferenceBytes && raw[0] == '{' && json.Valid(raw)
}

// ManagedHTTPSReceipts holds durable per-route state in the controller's
// private journal volume. Every process for this installation uses the same
// directory. The filesystem must support advisory locks and durable renames.
type ManagedHTTPSReceipts struct {
	directory string
	open      func(string) (*os.File, error)
}

func OpenManagedHTTPSReceipts(directory string) (*ManagedHTTPSReceipts, error) {
	return OpenManagedHTTPSReceiptsAt(directory, trustedfile.OpenDirectory)
}

// OpenManagedHTTPSReceiptsAt uses the installed controller's journal opener.
// It must return a fresh descriptor for the enrolled directory or fail closed.
// Open it again for every operation so a lost journal lock stops both reads
// and writes. Never fall back to resolving a pathname across the volume root.
func OpenManagedHTTPSReceiptsAt(directory string, open func(string) (*os.File, error)) (*ManagedHTTPSReceipts, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || directory == "/" || open == nil {
		return nil, ErrInvalidConfig
	}
	j := &ManagedHTTPSReceipts{directory: directory, open: open}
	dir, err := j.openDirectory()
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return nil, ErrManagedHTTPSReceipt
	}
	return j, nil
}

func (j *ManagedHTTPSReceipts) openDirectory() (*os.File, error) {
	if j == nil || j.open == nil {
		return nil, ErrManagedHTTPSReceipt
	}
	dir, err := trustedfile.OpenPrivateDirectory(j.directory, j.open)
	if err != nil {
		return nil, ErrManagedHTTPSReceipt
	}
	return dir, nil
}

func (j *ManagedHTTPSReceipts) lock(key string) (func(), error) {
	return j.lockRoute(key, true)
}

func (j *ManagedHTTPSReceipts) lockRoute(key string, create bool) (func(), error) {
	if j == nil || !nameform.OK(key) {
		return nil, ErrInvalidConfig
	}
	dir, err := j.openDirectory()
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	release, err := lockManagedHTTPSReceipt(dir, "."+key+".lock", create)
	if err != nil {
		return nil, ErrManagedHTTPSReceipt
	}
	return release, nil
}

// load and save are called under lock. Acquire synchronizes the directory
// before a retry reads a state left visible after an ambiguous sync.
func (j *ManagedHTTPSReceipts) load(key string) (*managedHTTPSReceipt, error) {
	dir, err := j.openDirectory()
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	raw, err := trustedfile.ReadPrivateAt(dir, key+".https.json", maxManagedHTTPSReceipt)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrManagedHTTPSReceipt
	}
	var receipt managedHTTPSReceipt
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&receipt) != nil || dec.Decode(new(any)) != io.EOF || !receipt.valid() {
		return nil, ErrManagedHTTPSReceipt
	}
	// Only journal-owned serializations are accepted. This also rejects
	// duplicate object members and noncanonical alternative encodings.
	encoded, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(raw, encoded) {
		return nil, ErrManagedHTTPSReceipt
	}
	return &receipt, nil
}

func (j *ManagedHTTPSReceipts) save(key string, receipt *managedHTTPSReceipt) error {
	if receipt == nil || receipt.Schema != 2 || !receipt.valid() {
		return ErrManagedHTTPSReceipt
	}
	dir, err := j.openDirectory()
	if err != nil {
		return err
	}
	defer dir.Close()
	raw, err := json.Marshal(receipt)
	if err != nil || len(raw) > maxManagedHTTPSReceipt || trustedfile.WritePrivateAt(dir, key+".https.json", raw) != nil {
		return ErrManagedHTTPSReceipt
	}
	return nil
}
