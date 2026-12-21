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
	Schema       int                          `json:"schema"`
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

func (r managedHTTPSReceipt) valid() bool {
	if r.Schema != 1 || !validWorkloadMarker(r.Binding, "sha256:") || !r.Version.valid() ||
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
}

func OpenManagedHTTPSReceipts(directory string) (*ManagedHTTPSReceipts, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || directory == "/" {
		return nil, ErrInvalidConfig
	}
	dir, err := trustedfile.OpenDirectory(directory)
	if err != nil {
		return nil, ErrManagedHTTPSReceipt
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil || info.Mode().Perm() != 0700 || dir.Sync() != nil {
		return nil, ErrManagedHTTPSReceipt
	}
	return &ManagedHTTPSReceipts{directory: directory}, nil
}

func (j *ManagedHTTPSReceipts) lock(key string) (func(), error) {
	if j == nil || !nameform.OK(key) {
		return nil, ErrInvalidConfig
	}
	release, err := lockManagedHTTPSReceipt(j.directory, "."+key+".lock")
	if err != nil {
		return nil, ErrManagedHTTPSReceipt
	}
	return release, nil
}

func (j *ManagedHTTPSReceipts) path(key string) string {
	return filepath.Join(j.directory, key+".https.json")
}

// load and save are called under lock. Acquire synchronizes the directory
// before a retry reads a state left visible by an ambiguous sync.
func (j *ManagedHTTPSReceipts) load(key string) (*managedHTTPSReceipt, error) {
	path := j.path(key)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, ErrManagedHTTPSReceipt
	}
	raw, err := trustedfile.Read(path, maxManagedHTTPSReceipt, true)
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
	if receipt == nil || !receipt.valid() {
		return ErrManagedHTTPSReceipt
	}
	raw, err := json.Marshal(receipt)
	if err != nil || len(raw) > maxManagedHTTPSReceipt || trustedfile.WritePrivate(j.path(key), raw) != nil {
		return ErrManagedHTTPSReceipt
	}
	return nil
}
