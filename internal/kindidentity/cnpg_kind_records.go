// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

const (
	CNPGKindAuditEpochMap = "iori-cnpg-native-audit-epoch"
	CNPGKindPublicMap     = "iori-cnpg-qualification-public"
)

// CNPGKindRecords uses the already verified, direct Kind API route. Limit
// every access to a chart-owned reservation and reload the projected token
// even for readback after an ambiguous PATCH response.
type CNPGKindRecords struct {
	Origin string
	Client *http.Client
	Token  func(context.Context) (string, error)
}

func (r CNPGKindRecords) api(ctx context.Context) (*kubernetesAPI, error) {
	origin, err := url.Parse(r.Origin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.Port() == "" ||
		r.Origin != "https://"+origin.Host || r.Client == nil || r.Client.Transport == nil || r.Token == nil {
		return nil, errors.New("invalid pinned Kind CNPG enrollment client")
	}
	client := *r.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &kubernetesAPI{origin: *origin, client: &client, projectedToken: func() (string, error) { return r.Token(ctx) }}, nil
}

// OpenBao returns only preinstalled public verification material. The native
// controller never needs a Vault bearer or an OpenBao signing key.
func (r CNPGKindRecords) OpenBao(ctx context.Context) (approval, operator, server string, err error) {
	api, err := r.api(ctx)
	if err != nil {
		return "", "", "", err
	}
	values, err := api.readPublicTrust(ctx, databaseV2PublicMap)
	if err != nil || !values.Immutable {
		return "", "", "", errors.New("missing sealed database approval key")
	}
	pins, err := api.readPublicTrust(ctx, databaseV2EndpointMap)
	if err != nil || !pins.Immutable {
		return "", "", "", errors.New("missing sealed database platform server identity")
	}
	approval, operator, server = values.Data["approval.ed25519"], pins.Data["cnpg-operator-fence.ed25519"], pins.Data["openbao-platform-database-server.spki.sha256"]
	if !validCNPGPublicKey(approval) || !validCNPGPublicKey(operator) || approval == operator || !validSPKIHash(server) {
		return "", "", "", errors.New("invalid independent database platform verification keys")
	}
	return approval, operator, server, nil
}

func validCNPGPublicKey(value string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == value && value != strings.Repeat("A", 43)
}

func (r CNPGKindRecords) Epoch(ctx context.Context) (string, string, error) {
	api, err := r.api(ctx)
	if err != nil {
		return "", "", err
	}
	record, err := api.readPublicTrust(ctx, CNPGKindAuditEpochMap)
	if err != nil {
		return "", "", err
	}
	if !record.Immutable && len(record.Data) == 0 {
		return "", "", nil
	}
	body, source := record.Data["authority.json"], record.Data["source.sha256"]
	if !record.Immutable || len(record.Data) != 2 || !json.Valid([]byte(body)) || !validSPKIHash(source) {
		return "", "", errors.New("invalid CNPG audit initialization record")
	}
	return body, source, nil
}

func (r CNPGKindRecords) Seal(ctx context.Context, epoch, source string, pins map[string]string) error {
	api, err := r.api(ctx)
	if err != nil {
		return err
	}
	if !json.Valid([]byte(epoch)) || len(epoch) > 8192 || !validSPKIHash(source) || len(pins) != 7 {
		return errors.New("invalid CNPG public enrollment")
	}
	seen := map[string]bool{}
	for _, key := range []string{"approval.ed25519", "audit.ed25519", "lease.ed25519", "capture.ed25519",
		"reader-server.spki.sha256", "wal-client.spki.sha256", "target-client.spki.sha256"} {
		value := pins[key]
		if seen[value] || (strings.HasSuffix(key, ".ed25519") && !validCNPGPublicKey(value)) ||
			(strings.HasSuffix(key, ".sha256") && !validSPKIHash(value)) {
			return errors.New("invalid or shared CNPG verification identity")
		}
		seen[value] = true
	}
	if err := api.sealPublicTrust(ctx, CNPGKindAuditEpochMap, map[string]string{"authority.json": epoch, "source.sha256": source}, nil); err != nil {
		return err
	}
	return api.sealPublicTrust(ctx, CNPGKindPublicMap, pins, nil)
}
