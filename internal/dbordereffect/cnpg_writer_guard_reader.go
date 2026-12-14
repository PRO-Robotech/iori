// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const cnpgWriterGuardVWCPath = "/apis/" + cnpgVWCVersion + "/validatingwebhookconfigurations"

// CNPGWriterGuardVWCReaderConfig installs a separate short-lived identity with
// list permission on ValidatingWebhookConfiguration and one direct API-server
// route. Trust both the dedicated server CA and enrolled serving key.
type CNPGWriterGuardVWCReaderConfig struct {
	Query       CNPGWriterGuardVWCQuery
	CAFile      string
	Timeout     time.Duration
	Credentials func(context.Context, CNPGWriterGuardAPIServer) (string, error)
}

// NewCNPGWriterGuardVWCReader returns a bounded, authenticated, most-recent
// reader of the complete VWC inventory. The signer must exclude name conflicts
// in any admission configurations sourced outside the Kubernetes API.
func NewCNPGWriterGuardVWCReader(cfg CNPGWriterGuardVWCReaderConfig) (ReadCNPGWriterGuardVWC, error) {
	if !cfg.Query.APIServer.valid() || !objectName(cfg.Query.Name) || !validCNPGWriterGuardWebhookName(cfg.Query.WebhookName) ||
		cfg.CAFile == "" || cfg.Timeout <= 0 || cfg.Timeout > cnpgWriterGuardMaxExchange || cfg.Credentials == nil {
		return nil, dborderowner.ErrInvalid
	}
	client, err := cnpgWriterGuardClient(cfg.Query.APIServer, cfg.CAFile)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, query CNPGWriterGuardVWCQuery) (CNPGWriterGuardVWCRead, error) {
		if ctx == nil || ctx.Err() != nil || query != cfg.Query {
			return CNPGWriterGuardVWCRead{}, dborderowner.ErrUnavailable
		}
		ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
		defer cancel()
		token, err := cfg.Credentials(ctx, query.APIServer)
		if err != nil || ctx.Err() != nil || len(token) > maxCNPGWriterBearerBytes || !cnpgWriterBearer.MatchString(token) {
			return CNPGWriterGuardVWCRead{}, dborderowner.ErrUnavailable
		}
		return readCNPGWriterGuardInventory(ctx, client, query, token)
	}, nil
}

func cnpgWriterGuardClient(server CNPGWriterGuardAPIServer, caFile string) (*http.Client, error) {
	transport, err := ioriclient.NewSingleExchangeTransport(caFile)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	transport.TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 ||
			sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != server.SPKISHA256 {
			return dborderowner.ErrUnavailable
		}
		return nil
	}
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func readCNPGWriterGuardInventory(ctx context.Context, client *http.Client, query CNPGWriterGuardVWCQuery,
	token string,
) (CNPGWriterGuardVWCRead, error) {
	var result CNPGWriterGuardVWCRead
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, query.APIServer.Origin+cnpgWriterGuardVWCPath, nil)
	if err != nil {
		return result, dborderowner.ErrInvalid
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Cache-Control", "no-store")
	response, err := client.Do(request)
	if err != nil {
		return result, dborderowner.ErrUnavailable
	}
	defer response.Body.Close()
	media, params, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	charset, hasCharset := params["charset"]
	if response.StatusCode != http.StatusOK || err != nil || media != "application/json" ||
		len(response.Header.Values("Content-Type")) != 1 || (hasCharset && !strings.EqualFold(charset, "utf-8")) ||
		len(response.Header.Values("Content-Encoding")) != 0 || response.ContentLength > maxReviewSize {
		return result, dborderowner.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxReviewSize+1))
	if err != nil || len(raw) > maxReviewSize || ctx.Err() != nil {
		return result, dborderowner.ErrUnavailable
	}
	result.MeasuredAt = time.Now()
	object, err := cnpgWriterGuardInventoryObject(query, jsonObject(raw))
	if err != nil || ctx.Err() != nil {
		return CNPGWriterGuardVWCRead{}, dborderowner.ErrUnavailable
	}
	result.APIServer, result.Object, result.UniqueWebhookName = query.APIServer, object, true
	return result, nil
}

func cnpgWriterGuardInventoryObject(query CNPGWriterGuardVWCQuery, list map[string]any) ([]byte, error) {
	meta, _ := list["metadata"].(map[string]any)
	revision, _ := meta["resourceVersion"].(string)
	items, ok := list["items"].([]any)
	if list["apiVersion"] != cnpgVWCVersion || list["kind"] != "ValidatingWebhookConfigurationList" || !jwsv1.ValidID(revision) ||
		!emptyString(meta["continue"]) || (meta["remainingItemCount"] != nil && meta["remainingItemCount"] != json.Number("0")) || !ok {
		return nil, dborderowner.ErrDenied
	}
	var selected map[string]any
	occurrences := 0
	destinations := make(map[cnpgWriterGuardDestination]int)
	var selectedDestination cnpgWriterGuardDestination
	for _, item := range items {
		object, _ := item.(map[string]any)
		meta, _ := object["metadata"].(map[string]any)
		name, _ := meta["name"].(string)
		hooks, ok := object["webhooks"].([]any)
		if !objectName(name) || !ok || (object["apiVersion"] != nil && object["apiVersion"] != cnpgVWCVersion) ||
			(object["kind"] != nil && object["kind"] != "ValidatingWebhookConfiguration") {
			return nil, dborderowner.ErrDenied
		}
		if name == query.Name {
			if selected != nil {
				return nil, dborderowner.ErrDenied
			}
			selected = object
		}
		for _, item := range hooks {
			hook, _ := item.(map[string]any)
			name, _ := hook["name"].(string)
			if !validCNPGWriterGuardWebhookName(name) {
				return nil, dborderowner.ErrDenied
			}
			destination := cnpgWriterGuardDestinationOf(hook["clientConfig"])
			if destination != (cnpgWriterGuardDestination{}) {
				destinations[destination]++
			}
			if name == query.WebhookName {
				occurrences++
				selectedDestination = destination
			}
		}
	}
	if occurrences != 1 || selected == nil || destinations[selectedDestination] != 1 {
		return nil, dborderowner.ErrDenied
	}
	hooks, _ := selected["webhooks"].([]any)
	for _, item := range hooks {
		hook, _ := item.(map[string]any)
		if hook["name"] == query.WebhookName {
			// Kubernetes lists may omit TypeMeta on individual items.
			selected["apiVersion"], selected["kind"] = cnpgVWCVersion, "ValidatingWebhookConfiguration"
			return json.Marshal(selected)
		}
	}
	return nil, dborderowner.ErrDenied
}

type cnpgWriterGuardDestination struct {
	url, namespace, name, path, port string
}

// A second registration of the same endpoint could invoke the same
// permit-spending handler under a different AdmissionReview UID. The operator
// separately attests coverage across aliases and static admission rules.
func cnpgWriterGuardDestinationOf(config any) cnpgWriterGuardDestination {
	client, _ := config.(map[string]any)
	if address, _ := client["url"].(string); address != "" {
		return cnpgWriterGuardDestination{url: address}
	}
	service, _ := client["service"].(map[string]any)
	namespace, _ := service["namespace"].(string)
	name, _ := service["name"].(string)
	if namespace == "" || name == "" {
		return cnpgWriterGuardDestination{}
	}
	path, _ := service["path"].(string)
	port, _ := service["port"].(json.Number)
	if port == "" && service["port"] == nil {
		port = "443"
	}
	return cnpgWriterGuardDestination{namespace: namespace, name: name, path: path, port: string(port)}
}

// NewCNPGWriterGuardLeaseFile loads the installation signatory's protected
// JSON artifact on every confirmation. Publish the result of
// EncodeCNPGWriterGuardLease atomically at the enrolled absolute path.
func NewCNPGWriterGuardLeaseFile(path string) (ReadCNPGWriterGuardLease, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || len(path) > 4096 || strings.IndexByte(path, 0) >= 0 {
		return nil, dborderowner.ErrInvalid
	}
	return func(ctx context.Context) (CNPGSignedWriterGuardLease, error) {
		var artifact CNPGSignedWriterGuardLease
		if ctx == nil || ctx.Err() != nil {
			return artifact, dborderowner.ErrUnavailable
		}
		raw, err := trustedfile.Read(path, cnpgWriterGuardMaxEvidence, false)
		if err != nil || ctx.Err() != nil || !jwsv1.DecodeCanonical(raw, &artifact) {
			return CNPGSignedWriterGuardLease{}, dborderowner.ErrUnavailable
		}
		return artifact, nil
	}, nil
}
