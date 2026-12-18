// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanamepublication

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gowebpki/jcs"
)

const (
	receiptNamespace        = "prt-kaname"
	receiptRelease          = "kaname"
	receiptName             = "kaname-publication-receipt"
	receiptAPIPath          = "/api/v1/namespaces/" + receiptNamespace + "/configmaps/" + receiptName
	receiptTimeout          = 4 * time.Second
	receiptLimit            = 1 << 20
	receiptLegacyProfile    = "initial-full-pod-v1"
	receiptProjectedProfile = "initial-full-pod-v2"
)

var (
	receiptSHA256   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	receiptDigest   = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	receiptUID      = regexp.MustCompile(`^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
	receiptSystemID = regexp.MustCompile(`^-?[1-9][0-9]{0,18}$`)
	receiptOID      = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
	receiptPort     = regexp.MustCompile(`^[0-9]{1,5}$`)
	receiptToken    = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	receiptRetry    = errors.New("retry Kubernetes receipt request")
)

type receiptDelivery struct {
	profile     string
	intent      string
	fingerprint string
}

func newReceiptDelivery(profile, intent, bootstrapSHA, federationSHA, ownerDirectory string) (receiptDelivery, error) {
	if !receiptDigest.MatchString(intent) {
		return receiptDelivery{}, errors.New("invalid publication delivery intent")
	}
	switch profile {
	case receiptLegacyProfile:
		if bootstrapSHA != "" || federationSHA != "" {
			return receiptDelivery{}, errors.New("unexpected projected inputs for the legacy receipt profile")
		}
		return receiptDelivery{profile: profile, intent: intent, fingerprint: intent}, nil
	case receiptProjectedProfile:
		if !receiptSHA256.MatchString(bootstrapSHA) || !receiptSHA256.MatchString(federationSHA) {
			return receiptDelivery{}, errors.New("publication receipt requires both projected SHA-256 values")
		}
		if _, err := catalogFederation(ownerDirectory, federationSHA); err != nil {
			return receiptDelivery{}, err
		}
		inputs := strings.Join([]string{profile, intent, bootstrapSHA, federationSHA}, "\n")
		digest := sha256.Sum256([]byte(inputs))
		return receiptDelivery{profile: profile, intent: intent, fingerprint: fmt.Sprintf("sha256:%x", digest)}, nil
	default:
		return receiptDelivery{}, errors.New("invalid publication receipt profile")
	}
}

type receiptBinding struct {
	Fingerprint string `json:"deliveryFingerprint"`
	SystemID    string `json:"systemIdentifier"`
	DatabaseOID string `json:"databaseOID"`
}

func (b receiptBinding) data() map[string]string {
	return map[string]string{"deliveryFingerprint": b.Fingerprint, "systemIdentifier": b.SystemID, "databaseOID": b.DatabaseOID}
}

type receiptOrigin struct {
	Revision string `json:"revision"`
	Digest   string `json:"digest"`
	Catalog  string `json:"catalogId"`
}

type receiptDatabase struct {
	SystemID    string          `json:"systemIdentifier"`
	DatabaseOID string          `json:"databaseOID"`
	Phase       string          `json:"phase"`
	Head        *int64          `json:"head"`
	Origin      json.RawMessage `json:"origin"`
}

func (d receiptDatabase) binding(fingerprint string) (receiptBinding, error) {
	if !receiptSystemID.MatchString(d.SystemID) || !receiptOID.MatchString(d.DatabaseOID) || d.Head == nil || *d.Head < 0 || d.Origin == nil {
		return receiptBinding{}, errors.New("invalid publication database witness")
	}
	switch d.Phase {
	case "uninitialized", "prepared", "transition", "active":
		return receiptBinding{Fingerprint: fingerprint, SystemID: d.SystemID, DatabaseOID: d.DatabaseOID}, nil
	default:
		return receiptBinding{}, errors.New("invalid publication database phase")
	}
}

func (d receiptDatabase) origin() (receiptOrigin, error) {
	var origin receiptOrigin
	if d.Phase != "active" || *d.Head < 1 ||
		receiptDecode(d.Origin, &origin, "revision", "digest", "catalogId") != nil || origin.Revision != "1" ||
		!receiptDigest.MatchString(origin.Digest) || !receiptSHA256.MatchString(origin.Catalog) {
		return receiptOrigin{}, errors.New("database has no confirmed publication origin")
	}
	return origin, nil
}

func (o receiptOrigin) data(binding receiptBinding) map[string]string {
	data := binding.data()
	data["revision"], data["digest"], data["catalogId"] = o.Revision, o.Digest, o.Catalog
	return data
}

type receiptIntent struct {
	receiptBinding
	UID  string `json:"uid"`
	Mode string `json:"mode"`
}

type receiptBootstrap struct {
	Action   string `json:"action"`
	Revision int64  `json:"revision"`
	Digest   string `json:"digest"`
	Catalog  string `json:"catalog_id"`
}

type receiptVerified struct {
	Action   string                     `json:"action"`
	Revision int64                      `json:"revision"`
	Digest   string                     `json:"digest"`
	Identity map[string]json.RawMessage `json:"identity"`
}

type receiptMetadata struct {
	Name            string            `json:"name"`
	Namespace       string            `json:"namespace"`
	UID             string            `json:"uid"`
	ResourceVersion string            `json:"resourceVersion"`
	Deleted         *json.RawMessage  `json:"deletionTimestamp"`
	Labels          map[string]string `json:"labels"`
	Annotations     map[string]string `json:"annotations"`
	OwnerReferences []json.RawMessage `json:"ownerReferences"`
}

type receiptConfigMap struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   json.RawMessage   `json:"metadata"`
	Immutable  bool              `json:"immutable"`
	Data       map[string]string `json:"data"`
	BinaryData map[string]string `json:"binaryData"`
}

type receiptCurrent struct {
	receiptConfigMap
	uid  string
	wire map[string]json.RawMessage
}

type receiptKube struct {
	client          *http.Client
	endpoint, token string
}

// RunReceipt claims or seals the installed Kaname publication receipt using
// the mounted database witnesses and the projected Kubernetes credential.
func RunReceipt(ctx context.Context, args []string) error {
	if len(args) != 1 || (args[0] != "claim" && args[0] != "seal") {
		return errors.New("expected the claim or seal phase")
	}
	profile := os.Getenv("PUBLICATION_RECEIPT_PROFILE")
	if profile == "" {
		profile = receiptLegacyProfile
	}
	if os.Getenv("RELEASE_NAMESPACE") != receiptNamespace || os.Getenv("RELEASE_NAME") != receiptRelease {
		return errors.New("invalid Kaname release identity")
	}
	delivery, err := newReceiptDelivery(profile, os.Getenv("DELIVERY_FINGERPRINT"),
		os.Getenv("BOOTSTRAP_PUBLIC_KEY_SHA256"), os.Getenv("INITIAL_FEDERATION_SHA256"), "/owner")
	if err != nil {
		return err
	}
	work, err := os.OpenRoot("/work")
	if err != nil {
		return errors.New("could not open the publication work volume")
	}
	defer work.Close()
	kube, err := receiptOpenKube(os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT"), "/kube")
	if err != nil {
		return err
	}
	defer kube.client.CloseIdleConnections()
	return kube.run(ctx, work, args[0], delivery)
}

func (k receiptKube) run(ctx context.Context, work *os.Root, phase string, delivery receiptDelivery) error {
	witness := "inspect.json"
	if phase == "seal" {
		witness = "confirm.json"
	}
	var database receiptDatabase
	if err := receiptReadJSON(work, witness, &database, "systemIdentifier", "databaseOID", "phase", "head", "origin"); err != nil {
		return err
	}
	binding, err := database.binding(delivery.fingerprint)
	if err != nil {
		return err
	}
	if phase == "seal" {
		return k.seal(ctx, work, database, binding, delivery)
	}
	intent, err := k.claim(ctx, database, binding, delivery)
	if err != nil {
		return err
	}
	data, err := json.Marshal(intent)
	if err != nil {
		return errors.New("could not encode publication intent")
	}
	if err := receiptWriteFile(work, "intent.json", data); err != nil {
		return err
	}
	return receiptWriteFile(work, "mode", []byte(intent.Mode+"\n"))
}

func (k receiptKube) claim(ctx context.Context, database receiptDatabase, binding receiptBinding, delivery receiptDelivery) (receiptIntent, error) {
	intent := receiptIntent{receiptBinding: binding, Mode: "unpublished"}
	for attempt := 0; attempt < 4; attempt++ {
		current, err := k.read(ctx, delivery)
		if err != nil {
			return receiptIntent{}, err
		}
		if intent.UID != "" && current.uid != intent.UID {
			return receiptIntent{}, errors.New("receipt was replaced during publication")
		}
		intent.UID = current.uid
		if current.Immutable {
			origin, err := database.origin()
			if err != nil || !maps.Equal(current.Data, origin.data(binding)) {
				return receiptIntent{}, errors.New("sealed publication receipt differs from the database origin")
			}
			intent.Mode = "sealed"
			return intent, nil
		}
		if *database.Head > 1 {
			return receiptIntent{}, errors.New("unsealed installation cannot adopt a later publication")
		}
		if maps.Equal(current.Data, binding.data()) {
			if *database.Head == 1 {
				intent.Mode = "published"
			}
			return intent, nil
		}
		if len(current.Data) != 0 {
			return receiptIntent{}, errors.New("publication claim differs from the current database")
		}
		if *database.Head != 0 || database.Phase != "uninitialized" || !bytes.Equal(bytes.TrimSpace(database.Origin), []byte("null")) {
			return receiptIntent{}, errors.New("an unclaimed receipt requires a fresh authority database")
		}
		if attempt < 3 {
			if err := k.update(ctx, current, binding.data(), false); err != nil && !errors.Is(err, receiptRetry) {
				return receiptIntent{}, err
			}
		}
	}
	return receiptIntent{}, errors.New("publication claim could not be recorded and confirmed")
}

func (k receiptKube) seal(ctx context.Context, work *os.Root, database receiptDatabase, binding receiptBinding, delivery receiptDelivery) error {
	var intent receiptIntent
	if err := receiptReadJSON(work, "intent.json", &intent, "deliveryFingerprint", "systemIdentifier", "databaseOID", "uid", "mode"); err != nil {
		return err
	}
	if intent.receiptBinding != binding || !receiptUID.MatchString(intent.UID) {
		return errors.New("database identity changed during publication")
	}
	origin, err := database.origin()
	if err != nil {
		return err
	}
	var verified receiptVerified
	if err := receiptReadJSON(work, "verified-publication.json", &verified, "action", "revision", "digest", "identity"); err != nil {
		return err
	}
	var catalog string
	if json.Unmarshal(verified.Identity["CatalogID"], &catalog) != nil || verified.Action != "verify-full" ||
		verified.Revision < 1 || verified.Revision > *database.Head || !receiptDigest.MatchString(verified.Digest) || !receiptSHA256.MatchString(catalog) {
		return errors.New("cannot confirm the active publication")
	}
	if verified.Revision == 1 && (verified.Digest != origin.Digest || catalog != origin.Catalog) {
		return errors.New("active publication disagrees with the publication origin")
	}
	if intent.Mode != "sealed" {
		if intent.Mode != "published" && intent.Mode != "unpublished" {
			return errors.New("invalid publication mode")
		}
		if *database.Head != 1 {
			return errors.New("the initial publication advanced before its receipt was sealed")
		}
		var bootstrap receiptBootstrap
		if err := receiptReadJSON(work, "publication.json", &bootstrap, "action", "revision", "digest", "catalog_id"); err != nil {
			return err
		}
		if bootstrap.Action != "bootstrap-publication" || bootstrap.Revision != 1 || bootstrap.Digest != origin.Digest || bootstrap.Catalog != origin.Catalog {
			return errors.New("verified publication disagrees with the database origin")
		}
	}
	data := origin.data(binding)
	// Re-read after every successful response, conflict or lost reply.
	for attempt := 0; attempt < 4; attempt++ {
		current, err := k.read(ctx, delivery)
		if err != nil {
			return err
		}
		if current.uid != intent.UID {
			return errors.New("receipt was replaced during publication")
		}
		if current.Immutable && maps.Equal(current.Data, data) {
			return nil
		}
		if intent.Mode == "sealed" || current.Immutable {
			return errors.New("sealed publication receipt differs")
		}
		if !maps.Equal(current.Data, binding.data()) {
			return errors.New("publication claim differs from the current database")
		}
		if attempt < 3 {
			if err := k.update(ctx, current, data, true); err != nil && !errors.Is(err, receiptRetry) {
				return err
			}
		}
	}
	return errors.New("publication receipt could not be sealed and confirmed")
}

func receiptOpenKube(host, port, directory string) (receiptKube, error) {
	ip, ipErr := netip.ParseAddr(host)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	if ipErr != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() ||
		!receiptPort.MatchString(port) || portErr != nil || portNumber == 0 {
		return receiptKube{}, errors.New("invalid Kubernetes receipt service address")
	}
	files, err := os.OpenRoot(directory)
	if err != nil {
		return receiptKube{}, errors.New("could not open the projected Kubernetes receipt materials")
	}
	defer files.Close()
	ca, err := receiptReadFile(files, "ca.crt", 64<<10)
	if err != nil {
		return receiptKube{}, err
	}
	token, err := receiptReadFile(files, "token", 32<<10)
	if err != nil {
		return receiptKube{}, err
	}
	defer clear(token)
	credential := strings.TrimSpace(string(token))
	roots := x509.NewCertPool()
	if !receiptToken.MatchString(credential) || !roots.AppendCertsFromPEM(ca) {
		return receiptKube{}, errors.New("invalid projected Kubernetes receipt trust or credential")
	}
	client := &http.Client{
		Timeout:       receiptTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext:            (&net.Dialer{Timeout: receiptTimeout}).DialContext,
			TLSHandshakeTimeout:    receiptTimeout,
			MaxResponseHeaderBytes: 16 << 10,
			DisableCompression:     true,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		},
	}
	endpoint := "https://" + net.JoinHostPort(ip.String(), strconv.FormatUint(portNumber, 10)) + receiptAPIPath
	return receiptKube{client: client, endpoint: endpoint, token: credential}, nil
}

func (k receiptKube) read(ctx context.Context, delivery receiptDelivery) (receiptCurrent, error) {
	for _, delay := range []time.Duration{0, time.Second, 2 * time.Second} {
		if delay != 0 {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return receiptCurrent{}, ctx.Err()
			case <-timer.C:
			}
		}
		raw, err := k.request(ctx, http.MethodGet, nil)
		if errors.Is(err, receiptRetry) {
			continue
		}
		if err != nil {
			return receiptCurrent{}, err
		}
		return receiptParseCurrent(raw, delivery)
	}
	return receiptCurrent{}, errors.New("Kubernetes receipt could not be read")
}

func receiptParseCurrent(raw []byte, delivery receiptDelivery) (receiptCurrent, error) {
	var current receiptCurrent
	if err := receiptDecode(raw, &current.wire); err != nil {
		return current, errors.New("invalid Kubernetes receipt JSON")
	}
	if err := receiptDecodeKnown(current.wire, &current.receiptConfigMap, "apiVersion", "kind", "metadata", "immutable", "data", "binaryData"); err != nil {
		return receiptCurrent{}, errors.New("invalid Kubernetes receipt JSON")
	}
	var metadata map[string]json.RawMessage
	var m receiptMetadata
	if json.Unmarshal(current.Metadata, &metadata) != nil || receiptDecodeKnown(metadata, &m,
		"name", "namespace", "uid", "resourceVersion", "deletionTimestamp", "labels", "annotations", "ownerReferences") != nil ||
		current.APIVersion != "v1" || current.Kind != "ConfigMap" || m.Name != receiptName || m.Namespace != receiptNamespace ||
		!receiptUID.MatchString(m.UID) || m.ResourceVersion == "" || len(m.ResourceVersion) > 256 || m.Deleted != nil ||
		len(current.BinaryData) != 0 || len(m.OwnerReferences) != 0 ||
		m.Labels["app.kubernetes.io/managed-by"] != "Helm" || m.Annotations["meta.helm.sh/release-name"] != receiptRelease ||
		m.Annotations["meta.helm.sh/release-namespace"] != receiptNamespace ||
		m.Annotations["kaname.cloud/publication-profile"] != delivery.profile ||
		m.Annotations["kaname.cloud/publication-delivery-fingerprint"] != delivery.intent {
		return receiptCurrent{}, errors.New("receipt target has unexpected identity or ownership")
	}
	current.uid = m.UID
	return current, nil
}

func (k receiptKube) update(ctx context.Context, current receiptCurrent, data map[string]string, seal bool) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return errors.New("could not encode publication receipt data")
	}
	// Keep the original metadata, including UID and resourceVersion, for CAS.
	current.wire["data"] = raw
	if seal {
		current.wire["immutable"] = json.RawMessage("true")
	}
	body, err := json.Marshal(current.wire)
	if err != nil || len(body) > receiptLimit {
		return errors.New("invalid publication receipt update")
	}
	_, err = k.request(ctx, http.MethodPut, body)
	return err
}

func (k receiptKube) request(ctx context.Context, method string, body []byte) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, method, k.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("could not build Kubernetes receipt request")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+k.token)
	request.Header.Set("Cache-Control", "no-store")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := k.client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var certificateError *tls.CertificateVerificationError
		if errors.As(err, &certificateError) {
			return nil, errors.New("Kubernetes API TLS verification failed")
		}
		return nil, receiptRetry
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case 409, 429, 500, 502, 503, 504:
		return nil, receiptRetry
	case http.StatusOK:
	default:
		return nil, fmt.Errorf("receipt %s returned HTTP %d", method, response.StatusCode)
	}
	if method == http.MethodPut {
		return nil, nil
	}
	typeName, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || typeName != "application/json" || response.Header.Get("Content-Encoding") != "" || response.ContentLength > receiptLimit {
		return nil, errors.New("unexpected Kubernetes receipt response")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, receiptLimit+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, receiptRetry
	}
	if len(raw) > receiptLimit {
		return nil, errors.New("unexpected Kubernetes receipt response")
	}
	return raw, nil
}

func receiptDecode(raw []byte, out any, exactFields ...string) error {
	trimmed := bytes.TrimSpace(raw)
	if !utf8.Valid(raw) || len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("expected a JSON object")
	}
	// Validate the original names, but decode the original bytes to keep exact
	// integers rather than the canonicalizer's IEEE 754 representation.
	if _, err := jcs.Transform(raw); err != nil {
		return errors.New("invalid JSON object")
	}
	if len(exactFields) == 0 {
		return json.Unmarshal(raw, out)
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != len(exactFields) {
		return errors.New("unexpected JSON fields")
	}
	for _, field := range exactFields {
		if _, ok := fields[field]; !ok {
			return errors.New("unexpected JSON fields")
		}
	}
	return json.Unmarshal(raw, out)
}

func receiptDecodeKnown(fields map[string]json.RawMessage, out any, names ...string) error {
	known := make(map[string]json.RawMessage, len(names))
	for _, name := range names {
		for actual := range fields {
			if actual != name && strings.EqualFold(actual, name) {
				return errors.New("unexpected Kubernetes receipt field spelling")
			}
		}
		if raw, ok := fields[name]; ok {
			known[name] = raw
		}
	}
	raw, err := json.Marshal(known)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func receiptReadJSON(root *os.Root, name string, out any, fields ...string) error {
	raw, err := receiptReadFile(root, name, receiptLimit)
	if err == nil {
		err = receiptDecode(raw, out, fields...)
	}
	if err != nil {
		return fmt.Errorf("could not read or validate publication input %s", name)
	}
	return nil
}

func receiptReadFile(root *os.Root, name string, limit int64) ([]byte, error) {
	failure := fmt.Errorf("could not read bounded receipt input %s", name)
	info, err := root.Stat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, failure
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, failure
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, failure
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		clear(raw)
		return nil, failure
	}
	return raw, nil
}

func receiptWriteFile(root *os.Root, name string, value []byte) error {
	stage := ".receipt-" + rand.Text()
	failure := fmt.Errorf("could not write publication output %s", name)
	file, err := root.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return failure
	}
	defer root.Remove(stage)
	_, writeErr := file.Write(value)
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil || root.Rename(stage, name) != nil {
		return failure
	}
	return nil
}
