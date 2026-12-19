// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	kindTrustManagerDNS      = "trust-manager.prt-trust-manager.svc"
	kindTrustManagerHost     = kindTrustManagerDNS + ":443"
	kindTrustManagerPath     = "/validate-trust-cert-manager-io-v1alpha1-bundle"
	kindTrustManagerEndpoint = "https://" + kindTrustManagerHost + kindTrustManagerPath
	kindTrustManagerBudget   = 60 * time.Second
	kindTrustManagerRetry    = 250 * time.Millisecond
	kindTrustManagerMaxReply = 64 << 10

	kindTrustManagerReview = `{
		"apiVersion":"admission.k8s.io/v1",
		"kind":"AdmissionReview",
		"request":{
			"uid":%q,
			"kind":{"group":"trust.cert-manager.io","version":"v1alpha1","kind":"Bundle"},
			"resource":{"group":"trust.cert-manager.io","version":"v1alpha1","resource":"bundles"},
			"name":"trust-openbao-root",
			"operation":"CREATE",
			"userInfo":{},
			"dryRun":true,
			"object":{
				"apiVersion":"trust.cert-manager.io/v1alpha1",
				"kind":"Bundle",
				"metadata":{"name":"trust-openbao-root"},
				"spec":{
					"sources":[{"configMap":{"name":"openbao-trust-source","key":"root.crt"}}],
					"target":{
						"configMap":{"key":"ca.crt"},
						"namespaceSelector":{"matchExpressions":[
							{"key":"kubernetes.io/metadata.name","operator":"In","values":["prt-openbao"]}
						]}
					}
				}
			}
		}
	}`
)

var errKindTrustManagerDeadline = errors.New("trust-manager webhook did not become ready within the check deadline")

func runKindTrustManagerCheck(ctx context.Context, ca []byte) error {
	ctx, cancel := context.WithTimeout(ctx, kindTrustManagerBudget)
	defer cancel()
	client, err := newKindTrustManagerClient(ca)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	return checkKindTrustManager(ctx, client, kindTrustManagerRetry)
}

func newKindTrustManagerClient(raw []byte) (*http.Client, error) {
	invalid := errors.New("invalid trust-manager webhook certificate")
	raw = bytes.TrimSpace(raw)
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 ||
		!bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) ||
		bytes.Count(raw, []byte("-----BEGIN CERTIFICATE-----")) != 1 {
		return nil, invalid
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !slices.Contains(cert.DNSNames, kindTrustManagerDNS) ||
		!bytes.Equal(cert.RawSubject, cert.RawIssuer) ||
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return nil, invalid
	}
	client, err := newKindServiceCheckClient(raw)
	if err != nil {
		return nil, invalid
	}
	client.Transport.(*http.Transport).TLSClientConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || !cert.Equal(state.PeerCertificates[0]) {
			return invalid
		}
		return nil
	}
	return client, nil
}

func checkKindTrustManager(ctx context.Context, client *http.Client, delay time.Duration) error {
	for ctx.Err() == nil {
		retry, err := probeKindTrustManager(ctx, client)
		if ctx.Err() != nil {
			break
		}
		if !retry {
			return err
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
	}
	return errKindTrustManagerDeadline
}

func probeKindTrustManager(ctx context.Context, client *http.Client) (retry bool, err error) {
	uid, err := uuid.NewRandom()
	if err != nil {
		return false, errors.New("could not create trust-manager AdmissionReview UID")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, kindTrustManagerEndpoint,
		strings.NewReader(fmt.Sprintf(kindTrustManagerReview, uid.String())))
	if err != nil {
		return false, errors.New("could not create trust-manager AdmissionReview request")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return retryKindTrustManagerRequest(err), errors.New("trust-manager webhook request failed")
	}
	defer response.Body.Close()
	types := response.Header.Values("Content-Type")
	if response.StatusCode != http.StatusOK || len(response.Header.Values("Content-Encoding")) != 0 || len(types) != 1 {
		return false, errors.New("trust-manager webhook did not return HTTP 200 with an unencoded JSON response")
	}
	media, attributes, err := mime.ParseMediaType(types[0])
	utf8 := len(attributes) == 1 && strings.EqualFold(attributes["charset"], "utf-8")
	// controller-runtime writes JSON without a response Content-Type. Go's
	// HTTP server detects it as text/plain; charset=utf-8.
	if err != nil || !((media == "application/json" && (len(attributes) == 0 || utf8)) || (media == "text/plain" && utf8)) {
		return false, errors.New("trust-manager webhook did not return HTTP 200 with an unencoded JSON response")
	}
	raw, err := readKindServiceBounded(response.Body, kindTrustManagerMaxReply)
	if err != nil || !validKindTrustManagerReview(raw, uid.String()) {
		return false, errors.New("invalid or denied trust-manager AdmissionReview response")
	}
	return false, nil
}

func validKindTrustManagerReview(raw []byte, uid string) bool {
	review, err := nativecreate.DecodeObject(raw)
	if err != nil || review["apiVersion"] != "admission.k8s.io/v1" || review["kind"] != "AdmissionReview" || review["request"] != nil {
		return false
	}
	response, _ := review["response"].(map[string]any)
	if response["uid"] != uid || response["allowed"] != true || response["patch"] != nil || response["patchType"] != nil {
		return false
	}
	if response["status"] == nil {
		return true
	}
	status, ok := response["status"].(map[string]any)
	return ok && (status["code"] == nil || status["code"] == json.Number("200")) &&
		(status["status"] == nil || status["status"] == "" || status["status"] == "Success")
}

func retryKindTrustManagerRequest(err error) bool {
	var dns *net.DNSError
	var timeout net.Error
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		(errors.As(err, &dns) && (dns.IsNotFound || dns.IsTemporary)) ||
		(errors.As(err, &timeout) && timeout.Timeout())
}
