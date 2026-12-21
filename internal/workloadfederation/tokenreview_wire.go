// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

type tokenReviewRequest struct {
	Kind       string          `json:"kind"`
	APIVersion string          `json:"apiVersion"`
	Spec       tokenReviewSpec `json:"spec"`
}

type tokenReviewSpec struct {
	Token     string   `json:"token"`
	Audiences []string `json:"audiences"`
}

type tokenReviewReceipt struct {
	tokenReviewRequest
	Metadata json.RawMessage   `json:"metadata,omitempty"`
	Status   tokenReviewStatus `json:"status"`
}

type tokenReviewStatus struct {
	Authenticated bool                `json:"authenticated"`
	Audiences     []string            `json:"audiences"`
	User          tokenReviewUserInfo `json:"user"`
	Error         string              `json:"error,omitempty"`
}

type tokenReviewUserInfo struct {
	Username string              `json:"username"`
	UID      string              `json:"uid"`
	Groups   []string            `json:"groups,omitempty"`
	Extra    map[string][]string `json:"extra"`
}

type nativeReviewClaims struct {
	Issuer     string             `json:"iss"`
	Subject    string             `json:"sub"`
	Audiences  []string           `json:"aud"`
	JWTID      string             `json:"jti"`
	IssuedAt   int64              `json:"iat"`
	NotBefore  int64              `json:"nbf"`
	ExpiresAt  int64              `json:"exp"`
	Kubernetes nativeReviewObject `json:"kubernetes.io"`
}

type nativeReviewObject struct {
	Namespace      string          `json:"namespace"`
	ServiceAccount nativeReviewRef `json:"serviceaccount"`
	Pod            nativeReviewRef `json:"pod"`
	Node           nativeReviewRef `json:"node,omitempty"`
	WarnAfter      int64           `json:"warnafter,omitempty"`
}

type nativeReviewRef struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
}

func (status tokenReviewStatus) verify(assertion, issuer, audience string, pod PodBinding, now time.Time) (ReviewedToken, error) {
	if !status.Authenticated || status.Error != "" || !soleReviewValue(status.Audiences, audience) ||
		status.User.Username != pod.username() || status.User.UID != pod.ServiceAccountUID ||
		!soleReviewValue(status.User.Extra[reviewPodNameKey], pod.PodName) ||
		!soleReviewValue(status.User.Extra[reviewPodUIDKey], pod.PodUID) {
		return ReviewedToken{}, ErrTokenReviewDenied
	}

	// The native review authenticates the exact bytes. Its audience list is an
	// intersection, so inspect those authenticated claims for a single audience.
	reviewed, err := reviewAssertionClaims(assertion, issuer, audience, pod, now)
	if err != nil || !soleReviewValue(status.User.Extra[reviewCredentialID], "JTI="+reviewed.JWTID) {
		return ReviewedToken{}, ErrTokenReviewDenied
	}
	return reviewed, nil
}

func reviewAssertionClaims(assertion, issuer, audience string, pod PodBinding, now time.Time) (ReviewedToken, error) {
	claims, ok := decodeNativeReviewClaims(assertion)
	if !ok ||
		claims.Issuer != issuer || claims.Subject != pod.username() || !soleReviewValue(claims.Audiences, audience) ||
		!jwsv1.ValidJTI(claims.JWTID) ||
		claims.Kubernetes.Namespace != pod.Namespace ||
		claims.Kubernetes.ServiceAccount != (nativeReviewRef{Name: pod.ServiceAccount, UID: pod.ServiceAccountUID}) ||
		claims.Kubernetes.Pod != (nativeReviewRef{Name: pod.PodName, UID: pod.PodUID}) ||
		claims.IssuedAt <= 0 || claims.NotBefore < claims.IssuedAt || claims.NotBefore > now.Unix() ||
		claims.ExpiresAt <= now.Unix() || claims.ExpiresAt > jwsv1.MaxSafeEpoch {
		return ReviewedToken{}, ErrTokenReviewDenied
	}
	return ReviewedToken{JWTID: claims.JWTID, ExpiresAt: time.Unix(claims.ExpiresAt, 0).UTC()}, nil
}

func decodeNativeReviewClaims(assertion string) (nativeReviewClaims, bool) {
	_, payload, _ := strings.Cut(assertion, ".")
	payload, _, _ = strings.Cut(payload, ".")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payload)
	defer clear(raw)
	var claims nativeReviewClaims
	if err != nil || !decodeUniqueReviewJSON(raw, &claims) {
		return nativeReviewClaims{}, false
	}
	return claims, true
}

func soleReviewValue(values []string, expected string) bool {
	return len(values) == 1 && values[0] == expected
}

func decodeUniqueReviewJSON(raw []byte, target any) bool {
	if !utf8.Valid(raw) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if !uniqueReviewJSONValue(decoder, 0) {
		return false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return false
	}
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target) == nil
}

func uniqueReviewJSONValue(decoder *json.Decoder, depth int) bool {
	if depth > 16 {
		return false
	}
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	switch token {
	case json.Delim('{'):
		seen := make(map[string]struct{})
		for decoder.More() {
			key, err := decoder.Token()
			name, ok := key.(string)
			if err != nil || !ok || !validReviewAudience(name) {
				return false
			}
			// encoding/json matches struct fields case-insensitively.
			name = strings.ToLower(name)
			if _, exists := seen[name]; exists || !uniqueReviewJSONValue(decoder, depth+1) {
				return false
			}
			seen[name] = struct{}{}
		}
	case json.Delim('['):
		for decoder.More() {
			if !uniqueReviewJSONValue(decoder, depth+1) {
				return false
			}
		}
	default:
		return true
	}
	_, err = decoder.Token()
	return err == nil
}
