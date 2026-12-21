// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfederation

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
)

const (
	maxLocalReviewRequest  = 32 << 10
	maxLocalReviewResponse = 512
	localReviewNonceSize   = 16
)

type localReviewAudiences struct {
	profile    string
	federation string
}

func (a localReviewAudiences) valid() bool {
	return validReviewAudience(a.profile) && validReviewIssuer(a.federation) && a.profile != a.federation
}

func (a localReviewAudiences) allows(audience string) bool {
	return audience == a.profile || audience == a.federation
}

type localTokenReviewClient struct {
	queue     *controlpull.Queue
	audiences localReviewAudiences
}

type localTokenReviewRequest struct {
	Nonce     string     `json:"nonce"`
	Deadline  int64      `json:"deadline"`
	Assertion []byte     `json:"assertion"`
	Audience  string     `json:"audience"`
	Pod       PodBinding `json:"pod"`
}

type localTokenReviewResponse struct {
	Nonce       string `json:"nonce"`
	RequestHash string `json:"requestHash"`
	Denied      bool   `json:"denied,omitempty"`
	JWTID       string `json:"jwtId,omitempty"`
	ExpiresAt   int64  `json:"expiresAt,omitempty"`
}

// NewLocalTokenReviewer sends reviews to the same-Pod controller. The API
// process needs only the configured issuer and the private controller queue.
func NewLocalTokenReviewer(queue *controlpull.Queue, issuer, profileAudience, federationAudience string, timeout time.Duration) (*TokenReviewer, error) {
	audiences := localReviewAudiences{profileAudience, federationAudience}
	if queue == nil || !validReviewIssuer(issuer) || !audiences.valid() || timeout <= 0 || timeout > maxReviewTimeout {
		return nil, ErrTokenReviewUnavailable
	}
	return &TokenReviewer{issuer: issuer, timeout: timeout, local: &localTokenReviewClient{queue: queue, audiences: audiences}}, nil
}

func (c *localTokenReviewClient) review(ctx context.Context, assertion []byte, issuer, audience string, pod PodBinding) (ReviewedToken, error) {
	if !c.audiences.allows(audience) {
		return ReviewedToken{}, ErrTokenReviewDenied
	}
	deadline, _ := ctx.Deadline()
	var random [localReviewNonceSize]byte
	if _, err := rand.Read(random[:]); err != nil {
		return ReviewedToken{}, ErrTokenReviewUnavailable
	}
	request := localTokenReviewRequest{
		Nonce: hex.EncodeToString(random[:]), Deadline: deadline.UnixNano(), Assertion: assertion, Audience: audience, Pod: pod,
	}
	raw, err := json.Marshal(request)
	defer clear(raw)
	if err != nil || len(raw) > maxLocalReviewRequest {
		return ReviewedToken{}, ErrTokenReviewUnavailable
	}
	hash := localReviewRequestHash(raw)
	// Exchange delivers the request to one worker and never retries it.
	reply, err := c.queue.Exchange(ctx, raw, nil)
	var response localTokenReviewResponse
	if err != nil || ctx.Err() != nil || len(reply) > maxLocalReviewResponse || !decodeUniqueReviewJSON(reply, &response) ||
		response.Nonce != request.Nonce || response.RequestHash != hash {
		return ReviewedToken{}, ErrTokenReviewUnavailable
	}
	if response.Denied {
		if response.JWTID != "" || response.ExpiresAt != 0 {
			return ReviewedToken{}, ErrTokenReviewUnavailable
		}
		return ReviewedToken{}, ErrTokenReviewDenied
	}
	reviewed, err := reviewAssertionClaims(string(assertion), issuer, audience, pod, time.Now())
	if ctx.Err() != nil {
		return ReviewedToken{}, ErrTokenReviewUnavailable
	}
	if err != nil {
		return ReviewedToken{}, err
	}
	if reviewed.JWTID != response.JWTID || reviewed.ExpiresAt.Unix() != response.ExpiresAt {
		return ReviewedToken{}, ErrTokenReviewUnavailable
	}
	return reviewed, nil
}

// LocalHandler exposes only bound reviews through this native reviewer, with
// the two installed audiences. No Kubernetes credential enters the exchange.
func (r *TokenReviewer) LocalHandler(profileAudience, federationAudience string) (controlpull.Handler, error) {
	audiences := localReviewAudiences{profileAudience, federationAudience}
	if !r.configured() || r.transport == nil || !audiences.valid() {
		return nil, ErrTokenReviewUnavailable
	}
	return func(ctx context.Context, raw []byte, confirm controlpull.Confirm) ([]byte, error) {
		defer clear(raw)
		deadline, ok := ctx.Deadline()
		remaining := time.Until(deadline)
		if confirm != nil || !ok || ctx.Err() != nil || remaining <= 0 || remaining > maxReviewTimeout || len(raw) > maxLocalReviewRequest {
			return nil, ErrTokenReviewUnavailable
		}
		var request localTokenReviewRequest
		if !decodeUniqueReviewJSON(raw, &request) {
			clear(request.Assertion)
			return nil, ErrTokenReviewUnavailable
		}
		defer clear(request.Assertion)
		if request.Deadline != deadline.UnixNano() || !validLocalReviewNonce(request.Nonce) || !audiences.allows(request.Audience) ||
			!validReviewInput(request.Assertion, request.Audience, request.Pod) {
			return nil, ErrTokenReviewUnavailable
		}
		reviewed, err := r.Review(ctx, request.Assertion, request.Audience, request.Pod)
		if ctx.Err() != nil || (err != nil && !errors.Is(err, ErrTokenReviewDenied)) {
			return nil, ErrTokenReviewUnavailable
		}
		response := localTokenReviewResponse{Nonce: request.Nonce, RequestHash: localReviewRequestHash(raw), Denied: err != nil}
		if err == nil {
			response.JWTID, response.ExpiresAt = reviewed.JWTID, reviewed.ExpiresAt.Unix()
		}
		return json.Marshal(response)
	}, nil
}

func validLocalReviewNonce(nonce string) bool {
	if len(nonce) != hex.EncodedLen(localReviewNonceSize) {
		return false
	}
	var value [localReviewNonceSize]byte
	_, err := hex.Decode(value[:], []byte(nonce))
	return err == nil
}

func localReviewRequestHash(raw []byte) string {
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}
