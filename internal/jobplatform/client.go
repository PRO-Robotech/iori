// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package jobplatform reads the installed authority for Job execution evidence.
package jobplatform

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

const (
	wireVersion       = 1
	readJobPlan       = "readJobPlan"
	readProtectedPlan = "readProtectedJobPlan"
	verifyRun         = "verifyRunTemplate"
	verifyProtected   = "verifyProtectedRunTemplate"
	verifyTrusted     = "verifyTrustedRunTemplate"
	verifyActivated   = "verifyActivatedRunTemplate"
	confirmRun        = "confirmOutcome"
	clockSkew         = 2 * time.Second
	maxReceiptAge     = 10 * time.Second
)

// Client binds Job evidence exchanges to one pinned installation authority.
type Client struct {
	owner           *ownerhttp.Client
	lifetime        context.Context
	cancel          context.CancelFunc
	protectedLaunch bool
}

func New(config ownerhttp.Config, protectedLaunch bool) (*Client, error) {
	if protectedLaunch {
		config.MinTLSVersion = tls.VersionTLS13
	}
	owner, err := ownerhttp.New(config)
	if err != nil {
		return nil, err
	}
	lifetime, cancel := context.WithCancel(context.Background())
	return &Client{owner: owner, lifetime: lifetime, cancel: cancel, protectedLaunch: protectedLaunch}, nil
}

// Close cancels requests and prevents new exchanges.
func (c *Client) Close() {
	if c != nil && c.cancel != nil {
		c.cancel()
	}
}

type request struct {
	Version   int    `json:"version"`
	Operation string `json:"operation"`
	Nonce     string `json:"nonce"`
	Input     any    `json:"input"`
}

type receipt struct {
	Version       int             `json:"version"`
	Operation     string          `json:"operation"`
	RequestDigest string          `json:"requestDigest"`
	ObservedAt    string          `json:"observedAt"`
	Outcome       string          `json:"outcome"`
	Data          json.RawMessage `json:"data,omitempty"`
}

func (c *Client) read(ctx context.Context, operation string, input any, dataRequired bool) (receipt, error) {
	if c == nil || c.owner == nil || c.lifetime.Err() != nil || ctx.Err() != nil {
		return receipt{}, jobledger.ErrUnavailable
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.lifetime, cancel)
	defer stop()

	payload, err := json.Marshal(request{Version: wireVersion, Operation: operation, Nonce: rand.Text(), Input: input})
	if err != nil {
		return receipt{}, jobledger.ErrInvalid
	}
	sentAt := time.Now()
	raw, err := c.owner.Post(ctx, payload)
	receivedAt := time.Now()
	if err != nil || ctx.Err() != nil || c.lifetime.Err() != nil {
		return receipt{}, jobledger.ErrUnavailable
	}
	var reply receipt
	if json.Unmarshal(raw, &reply) != nil {
		return receipt{}, jobledger.ErrUnavailable
	}
	keys := []string{"version", "operation", "requestDigest", "observedAt", "outcome"}
	if reply.Outcome == "approved" && dataRequired {
		keys = append(keys, "data")
	}
	if !decodeObject(raw, &reply, keys...) || reply.Version != wireVersion || reply.Operation != operation ||
		reply.RequestDigest != sha256Digest(payload) || !freshReceipt(reply.ObservedAt, sentAt, receivedAt) ||
		ctx.Err() != nil || c.lifetime.Err() != nil {
		return receipt{}, jobledger.ErrUnavailable
	}
	switch reply.Outcome {
	case "approved":
		return reply, nil
	case "denied":
		return receipt{}, jobledger.ErrDenied
	case "conflict":
		if operation == publishProtectedPlan || operation == writeNativeJobMigrationApproval {
			return receipt{}, jobledger.ErrConflict
		}
		return receipt{}, jobledger.ErrUnavailable
	case "expired":
		if operation == writeNativeJobMigrationApproval || operation == readNativeJobMigrationApproval {
			return receipt{}, workloadplans.ErrJobMigrationApprovalExpired
		}
		return receipt{}, jobledger.ErrUnavailable
	case "notFound":
		if operation == readNativeJobMigrationApproval {
			return receipt{}, workloadplans.ErrJobMigrationApprovalNotFound
		}
		return receipt{}, jobledger.ErrUnavailable
	default:
		return receipt{}, jobledger.ErrUnavailable
	}
}

func freshReceipt(raw string, sentAt, receivedAt time.Time) bool {
	observedAt, ok := parseUTC(raw)
	return ok && !observedAt.Before(sentAt.Add(-clockSkew)) && !observedAt.Before(receivedAt.Add(-maxReceiptAge)) &&
		!observedAt.After(receivedAt.Add(clockSkew))
}

func parseUTC(raw string) (time.Time, bool) {
	value, err := time.Parse(time.RFC3339Nano, raw)
	return value, err == nil && value.Unix() > 0 && value.UTC().Format(time.RFC3339Nano) == raw
}

func sha256Digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}
