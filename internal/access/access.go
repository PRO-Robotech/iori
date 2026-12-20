// Package access defines the trust boundary for identity and exact permissions.
package access

import (
	"context"
	"errors"
	"time"
)

var (
	ErrUnauthenticated = errors.New("authentication failed")
	ErrUnavailable     = errors.New("access authority unavailable")
)

// Actor carries the verified identity for a single request attempt.
type Actor struct {
	SubjectID string
	ClientID  string
	AccountID string
	Level     int
	ExpiresAt time.Time

	// DirectAudience is set only for a verified token with one audience and
	// no delegated actor. A route can require this narrower OAuth profile.
	DirectAudience string

	// InstallationController is set by private mTLS admission from the enrolled
	// profile. It is independent of the verified Kaname identity and its Account.
	InstallationController bool

	verification *actorVerification
}

// Authority verifies the presented credential and answers exact permission
// questions for the resulting actor. A false decision with no error is a deny.
type Authority interface {
	Authenticate(ctx context.Context, bearer string) (Actor, error)
	Check(ctx context.Context, actor Actor, object, relation string) (bool, error)
}

type traceIDKey struct{}

// WithTraceID passes a locally assigned request ID to the permission authority.
func WithTraceID(ctx context.Context, traceID string) context.Context {
	return context.WithValue(ctx, traceIDKey{}, traceID)
}

// TraceIDFromContext returns the locally assigned trace ID, if one was set.
func TraceIDFromContext(ctx context.Context) string {
	traceID, _ := ctx.Value(traceIDKey{}).(string)
	return traceID
}
