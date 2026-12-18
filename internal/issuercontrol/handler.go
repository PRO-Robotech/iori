// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package issuercontrol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

type Owner interface {
	Ensure(context.Context, *kubeobserve.ManagedHTTPSRoute, func(context.Context) error) (string, error)
	Retire(context.Context, *kubeobserve.ManagedHTTPSRoute, func(context.Context) error) error
}

type Config struct {
	Profile       kubeobserve.ManagedHTTPSProfile
	ControllerURI string
	Timeout       time.Duration
	// VerifyWorkload uses the owner's own read-only Kubernetes identity.
	VerifyWorkload func(context.Context, *kubeobserve.ManagedHTTPSRoute) error

	// Deferred installations resolve independent platform pins before
	// comparing the request binding. ConfirmProfile runs after the live
	// controller challenge and before authorizing the effect.
	ResolveProfile func(context.Context) (kubeobserve.ManagedHTTPSProfile, error)
	ConfirmProfile func(context.Context, *kubeobserve.ManagedHTTPSRoute, bool) error
}

func NewHandler(config Config, owner Owner) (http.Handler, error) {
	dynamic := config.ResolveProfile != nil
	if !ownerhttp.ValidPeerURI(config.ControllerURI) || config.Timeout <= 0 || config.Timeout > MaxTransaction || owner == nil ||
		config.VerifyWorkload == nil || dynamic != (config.ConfirmProfile != nil) ||
		(!dynamic && !config.Profile.Valid()) || (dynamic && config.Profile != (kubeobserve.ManagedHTTPSProfile{})) {
		return nil, errInvalid
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer := func() bool {
			return r.TLS != nil && r.TLS.Version == tls.VersionTLS13 && r.TLS.NegotiatedProtocol == "h2" &&
				ownerhttp.PeerValidAt(*r.TLS, time.Now()) && ownerhttp.MatchesPeerURI(r.TLS.PeerCertificates[0], config.ControllerURI)
		}
		if !peer() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.ProtoMajor != 2 || r.Method != http.MethodPost || r.RequestURI != Path || r.URL.String() != Path ||
			len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/x-ndjson" ||
			len(r.Header.Values("Accept")) != 1 || r.Header.Get("Accept") != "application/x-ndjson" ||
			len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Authorization")) != 0 ||
			len(r.Header.Values("Cookie")) != 0 || len(r.Trailer) != 0 || r.ContentLength >= 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), config.Timeout)
		defer cancel()
		rc := http.NewResponseController(w)
		deadline, _ := ctx.Deadline()
		if rc.SetReadDeadline(deadline) != nil || rc.SetWriteDeadline(deadline) != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		in := bufio.NewReaderSize(io.LimitReader(r.Body, limit+1), lineLimit)
		first, err := in.ReadSlice('\n')
		var request intent
		if err != nil || !jwsv1.DecodeCanonical(first[:len(first)-1], &request) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if request.Action != ensure && request.Action != retire {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		profile := config.Profile
		if dynamic {
			profile, err = config.ResolveProfile(ctx)
			if err != nil || ctx.Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		route, err := kubeobserve.PlanManagedHTTPSRoute(profile, request.Target)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		digest, err := binding(request.Action, route)
		if err != nil || request.Binding != digest {
			w.WriteHeader(http.StatusForbidden)
			return
		}

		send := func(msg reply) ([]byte, error) {
			data, err := encode(msg)
			if err != nil {
				return nil, err
			}
			line := append(data, '\n')
			if _, err := w.Write(line); err != nil {
				return nil, err
			}
			return line, rc.Flush()
		}
		n := 0
		stage := "start"
		start := time.Now()
		defer func() {
			if stage != "complete" {
				slog.Warn("managed HTTPS issuer stream interrupted", "stage", stage,
					"checks", n, "elapsed_ms", time.Since(start).Milliseconds())
			}
		}()
		check := func(current context.Context) error {
			stage = "check_peer"
			if n >= maxChecks || ctx.Err() != nil || current.Err() != nil || !peer() {
				return ownerhttp.ErrUnavailable
			}
			n++
			if request.Action == ensure {
				stage = "verify_workload"
				if err := config.VerifyWorkload(current, route); err != nil {
					return err
				}
			}
			stage = "send_challenge"
			token, err := uuid.NewRandom()
			if err != nil {
				return ownerhttp.ErrUnavailable
			}
			line, err := send(reply{Binding: digest, Challenge: token.String()})
			if err != nil {
				return ownerhttp.ErrUnavailable
			}
			stage = "confirm_challenge"
			echo, err := in.ReadSlice('\n')
			if err != nil || !bytes.Equal(line, echo) || ctx.Err() != nil || current.Err() != nil || !peer() {
				return ownerhttp.ErrUnavailable
			}
			if dynamic {
				stage = "confirm_platform"
				if err := config.ConfirmProfile(current, route, request.Action == ensure); err != nil {
					return err
				}
				if ctx.Err() != nil || current.Err() != nil || !peer() {
					return ownerhttp.ErrUnavailable
				}
			}
			stage = "owner"
			return nil
		}

		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if err := check(ctx); err != nil {
			return
		}
		var result string
		if request.Action == ensure {
			result, err = owner.Ensure(ctx, route, check)
			if err != nil || !validUID(result) {
				return
			}
		} else {
			if err := owner.Retire(ctx, route, check); err != nil {
				return
			}
			result = "retired"
		}
		if err := check(ctx); err != nil {
			return
		}
		stage = "send_result"
		if _, err := send(reply{Binding: digest, Result: result}); err == nil {
			stage = "complete"
		}
	}), nil
}
