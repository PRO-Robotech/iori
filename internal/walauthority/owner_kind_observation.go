// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package walauthority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	maxWALObservationBytes = 4 << 10
	observationVerified    = "verified"
	observationUnavailable = "unavailable"
)

type kindObservationIntent struct {
	Challenge string          `json:"challenge"`
	ExpiresAt int64           `json:"expiresAt"`
	Request   json.RawMessage `json:"request"`
}

type kindObservationReply struct {
	IntentSHA256 string          `json:"intentSha256"`
	Result       string          `json:"result"`
	Response     json.RawMessage `json:"response,omitempty"`
}

// NewKindPublicationAPI serves the existing Kind WAL API through a single
// observation per authorized request. The observe callback exchanges the
// intent with the installed controller over its authenticated pull channel.
func NewKindPublicationAPI(ctx context.Context, config OwnerConfig, observe func(context.Context, []byte) ([]byte, error)) (http.Handler, error) {
	if ctx == nil || ctx.Err() != nil || config.Profile != ProfileKindSingleNode || observe == nil {
		return nil, errInvalidConfig
	}
	api, err := newWALPublication(config)
	if err != nil {
		return nil, err
	}
	api.lifetime = ctx
	api.respond = func(ctx context.Context, packet wireRequest) ([]byte, error) {
		return exchangeKindObservation(ctx, packet, observe)
	}
	return api, nil
}

// NewKindObservationController starts the installed Kind backend and readiness
// loop. The returned callback answers only the observation framed by the
// authenticated pull transport. Release stops readiness and closes the backend.
func NewKindObservationController(ctx context.Context, installationID string, timeout time.Duration,
	open func(context.Context) (AdmissionReader, StreamObserver, func() error, error),
) (func(context.Context, []byte) ([]byte, error), func() error, error) {
	owner, closeBackend, err := newKindVerificationEngine(ctx, installationID, timeout, open)
	if err != nil {
		return nil, nil, err
	}
	return owner.answerKindObservation, owner.startReadiness(ctx, closeBackend), nil
}

func exchangeKindObservation(ctx context.Context, packet wireRequest, observe func(context.Context, []byte) ([]byte, error)) ([]byte, error) {
	deadline, bounded := ctx.Deadline()
	if !bounded || verificationExpired(ctx) {
		return nil, errUnavailable
	}
	challenge, err := uuid.NewRandom()
	if err != nil {
		return nil, err
	}
	request := packet
	encodeObservationPrimary(&request.Primary)
	payload, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	intent, err := json.Marshal(kindObservationIntent{Challenge: challenge.String(), ExpiresAt: deadline.UnixNano(), Request: payload})
	if err != nil || !validWALObservationLine(intent) {
		return nil, errInvalidResponse
	}
	// The digest binds the challenge, deadline and every request field. Keep
	// it local to this exchange so a previous result cannot satisfy this call.
	binding := kindObservationBinding(intent)
	started := time.Now()
	raw, err := observe(ctx, intent)
	if err != nil {
		return nil, err
	}
	var reply kindObservationReply
	if !validWALObservationLine(raw) || decodeObjectWithOptionalKey(raw, &reply, "response", "intentSha256", "result") != nil ||
		reply.IntentSHA256 != binding {
		return nil, errInvalidResponse
	}
	switch {
	case reply.Result == observationUnavailable && len(reply.Response) == 0 && packet.Phase != readinessPhase:
		return nil, errUnavailable
	case reply.Result == observationVerified && len(reply.Response) != 0:
		return kindObservationBody(reply.Response, packet, started)
	default:
		return nil, errInvalidResponse
	}
}

func (o *walVerification) answerKindObservation(ctx context.Context, raw []byte) ([]byte, error) {
	var intent kindObservationIntent
	if !validWALObservationLine(raw) || decodeObject(raw, &intent, "challenge", "expiresAt", "request") != nil {
		return nil, errInvalidResponse
	}
	challenge, err := uuid.Parse(intent.Challenge)
	if err != nil || challenge.Variant() != uuid.RFC4122 || challenge.Version() != 4 || challenge.String() != intent.Challenge {
		return nil, errInvalidResponse
	}
	deadline, now := time.Unix(0, intent.ExpiresAt), time.Now()
	if !now.Before(deadline) || deadline.After(now.Add(maxTimeout+clockSkew)) {
		return nil, errUnavailable
	}
	packet, valid := decodeWALRequestFields(intent.Request)
	if !valid || packet.InstallationID != o.installationID || !decodeObservationPrimary(&packet.Primary) || packet.Primary.standbyName() == "" {
		return nil, errInvalidResponse
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	ctx, stopTimeout := context.WithTimeout(ctx, o.timeout)
	defer stopTimeout()
	stopShutdown := context.AfterFunc(o.kindBackend.ctx, cancel)
	defer stopShutdown()
	if verificationExpired(ctx) || o.kindBackend.ctx.Err() != nil {
		return nil, errUnavailable
	}
	reply := kindObservationReply{IntentSHA256: kindObservationBinding(raw), Result: observationVerified}
	if packet.Phase == readinessPhase {
		reply.Response, err = json.Marshal(o.readReadiness(ctx, packet))
	} else if observed, verified := o.verify(ctx, packet); verified {
		encodeObservationPrimary(&observed.Approval.Primary)
		reply.Response, err = json.Marshal(observed)
	} else {
		reply.Result = observationUnavailable
	}
	if err != nil {
		return nil, err
	}
	result, err := json.Marshal(reply)
	if err != nil || !validWALObservationLine(result) || verificationExpired(ctx) || o.kindBackend.ctx.Err() != nil {
		return nil, errUnavailable
	}
	return result, nil
}

func kindObservationBinding(intent []byte) string {
	digest := sha256.Sum256(intent)
	return hex.EncodeToString(digest[:])
}

func validWALObservationLine(raw []byte) bool {
	return len(raw) != 0 && len(raw) <= maxWALObservationBytes && utf8.Valid(raw) && !bytes.ContainsAny(raw, "\r\n")
}

// PostgreSQL can pad the setting with whitespace that JSON escapes to several
// times its original length. The observation line carries the exact setting in
// base64 so even a valid maximally escaped public request fits the transport.
func encodeObservationPrimary(primary *wirePrimary) {
	primary.SynchronousStandbyNames = base64.RawURLEncoding.EncodeToString([]byte(primary.SynchronousStandbyNames))
}

func decodeObservationPrimary(primary *wirePrimary) bool {
	encoded := primary.SynchronousStandbyNames
	if len(encoded) > base64.RawURLEncoding.EncodedLen(maxStandbySettingBytes) {
		return false
	}
	setting, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || base64.RawURLEncoding.EncodeToString(setting) != encoded {
		return false
	}
	primary.SynchronousStandbyNames = string(setting)
	return true
}

func kindObservationBody(raw []byte, packet wireRequest, started time.Time) ([]byte, error) {
	now := time.Now()
	if packet.Phase == readinessPhase {
		reply, err := decodeReadinessResponse(raw, packet, ProfileKindSingleNode)
		if err != nil {
			return nil, err
		}
		if reply.Status == primaryUnavailable && reply.ObservedAt == "" {
			return raw, nil
		}
		observed, err := time.Parse(time.RFC3339Nano, reply.ObservedAt)
		if err != nil || !utcInstant.MatchString(reply.ObservedAt) || observed.After(now.Add(clockSkew)) ||
			!now.Before(observed.Add(readinessMaxAge+clockSkew)) ||
			(reply.Status != readinessReady && reply.Status != durabilityUnavailable) {
			return nil, errInvalidResponse
		}
		return raw, nil
	}

	reply, err := decodeResponse(raw, packet.Phase, ProfileKindSingleNode)
	if err != nil || !decodeObservationPrimary(&reply.Approval.Primary) || reply.Approval.generation(ProfileKindSingleNode) == 0 ||
		reply.Version != packet.Version || reply.RequestID != packet.RequestID || reply.InstallationID != packet.InstallationID || reply.Phase != packet.Phase || !reply.matchesCLILogin(packet, now) {
		return nil, errInvalidResponse
	}
	observed, err := time.Parse(time.RFC3339Nano, reply.ObservedAt)
	if err != nil || !utcInstant.MatchString(reply.ObservedAt) || observed.Before(started.Add(-clockSkew)) || observed.After(now.Add(clockSkew)) {
		return nil, errInvalidResponse
	}
	serving := reply.Approval.Primary
	if reply.ServingAddress != nil {
		if !validKindAddressChange(serving.ServerAddress, *reply.ServingAddress) {
			return nil, errInvalidResponse
		}
		serving.ServerAddress = *reply.ServingAddress
	}
	if serving != packet.Primary || confirmsWAL(packet.Phase) &&
		(reply.Approval.Generation != packet.Generation || reply.Approval.Standby.Channel != packet.StandbyChannel ||
			!reply.Flush.proves(reply.Approval, parseLSN(packet.InsertLSN))) {
		return nil, errInvalidResponse
	}
	return json.Marshal(reply)
}
