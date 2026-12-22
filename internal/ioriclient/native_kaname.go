// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
)

// ErrNativeKanameRequestDenied means the verified Kaname endpoint rejected a
// mutation at the authentication or authorization gate.
var ErrNativeKanameRequestDenied = errors.New("Kaname rejected the mutation credential or permission")

func (c *ChildRegistrationClient) nativeKanameCredential(ctx context.Context, expectedSubjectID string) (Credential, error) {
	if !registrationUser(expectedSubjectID) {
		return Credential{}, inputError("Kaname request requires the verified user")
	}
	credential, err := c.credentials(ctx)
	if ctx.Err() != nil {
		return Credential{}, ctx.Err()
	}
	if err != nil || credential.SubjectID != expectedSubjectID || !kanameID.MatchString(credential.ClientID) ||
		len(credential.Bearer) > 16<<10 || !compactJWT.MatchString(credential.Bearer) {
		return Credential{}, &requestError{message: "Kaname registration credential verification failed", code: 3, cause: err}
	}
	return credential, nil
}

func (c *ChildRegistrationClient) nativeKanameJSON(ctx context.Context, method, path string, body []byte, credential Credential, limit int) ([]byte, ResponseMeta, error) {
	return nativeKanameRequestJSON(ctx, c.origin, c.transport, method, path, body, credential.Bearer, limit)
}

func nativeKanameRequestJSON(ctx context.Context, endpoint url.URL, transport http.RoundTripper,
	method, path string, body []byte, bearer string, limit int,
) ([]byte, ResponseMeta, error) {
	return nativeKanameRequestJSONWithOrigin(ctx, endpoint, transport, method, path, body, bearer, "", limit)
}

func nativeKanameRequestJSONWithOrigin(ctx context.Context, endpoint url.URL, transport http.RoundTripper,
	method, path string, body []byte, bearer, origin string, limit int,
) ([]byte, ResponseMeta, error) {
	endpoint.Path = path
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, ResponseMeta{}, inputError("cannot build Kaname request")
	}
	req.GetBody = nil
	req.Close = true
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/json")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	mutation := method != http.MethodGet
	response, err := transport.RoundTrip(req)
	if err != nil {
		return nil, ResponseMeta{Failure: ResponseTransportFailure}, transportError(err, mutation)
	}
	defer response.Body.Close()
	meta := responseMetadata(response.Header, response.StatusCode)
	if response.StatusCode != http.StatusOK {
		return nil, meta, nativeKanameStatusError(response.StatusCode, mutation)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || response.Header.Get("Content-Encoding") != "" {
		return nil, meta, invalidNativeKanameReply(mutation)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil {
		clear(raw)
		meta.Failure = ResponseBodyFailure
		return nil, meta, transportError(err, mutation)
	}
	if len(raw) > limit {
		clear(raw)
		return nil, meta, invalidNativeKanameReply(mutation)
	}
	return raw, meta, nil
}

func nativeKanameStatusError(status int, mutation bool) error {
	var denied error
	if mutation {
		denied = ErrNativeKanameRequestDenied
	}
	switch status {
	case http.StatusBadRequest:
		return inputError("Kaname rejected the request")
	case http.StatusUnauthorized:
		return &requestError{message: "Kaname rejected the credential", code: 3, cause: denied}
	case http.StatusForbidden:
		return &requestError{message: "Kaname denied the request", code: 4, cause: denied}
	case http.StatusNotFound:
		return &requestError{message: "Kaname resource was not found", code: 5}
	case http.StatusConflict:
		return &requestError{message: "Kaname reported a conflict", code: 6}
	case http.StatusTooManyRequests:
		return &requestError{message: "Kaname limited the request", code: 10}
	default:
		if mutation {
			return ambiguousMutation()
		}
		return protocolError("Kaname request failed")
	}
}

func invalidNativeKanameReply(mutation bool) error {
	if mutation {
		return ambiguousMutation()
	}
	return protocolError("invalid Kaname response")
}
