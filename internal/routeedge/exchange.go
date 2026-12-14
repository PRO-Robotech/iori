// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package routeedge

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpguts"
)

const (
	// RequestIDHeader carries the edge-generated dispatch ID.
	RequestIDHeader = "Iori-Request-Id"
	maxReplyHeaders = 64 << 10
)

var (
	errInvalidRequest     = errors.New("invalid HTTP request")
	errRequestTooLarge    = errors.New("HTTP request body too large")
	errUnsupportedRequest = errors.New("unsupported HTTP request")
	errUpstream           = errors.New("upstream HTTP exchange failed")
)

type httpReply struct {
	status  int
	headers http.Header
	body    []byte
}

func prepareRequest(req *http.Request, maxBody int64) (*http.Request, error) {
	if req == nil || req.URL == nil || maxBody < 0 || maxBody == math.MaxInt64 ||
		!httpguts.ValidHeaderFieldName(req.Method) || !validRequestHost(req.Host) {
		return nil, errInvalidRequest
	}
	if strings.EqualFold(req.Method, http.MethodConnect) || req.URL.Path == "*" {
		return nil, errUnsupportedRequest
	}
	if !validRequestTarget(req) {
		return nil, errInvalidRequest
	}
	headers, valid := canonicalHeaders(req.Header)
	if !valid {
		return nil, errInvalidRequest
	}
	options, valid := connectionOptions(headers)
	if !valid {
		return nil, errInvalidRequest
	}
	if headers["Upgrade"] != nil || options["Upgrade"] ||
		headers["Trailer"] != nil || len(req.Trailer) != 0 {
		return nil, errUnsupportedRequest
	}
	if expect := headers["Expect"]; len(expect) != 0 &&
		(len(expect) != 1 || !strings.EqualFold(strings.TrimSpace(expect[0]), "100-continue")) {
		return nil, errUnsupportedRequest
	}
	if !validRequestFraming(req, headers) {
		return nil, errInvalidRequest
	}
	if req.ContentLength > maxBody {
		return nil, errRequestTooLarge
	}
	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(io.LimitReader(req.Body, maxBody+1))
		if err != nil {
			return nil, errInvalidRequest
		}
	}
	if int64(len(body)) > maxBody {
		return nil, errRequestTooLarge
	}
	if len(req.Trailer) != 0 {
		return nil, errUnsupportedRequest
	}
	if req.ContentLength >= 0 && int64(len(body)) != req.ContentLength {
		return nil, errInvalidRequest
	}

	sanitizeHeaders(headers, options)
	for _, name := range []string{"Host", "Content-Length", "Expect"} {
		headers.Del(name)
	}
	if _, present := headers["User-Agent"]; !present {
		// Request.Write supplies its own User-Agent when the field is absent.
		headers.Set("User-Agent", "")
	}
	out := &http.Request{
		Method: req.Method,
		URL: &url.URL{
			Path: req.URL.Path, RawPath: req.URL.RawPath,
			RawQuery: req.URL.RawQuery, ForceQuery: req.URL.ForceQuery,
		},
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Host: req.Host, Header: headers, ContentLength: int64(len(body)), Close: true,
	}
	if len(body) != 0 {
		out.Body = io.NopCloser(bytes.NewReader(body))
	}
	return out.WithContext(req.Context()), nil
}

func validRequestHost(host string) bool {
	authority, err := url.Parse("//" + host)
	return err == nil && httpguts.ValidHostHeader(host) && authority.Hostname() != "" &&
		authority.Host == host && authority.String() == "//"+host
}

func validRequestTarget(req *http.Request) bool {
	target := req.URL
	if target.Scheme != "" || target.Host != "" || target.Opaque != "" || target.User != nil ||
		target.Fragment != "" || target.RawFragment != "" || !strings.HasPrefix(target.Path, "/") ||
		(target.RawPath != "" && target.EscapedPath() != target.RawPath) {
		return false
	}
	wire := target.RequestURI()
	if strings.HasPrefix(wire, "//") || strings.ContainsAny(wire, "\\#") ||
		(req.RequestURI != "" && req.RequestURI != wire) {
		return false
	}
	for i := range len(wire) {
		if wire[i] < '!' || wire[i] > '~' {
			return false
		}
	}
	return true
}

func validRequestFraming(req *http.Request, headers http.Header) bool {
	if req.ContentLength < -1 || headers["Transfer-Encoding"] != nil {
		return false
	}
	lengths := headers["Content-Length"]
	if len(req.TransferEncoding) != 0 {
		return len(req.TransferEncoding) == 1 && req.TransferEncoding[0] == "chunked" &&
			req.ContentLength == -1 && len(lengths) == 0
	}
	if len(lengths) == 0 {
		return true
	}
	length, err := strconv.ParseUint(strings.TrimSpace(lengths[0]), 10, 63)
	return err == nil && len(lengths) == 1 && int64(length) == req.ContentLength
}

func exchange(conn net.Conn, req *http.Request, maxBody int64) (httpReply, error) {
	if maxBody < 0 || maxBody == math.MaxInt64 || req.Write(conn) != nil {
		return httpReply{}, errUpstream
	}
	var original bytes.Buffer
	limited := &io.LimitedReader{R: io.TeeReader(conn, &original), N: maxReplyHeaders}
	reader := bufio.NewReader(limited)
	resp, err := http.ReadResponse(reader, req)
	if err != nil || resp.ProtoMajor != 1 || resp.ProtoMinor > 1 ||
		resp.StatusCode < 200 || resp.StatusCode > 599 {
		return httpReply{}, errUpstream
	}
	// ReadResponse normalizes transfer headers. Check the original bounded
	// header for framing ambiguity before enabling reads beyond that boundary.
	originalHeader := textproto.NewReader(bufio.NewReader(&original))
	if _, err := originalHeader.ReadLine(); err != nil {
		return httpReply{}, errUpstream
	}
	raw, err := originalHeader.ReadMIMEHeader()
	if err != nil || raw["Trailer"] != nil || (raw["Transfer-Encoding"] != nil &&
		(raw["Content-Length"] != nil || resp.ProtoMinor != 1)) {
		return httpReply{}, errUpstream
	}
	// Keep the same buffered reader and body framing, including any body bytes
	// that were read together with the response headers.
	limited.R = conn
	limited.N = math.MaxInt64

	options, valid := connectionOptions(http.Header(raw))
	if !valid {
		return httpReply{}, errUpstream
	}
	headers, valid := canonicalHeaders(resp.Header)
	if !valid {
		return httpReply{}, errUpstream
	}
	sanitizeHeaders(headers, options)
	result := httpReply{status: resp.StatusCode, headers: headers}
	switch {
	case resp.StatusCode == http.StatusNoContent:
		if raw["Content-Length"] != nil || raw["Transfer-Encoding"] != nil {
			return httpReply{}, errUpstream
		}
		result.headers.Del("Content-Length")
		return result, nil
	case req.Method == http.MethodHead || resp.StatusCode == http.StatusNotModified:
		return result, nil
	}
	if resp.ContentLength > maxBody || (resp.ContentLength < 0 && len(resp.TransferEncoding) == 0) {
		return httpReply{}, errUpstream
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(resp.Trailer) != 0 || int64(len(body)) > maxBody ||
		(resp.ContentLength >= 0 && int64(len(body)) != resp.ContentLength) ||
		(resp.StatusCode == http.StatusResetContent && len(body) != 0) {
		return httpReply{}, errUpstream
	}
	if err := resp.Body.Close(); err != nil {
		return httpReply{}, errUpstream
	}
	result.body = body
	return result, nil
}

func canonicalHeaders(source http.Header) (http.Header, bool) {
	headers := make(http.Header, len(source))
	for name, values := range source {
		if !httpguts.ValidHeaderFieldName(name) {
			return nil, false
		}
		key := http.CanonicalHeaderKey(name)
		for _, value := range values {
			if !httpguts.ValidHeaderFieldValue(value) {
				return nil, false
			}
			headers[key] = append(headers[key], value)
		}
	}
	return headers, true
}

func connectionOptions(headers http.Header) (map[string]bool, bool) {
	options := make(map[string]bool)
	for _, entry := range headers.Values("Connection") {
		for field := range strings.SplitSeq(entry, ",") {
			field = strings.Trim(field, " \t")
			if field == "" {
				continue
			}
			if !httpguts.ValidHeaderFieldName(field) {
				return nil, false
			}
			options[http.CanonicalHeaderKey(field)] = true
		}
	}
	return options, true
}

func sanitizeHeaders(headers http.Header, options map[string]bool) {
	for name := range options {
		headers.Del(name)
	}
	for _, name := range []string{
		"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
		"Forwarded", RequestIDHeader,
	} {
		headers.Del(name)
	}
	for name := range headers {
		if strings.HasPrefix(name, "X-Forwarded-") {
			delete(headers, name)
		}
	}
}
