// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
	"unicode/utf8"
)

const (
	maxPodContinuityTime   = 7 * time.Second
	maxExactPodRevisionGap = 8
	minPodWatchServerTTL   = 3 * time.Second
	maxPodWatchServerTTL   = 4 * time.Second
	maxPodWatchBytes       = 128 << 10
	maxPodWatchLineBytes   = 32 << 10
	maxPodWatchEvents      = 32
)

var ErrPodCollectionChanged = fmt.Errorf("%w: selected Pod collection changed", ErrUnavailable)

// ProvePodCollectionUnchanged checks for changes to the installed namespaced
// label selection from the first complete LIST through the second complete
// LIST. Call only for a native Pod collection with monotonically increasing
// decimal revisions. Both inputs must come from this reader's complete LISTs.
// Gaps of up to eight revisions use a complete Exact LIST at each revision.
// Larger gaps use an exact-start watch. Both paths have a seven-second bound
// and the caller's earlier deadline. The watch server timeout is three to four
// seconds so a native cacher can send its pre-timeout bookmark.
func (r *Reader) ProvePodCollectionUnchanged(ctx context.Context, from, through ResourceVersion) error {
	if r == nil || r.http == nil {
		return ErrInvalidConfig
	}
	if ctx.Err() != nil {
		return unavailable(ctx)
	}
	first, firstOK := positivePodWatchRevision(string(from))
	last, lastOK := positivePodWatchRevision(string(through))
	if !firstOK || !lastOK || first > last {
		return ErrInvalidResponse
	}
	if first == last {
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, maxPodContinuityTime)
	defer cancel()
	credential, err := readCredential(ctx, r.credentials)
	if err != nil {
		return err
	}
	if last-first <= maxExactPodRevisionGap {
		return r.proveExactPodListsUnchanged(ctx, credential, from, first, last)
	}
	deadline, _ := ctx.Deadline()
	serverTTL := min(maxPodWatchServerTTL, time.Until(deadline)).Truncate(time.Second)
	if serverTTL < minPodWatchServerTTL {
		return unavailable(ctx)
	}
	endpoint := r.endpoint
	endpoint.RawQuery = url.Values{
		"watch": {"true"}, "allowWatchBookmarks": {"true"}, "labelSelector": {r.selector},
		"resourceVersion": {string(from)}, "timeoutSeconds": {strconv.FormatInt(int64(serverTTL/time.Second), 10)},
	}.Encode()
	req, err := kubernetesJSONRequest(ctx, endpoint, credential)
	if err != nil {
		return err
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return unavailable(ctx)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return unavailable(ctx)
	}
	if !kubernetesJSONContent(resp) {
		return ErrInvalidResponse
	}
	return readPodWatchProof(ctx, resp.Body, first, last)
}

func (r *Reader) proveExactPodListsUnchanged(ctx context.Context, credential string, from ResourceVersion, first, last uint64) error {
	baseline, err := r.list(ctx, credential, from)
	if err != nil {
		return err
	}
	versions := make(map[UID]ResourceVersion, len(baseline.Pods))
	for _, pod := range baseline.Pods {
		versions[pod.UID] = pod.ResourceVersion
	}
	for revision := first + 1; ; revision++ {
		current, err := r.list(ctx, credential, ResourceVersion(strconv.FormatUint(revision, 10)))
		if err != nil {
			return err
		}
		if len(current.Pods) != len(versions) {
			return ErrPodCollectionChanged
		}
		for _, pod := range current.Pods {
			if versions[pod.UID] != pod.ResourceVersion {
				return ErrPodCollectionChanged
			}
		}
		if revision == last {
			return nil
		}
	}
}

func positivePodWatchRevision(raw string) (uint64, bool) {
	if len(raw) == 0 || len(raw) > 20 || raw[0] < '1' || raw[0] > '9' {
		return 0, false
	}
	value, err := strconv.ParseUint(raw, 10, 64)
	return value, err == nil
}

func readPodWatchProof(ctx context.Context, source io.Reader, first, last uint64) error {
	reader := bufio.NewReaderSize(io.LimitReader(source, maxPodWatchBytes+1), maxPodWatchLineBytes+1)
	defer func() {
		remaining, _ := reader.Peek(reader.Buffered())
		clear(remaining)
	}()
	read, previous := 0, first
	for range maxPodWatchEvents {
		if ctx.Err() != nil {
			return unavailable(ctx)
		}
		line, err := reader.ReadSlice('\n')
		read += len(line)
		if err == bufio.ErrBufferFull || read > maxPodWatchBytes {
			clear(line)
			return ErrLimit
		}
		if err != nil {
			clear(line)
			return unavailable(ctx)
		}
		revision, err := podWatchBookmark(line)
		clear(line)
		if err != nil {
			return err
		}
		if revision < previous {
			return ErrInvalidResponse
		}
		if revision >= last {
			if ctx.Err() != nil {
				return unavailable(ctx)
			}
			return nil
		}
		previous = revision
	}
	return ErrLimit
}

func podWatchBookmark(raw []byte) (uint64, error) {
	var event string
	var object json.RawMessage
	if !utf8.Valid(raw) || readObject(raw, map[string]any{"type": &event, "object": &object}) != nil {
		return 0, ErrInvalidResponse
	}
	// The exact-start watch has no initial Added events. Any object event
	// changes the selection or one of its objects. An ERROR invalidates it.
	switch event {
	case "ADDED", "MODIFIED", "DELETED":
		return 0, ErrPodCollectionChanged
	case "ERROR":
		return 0, ErrUnavailable
	case "BOOKMARK":
	default:
		return 0, ErrInvalidResponse
	}
	var kind, version string
	var metadata, spec, status json.RawMessage
	if readObject(object, map[string]any{
		"kind": &kind, "apiVersion": &version, "metadata": &metadata, "spec": &spec, "status": &status,
	}) != nil || kind != "Pod" || version != "v1" || !emptyPodBookmarkFields(spec, status) {
		return 0, ErrInvalidResponse
	}
	var resourceVersion string
	if readMembers(metadata, func(key string, value json.RawMessage) error {
		switch key {
		case "resourceVersion":
			if json.Unmarshal(value, &resourceVersion) == nil {
				return nil
			}
		case "creationTimestamp":
			if bytes.Equal(value, []byte("null")) {
				return nil
			}
		}
		return ErrInvalidResponse
	}) != nil {
		return 0, ErrInvalidResponse
	}
	revision, ok := positivePodWatchRevision(resourceVersion)
	if !ok {
		return 0, ErrInvalidResponse
	}
	return revision, nil
}

func emptyPodBookmarkFields(spec, status json.RawMessage) bool {
	// The Pod serializer can include the zero-value spec and status even
	// when only metadata.resourceVersion is populated.
	if len(spec) != 0 && readMembers(spec, func(key string, value json.RawMessage) error {
		if key == "containers" && bytes.Equal(value, []byte("null")) {
			return nil
		}
		return ErrInvalidResponse
	}) != nil {
		return false
	}
	return len(status) == 0 || readMembers(status, func(string, json.RawMessage) error { return ErrInvalidResponse }) == nil
}
