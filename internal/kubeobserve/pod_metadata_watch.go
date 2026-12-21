// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"unicode/utf8"

	"github.com/PRO-Robotech/corelib/validate/nameform"
)

const (
	maxPodMetadataWatchBytes     = 256 << 10
	maxPodMetadataWatchLineBytes = 64 << 10
	maxPodMetadataWatchEvents    = 256
)

type podMetadataWatchEvent struct {
	revision uint64
	bookmark bool
	uid      UID
	labels   podLabels
}

// readPodMetadataWatchProof consumes an exact-start watch of every Pod in
// the pinned namespace. Originally selected UIDs detect objects that stop
// matching the label selector before their next event reaches the client.
func readPodMetadataWatchProof(ctx context.Context, source io.Reader, first, last uint64,
	namespace string, selector map[string]string, originallySelected map[UID]struct{},
) error {
	if first == 0 || first >= last || !nameform.OK(namespace) || len(selector) == 0 {
		return ErrInvalidResponse
	}
	reader := bufio.NewReaderSize(io.LimitReader(source, maxPodMetadataWatchBytes+1), maxPodMetadataWatchLineBytes+1)
	defer func() {
		remaining, _ := reader.Peek(reader.Buffered())
		clear(remaining)
	}()
	read, previous := 0, first
	for range maxPodMetadataWatchEvents {
		if ctx.Err() != nil {
			return unavailable(ctx)
		}
		line, err := reader.ReadSlice('\n')
		read += len(line)
		if err == bufio.ErrBufferFull || read > maxPodMetadataWatchBytes {
			clear(line)
			return ErrLimit
		}
		if err != nil {
			clear(line)
			return unavailable(ctx)
		}
		event, err := decodePodMetadataWatchEvent(line, namespace)
		clear(line)
		if err != nil {
			return err
		}
		if event.revision < previous || !event.bookmark && event.revision <= first {
			return ErrInvalidResponse
		}
		if !event.bookmark {
			_, selected := originallySelected[event.uid]
			if selected || matchesLabels(event.labels, selector) {
				return ErrPodCollectionChanged
			}
		}
		// An ordinary event at the target revision can be followed by
		// another event from the same transaction. A bookmark explicitly
		// confirms that its entire revision has already been delivered.
		if event.revision > last || event.bookmark && event.revision == last {
			if ctx.Err() != nil {
				return unavailable(ctx)
			}
			return nil
		}
		previous = event.revision
	}
	return ErrLimit
}

func decodePodMetadataWatchEvent(raw []byte, namespace string) (podMetadataWatchEvent, error) {
	var eventType string
	var object json.RawMessage
	if !utf8.Valid(raw) || readMembers(raw, func(key string, value json.RawMessage) error {
		switch key {
		case "type":
			return json.Unmarshal(value, &eventType)
		case "object":
			return json.Unmarshal(value, &object)
		default:
			return ErrInvalidResponse
		}
	}) != nil || len(object) == 0 {
		return podMetadataWatchEvent{}, ErrInvalidResponse
	}
	var event podMetadataWatchEvent
	switch eventType {
	case "ADDED", "MODIFIED", "DELETED":
	case "BOOKMARK":
		event.bookmark = true
	case "ERROR":
		return podMetadataWatchEvent{}, ErrUnavailable
	default:
		return podMetadataWatchEvent{}, ErrInvalidResponse
	}
	var kind, version string
	var metadata json.RawMessage
	if readMembers(object, func(key string, value json.RawMessage) error {
		switch key {
		case "kind":
			return json.Unmarshal(value, &kind)
		case "apiVersion":
			return json.Unmarshal(value, &version)
		case "metadata":
			return json.Unmarshal(value, &metadata)
		default:
			return ErrInvalidResponse
		}
	}) != nil || kind != "PartialObjectMetadata" || version != "meta.k8s.io/v1" {
		return podMetadataWatchEvent{}, ErrInvalidResponse
	}
	var resourceVersion string
	if event.bookmark {
		if readMembers(metadata, func(key string, value json.RawMessage) error {
			switch key {
			case "resourceVersion":
				return json.Unmarshal(value, &resourceVersion)
			case "creationTimestamp":
				if bytes.Equal(value, []byte("null")) {
					return nil
				}
			}
			return ErrInvalidResponse
		}) != nil {
			return podMetadataWatchEvent{}, ErrInvalidResponse
		}
	} else {
		var name, seenNamespace string
		if readObject(metadata, map[string]any{
			"name": &name, "namespace": &seenNamespace, "uid": &event.uid, "resourceVersion": &resourceVersion, "labels": &event.labels,
		}) != nil || !dnsSubdomain(name) || seenNamespace != namespace || !visibleASCII(string(event.uid), 512) {
			return podMetadataWatchEvent{}, ErrInvalidResponse
		}
		for key, value := range event.labels {
			if !validMetadataKey(key) || value != "" && !labelName.MatchString(value) {
				return podMetadataWatchEvent{}, ErrInvalidResponse
			}
		}
	}
	revision, ok := positivePodWatchRevision(resourceVersion)
	if !ok {
		return podMetadataWatchEvent{}, ErrInvalidResponse
	}
	event.revision = revision
	return event, nil
}
