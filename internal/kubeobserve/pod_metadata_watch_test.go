// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func metadataWatchTestPod(event, revision, namespace, uid, fields string) string {
	return fmt.Sprintf(`{"type":%q,"object":{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1",`+
		`"metadata":{"name":"worker-a","namespace":%q,"uid":%q,"resourceVersion":%q,"creationTimestamp":"2026-12-05T12:00:00Z"%s}}}`+"\n",
		event, namespace, uid, revision, fields)
}

func metadataWatchTestBookmark(revision string) string {
	return fmt.Sprintf(`{"type":"BOOKMARK","object":{"kind":"PartialObjectMetadata","apiVersion":"meta.k8s.io/v1",`+
		`"metadata":{"resourceVersion":%q,"creationTimestamp":null}}}`+"\n", revision)
}

func TestPodMetadataWatchProofRequiresAnExplicitCoverageBoundary(t *testing.T) {
	const namespace = "account-a"
	const unrelatedLabels = `,"labels":{"iori.example/component":"other"}`
	const selectedLabels = `,"labels":{"iori.example/component":"worker"}`
	baseline := map[UID]struct{}{"original-uid": {}}
	selector := map[string]string{selectKey: selectValue}
	unrelated := func(rv string) string {
		return metadataWatchTestPod("MODIFIED", rv, namespace, "unrelated-uid", unrelatedLabels)
	}
	selected := func(rv string) string {
		return metadataWatchTestPod("ADDED", rv, namespace, "another-uid", selectedLabels)
	}

	for _, test := range []struct {
		name, stream string
		want         error
	}{
		{name: "covered by an unrelated later Pod update", stream: unrelated("199") + unrelated("200") + unrelated("201")},
		{name: "covered by a bookmark at the exact requested boundary", stream: metadataWatchTestBookmark("100") + unrelated("199") + metadataWatchTestBookmark("200")},
		{name: "covered by a valid unrelated unlabeled Pod", stream: metadataWatchTestPod("ADDED", "201", namespace, "unlabeled-uid", "")},
		{name: "ordinary event exactly at boundary cannot close proof", stream: unrelated("200"), want: ErrUnavailable},
		{name: "a later event in the same revision is still checked", stream: unrelated("200") + selected("200") + unrelated("201"), want: ErrPodCollectionChanged},
		{name: "new Pod enters selected set", stream: selected("199") + metadataWatchTestBookmark("200"), want: ErrPodCollectionChanged},
		{name: "original Pod loses every label", stream: metadataWatchTestPod("MODIFIED", "199", namespace, "original-uid", "") + unrelated("201"), want: ErrPodCollectionChanged},
		{name: "original Pod is deleted", stream: metadataWatchTestPod("DELETED", "199", namespace, "original-uid", unrelatedLabels) + unrelated("201"), want: ErrPodCollectionChanged},
		{name: "selected event after target still invalidates before proof", stream: selected("201"), want: ErrPodCollectionChanged},
		{name: "synthetic initial event", stream: unrelated("100") + unrelated("201"), want: ErrInvalidResponse},
		{name: "regressed ordinary event", stream: unrelated("199") + unrelated("198") + unrelated("201"), want: ErrInvalidResponse},
		{name: "regressed bookmark", stream: unrelated("199") + metadataWatchTestBookmark("198") + unrelated("201"), want: ErrInvalidResponse},
		{name: "early bookmark cannot close proof", stream: metadataWatchTestBookmark("199"), want: ErrUnavailable},
		{name: "watch status error invalidates later evidence", stream: `{"type":"ERROR","object":{"kind":"Status","apiVersion":"v1","code":410}}` + "\n" + unrelated("201"), want: ErrUnavailable},
		{name: "other event type", stream: strings.Replace(unrelated("201"), `"MODIFIED"`, `"UNKNOWN"`, 1), want: ErrInvalidResponse},
		{name: "other namespace cannot close proof", stream: metadataWatchTestPod("MODIFIED", "201", "account-b", "unrelated-uid", unrelatedLabels), want: ErrInvalidResponse},
		{name: "mixed negotiated kind cannot close proof", stream: unrelated("199") + strings.Replace(unrelated("201"), `"PartialObjectMetadata"`, `"Pod"`, 1), want: ErrInvalidResponse},
		{name: "other metadata version", stream: strings.Replace(unrelated("201"), `"meta.k8s.io/v1"`, `"meta.k8s.io/v1beta1"`, 1), want: ErrInvalidResponse},
		{name: "partial object with a Pod spec", stream: strings.Replace(unrelated("201"), `"metadata":`, `"spec":{},"metadata":`, 1), want: ErrInvalidResponse},
		{name: "missing name", stream: strings.Replace(unrelated("201"), `"name":"worker-a",`, "", 1), want: ErrInvalidResponse},
		{name: "missing namespace", stream: strings.Replace(unrelated("201"), `"namespace":"account-a",`, "", 1), want: ErrInvalidResponse},
		{name: "missing UID", stream: strings.Replace(unrelated("201"), `"uid":"unrelated-uid",`, "", 1), want: ErrInvalidResponse},
		{name: "missing revision", stream: strings.Replace(unrelated("201"), `"resourceVersion":"201",`, "", 1), want: ErrInvalidResponse},
		{name: "noncanonical revision", stream: unrelated("0201"), want: ErrInvalidResponse},
		{name: "malformed labels", stream: metadataWatchTestPod("MODIFIED", "201", namespace, "unrelated-uid", `,"labels":{"component":true}`), want: ErrInvalidResponse},
		{name: "null labels", stream: metadataWatchTestPod("MODIFIED", "201", namespace, "unrelated-uid", `,"labels":null`), want: ErrInvalidResponse},
		{name: "bookmark with object identity", stream: strings.Replace(metadataWatchTestBookmark("200"), `"metadata":{`, `"metadata":{"uid":"unrelated-uid",`, 1), want: ErrInvalidResponse},
		{name: "non-native event framing", stream: strings.TrimSuffix(unrelated("201"), "\n"), want: ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := readPodMetadataWatchProof(t.Context(), strings.NewReader(test.stream), 100, 200, namespace, selector, baseline); !errors.Is(err, test.want) {
				t.Fatalf("proof returned %v, want %v", err, test.want)
			}
		})
	}
}

func TestPodMetadataWatchProofBoundsAndCancellation(t *testing.T) {
	selector := map[string]string{selectKey: selectValue}
	early := metadataWatchTestBookmark("199")
	covered := metadataWatchTestBookmark("200")
	for _, stream := range []string{
		strings.Repeat(early, maxPodMetadataWatchEvents) + covered,
		strings.Repeat(" ", maxPodMetadataWatchLineBytes) + covered,
		strings.Repeat(strings.Repeat(" ", maxPodMetadataWatchLineBytes-1024)+early, 5) + covered,
	} {
		if err := readPodMetadataWatchProof(t.Context(), strings.NewReader(stream), 100, 200, "account-a", selector, nil); !errors.Is(err, ErrLimit) {
			t.Fatalf("proof exceeded a configured bound: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := readPodMetadataWatchProof(ctx, strings.NewReader(covered), 100, 200, "account-a", selector, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled proof returned %v", err)
	}
}
