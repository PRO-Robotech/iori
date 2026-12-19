// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

func fixtureProjection(t *testing.T) (*Projected, func([]byte, os.FileMode)) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "registry.json")
	if err := os.Symlink("..data/registry.json", path); err != nil {
		t.Fatal(err)
	}
	counter := 0
	return &Projected{path: path}, func(data []byte, mode os.FileMode) {
		t.Helper()
		counter++
		name := "..volume-" + strconv.Itoa(counter)
		dst := filepath.Join(dir, name)
		if err := os.Mkdir(dst, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, "registry.json"), data, mode); err != nil {
			t.Fatal(err)
		}
		tmp := filepath.Join(dir, "..data_tmp")
		if err := os.Symlink(name, tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, "..data")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProjectedTracksKubeletAndRejectsRegressions(t *testing.T) {
	p, swap := fixtureProjection(t)
	unavailable := func(want error) {
		t.Helper()
		if current, err := p.Read(); current != nil || !errors.Is(err, want) {
			t.Fatalf("served invalid projection %v, error %v", current != nil, err)
		}
	}
	read := func() *Registry {
		t.Helper()
		current, err := p.Read()
		if err != nil || current == nil {
			t.Fatalf("cannot read current projection: %v", err)
		}
		return current
	}
	unavailable(ErrInvalid)
	empty := New()
	binding := fixtureBinding(1)
	published, tenant := publish(t, empty, binding)
	swap(encode(t, published), 0444)
	snapshot := read()
	if _, ok := lookup(snapshot, binding); !ok || read() != snapshot {
		t.Fatal("did not retain one immutable copy of the observed route")
	}
	for _, data := range [][]byte{nil, []byte("{"), make([]byte, MaxBytes)} {
		swap(data, 0444)
		unavailable(ErrInvalid)
	}
	swap(encode(t, published), 0644)
	unavailable(ErrInvalid)
	swap(encode(t, empty), 0444)
	unavailable(ErrStale)
	swap(encode(t, mustUpsert(t, empty, binding, Tenant{AccountID: 100, ProjectID: 100})), 0444)
	unavailable(ErrStale)
	newer := binding
	newer.GatewayGeneration += 2
	newer.Revision.Revision += 2
	advanced := mustUpsert(t, published, newer, tenant)
	swap(encode(t, advanced), 0444)
	if route, ok := lookup(read(), newer); !ok || route.ManagedHTTPSAccessLogBinding != newer {
		t.Fatal("lost a newer route after skipping a version")
	}
	swap(encode(t, published), 0444)
	unavailable(ErrStale)
	retired, err := advanced.Revoke(newer.Digest, newer.HTTPRoute.UID, newer.Revision)
	if err != nil {
		t.Fatal(err)
	}
	swap(encode(t, retired), 0444)
	if _, ok := lookup(read(), newer); ok {
		t.Fatal("revoked route remains visible")
	}
	swap(encode(t, advanced), 0444)
	unavailable(ErrStale)
	swap(encode(t, retired), 0444)
	assertTenant(t, read(), newer, tenant)
}

func TestProjectedConcurrentReadersDuringVolumeSwap(t *testing.T) {
	p, swap := fixtureProjection(t)
	binding := fixtureBinding(2)
	live, _ := publish(t, New(), binding)
	retired, err := live.Revoke(binding.Digest, binding.HTTPRoute.UID, binding.Revision)
	if err != nil {
		t.Fatal(err)
	}
	swap(encode(t, live), 0444)
	if _, err := p.Read(); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			<-start
			for range 10 {
				if snapshot, err := p.Read(); err != nil || snapshot == nil {
					t.Errorf("non-atomic projection: %v", err)
					return
				}
			}
		})
	}
	close(start)
	swap(encode(t, retired), 0444)
	wg.Wait()
	snapshot, err := p.Read()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := lookup(snapshot, binding); ok {
		t.Fatal("readers returned a retired route after the volume switch")
	}
}
