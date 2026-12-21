// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
)

const (
	jobObservedNamespaces        = 16
	jobSubscriptionsPerNamespace = 32
)

// Only the controller holds the readers. The SQL owner subscribes to one
// publication for an exact Namespace lifetime. No sample can satisfy an
// interest registered after that sample started, including after a COMMIT.
type jobInstallationObservations struct {
	ctx         context.Context
	mu          sync.Mutex
	streams     map[jobSubject]*jobObservationStream
	start       chan *jobObservationStream
	initialized chan struct{}
	installed   atomic.Pointer[jobVersionObservation]
}

type jobVersionObservation struct {
	until time.Time
	err   error
}

type observeJobIdentity func(context.Context, string, string) (kubeobserve.ProfileIdentityQuery, error)

type jobSubject struct {
	namespace, application string
}

type jobNamespace struct {
	subject jobSubject
	uid     kubeobserve.UID
}

func jobAdmissionNamespace(name string, uid kubeobserve.UID) jobNamespace {
	return jobNamespace{subject: jobSubject{namespace: name}, uid: uid}
}

type jobObservationStream struct {
	scope jobNamespace
	next  *jobObservation
}

type jobObservation struct {
	done        chan struct{}
	subscribers int
	cancel      context.CancelFunc // guarded by the controller mutex
	snapshot    kubeobserve.JobAdmissionSnapshot
	identity    kubeobserve.ProfileIdentityQuery
	err         error
}

func startJobInstallationController(parent context.Context, version func(context.Context) error, admission jobledger.ObserveJobAdmission,
	identity observeJobIdentity,
) (*jobInstallationObservations, func()) {
	ctx, cancel := context.WithCancel(parent)
	o := &jobInstallationObservations{ctx: ctx, streams: make(map[jobSubject]*jobObservationStream),
		start: make(chan *jobObservationStream, jobObservedNamespaces), initialized: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		var workers sync.WaitGroup
		defer close(done)
		defer workers.Wait()
		workers.Go(func() { o.observeVersion(version) })
		for ctx.Err() == nil {
			select {
			case <-ctx.Done():
				return
			case stream := <-o.start:
				workers.Go(func() { o.reconcile(stream, admission, identity) })
			}
		}
	}()
	return o, sync.OnceFunc(func() { cancel(); <-done })
}

// Version is an installation property, independent of plan traffic. Readers
// can wait for the first publication but cannot request a Kubernetes call.
func (o *jobInstallationObservations) observeVersion(check func(context.Context) error) {
	var once sync.Once
	for o.ctx.Err() == nil {
		start := time.Now()
		ctx, cancel := context.WithTimeout(o.ctx, 3*time.Second)
		err := check(ctx)
		if ctx.Err() != nil {
			err = jobledger.ErrUnavailable
		}
		cancel()
		o.installed.Store(&jobVersionObservation{until: start.Add(3 * time.Second), err: err})
		once.Do(func() { close(o.initialized) })
		timer := time.NewTimer(max(250*time.Millisecond, 2*time.Second-time.Since(start)))
		select {
		case <-o.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// One running and one pending publication per subject. Namespace admission
// and application identity have separate receipts, never a shared cache.
func (o *jobInstallationObservations) reconcile(stream *jobObservationStream, admission jobledger.ObserveJobAdmission, identity observeJobIdentity) {
	scope := stream.scope
	for {
		o.mu.Lock()
		current := stream.next
		if current == nil || current.subscribers == 0 || o.ctx.Err() != nil {
			delete(o.streams, scope.subject)
			o.mu.Unlock()
			return
		}
		stream.next = nil
		ctx, cancel := context.WithTimeout(o.ctx, 3*time.Second)
		current.cancel = cancel
		o.mu.Unlock()
		current.err = o.version(ctx)
		if current.err == nil {
			switch {
			case scope.subject.application != "" && identity != nil:
				current.identity, current.err = identity(ctx, scope.subject.namespace, scope.subject.application)
			case scope.subject.application == "" && admission != nil:
				current.snapshot, current.err = admission(ctx, scope.subject.namespace, scope.uid)
			default:
				current.err = jobledger.ErrDenied
			}
			if current.err == nil {
				current.err = o.version(ctx)
			}
		}
		if ctx.Err() != nil {
			current.err = jobledger.ErrUnavailable
		}
		cancel()
		close(current.done)
	}
}

func (o *jobInstallationObservations) version(ctx context.Context) error {
	_, err := o.currentVersion(ctx)
	return err
}

func (o *jobInstallationObservations) currentVersion(ctx context.Context) (jobVersionObservation, error) {
	var empty jobVersionObservation
	if ctx == nil || ctx.Err() != nil || o.ctx.Err() != nil {
		return empty, jobledger.ErrUnavailable
	}
	select {
	case <-ctx.Done():
	case <-o.ctx.Done():
	case <-o.initialized:
		v := o.installed.Load()
		if ctx.Err() == nil && o.ctx.Err() == nil && v != nil && time.Now().Before(v.until) {
			return *v, v.err
		}
	}
	return empty, jobledger.ErrUnavailable
}

func (o *jobInstallationObservations) admission(ctx context.Context, namespace string, uid kubeobserve.UID) (kubeobserve.JobAdmissionSnapshot, error) {
	if namespace == "" || uid == "" {
		return kubeobserve.JobAdmissionSnapshot{}, jobledger.ErrDenied
	}
	r, err := o.next(ctx, jobAdmissionNamespace(namespace, uid))
	if err != nil {
		return kubeobserve.JobAdmissionSnapshot{}, err
	}
	return r.snapshot, nil
}

func (o *jobInstallationObservations) identity(ctx context.Context, account, application string) (kubeobserve.ProfileIdentityQuery, error) {
	var empty kubeobserve.ProfileIdentityQuery
	if account == "" || application == "" {
		return empty, jobledger.ErrDenied
	}
	r, err := o.next(ctx, jobNamespace{subject: jobSubject{namespace: account, application: application}})
	if err != nil {
		return empty, err
	}
	q := r.identity
	if q.AccountID != account || q.ApplicationID != application || q.NamespaceUID == "" || q.ServiceAccountUID == "" || q.ClusterID == "" {
		return empty, jobledger.ErrDenied
	}
	return q, nil
}

func (o *jobInstallationObservations) subscribe(scope jobNamespace) (*jobObservation, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ctx.Err() != nil {
		return nil, jobledger.ErrUnavailable
	}
	stream := o.streams[scope.subject]
	if stream == nil {
		if len(o.streams) >= jobObservedNamespaces {
			return nil, jobledger.ErrUnavailable
		}
		stream = &jobObservationStream{scope: scope}
		o.streams[scope.subject] = stream
		// The queue has room for every admitted stream and only its first
		// subscription enqueues it. Dispatch cannot wait on a running pass.
		o.start <- stream
	} else if stream.scope.uid != scope.uid {
		return nil, jobledger.ErrDenied
	}
	if stream.next == nil {
		stream.next = &jobObservation{done: make(chan struct{})}
	}
	if stream.next.subscribers >= jobSubscriptionsPerNamespace {
		return nil, jobledger.ErrUnavailable
	}
	stream.next.subscribers++
	return stream.next, nil
}

func (o *jobInstallationObservations) next(ctx context.Context, scope jobNamespace) (*jobObservation, error) {
	var empty *jobObservation
	if ctx == nil || ctx.Err() != nil {
		return empty, jobledger.ErrUnavailable
	}
	result, err := o.subscribe(scope)
	if err != nil {
		return empty, err
	}
	defer func() {
		o.mu.Lock()
		result.subscribers--
		if result.subscribers == 0 && result.cancel != nil {
			result.cancel()
		}
		o.mu.Unlock()
	}()
	select {
	case <-ctx.Done():
	case <-o.ctx.Done():
	case <-result.done:
		if ctx.Err() == nil && o.ctx.Err() == nil {
			if result.err != nil {
				return empty, result.err
			}
			return result, nil
		}
	}
	return empty, jobledger.ErrUnavailable
}
