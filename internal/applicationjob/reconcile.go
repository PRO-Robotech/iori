// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package applicationjob

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/applicationpublish"
)

// Queue is the Iori API's WAL-confirmed journal and admission authority.
// Kubernetes credentials remain with this controller.
type Queue interface {
	Claim(context.Context) ([]applicationpublish.Claim, error)
	CreatePermit(context.Context, applicationpublish.Claim) (time.Time, error)
	CleanupPermit(context.Context, applicationpublish.Claim) (time.Time, error)
	Finish(context.Context, applicationpublish.Claim, applicationpublish.Progress) error
}

func (c *Controller) Run(ctx context.Context, queue Queue, log io.Writer) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	reported := false
	for ctx.Err() == nil {
		if err := c.sweep(ctx, queue); err != nil && ctx.Err() == nil {
			if !reported {
				_, _ = fmt.Fprintln(log, "Application image import reconciliation unavailable")
			}
			reported = true
		} else {
			reported = false
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (c *Controller) sweep(ctx context.Context, queue Queue) error {
	attempt, cancel := context.WithTimeout(ctx, 6*time.Second)
	items, err := queue.Claim(attempt)
	cancel()
	if err != nil {
		return err
	}
	var batch sync.WaitGroup
	failures := make(chan error, len(items))
	for _, item := range items {
		batch.Go(func() {
			if err := c.reconcile(ctx, queue, item); err != nil {
				failures <- err
			}
		})
	}
	batch.Wait()
	close(failures)
	return <-failures
}

func (c *Controller) reconcile(ctx context.Context, queue Queue, item applicationpublish.Claim) error {
	image, digest, valid := item.ImageAndDigest(c.cfg.Registry)
	if !valid || item.Installation != c.cfg.Installation || !time.Now().Before(item.Until) {
		return errors.New("invalid application image publication claim")
	}
	ctx, cancel := context.WithDeadline(ctx, item.Until)
	defer cancel()
	client, err := c.api.session()
	if err != nil {
		return err
	}

	sum := sha256.Sum256([]byte(item.AccountID + "/" + item.ApplicationID + "/" + digest))
	jobName := "import-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:]))
	account := serviceAccount(item.AccountID+"--"+item.ApplicationID, jobName)
	sa, err := client.read(ctx, accountsPath, "serviceaccounts", "", account.Metadata.Name)
	if err != nil && !errors.Is(err, errMissing) {
		return err
	}
	if !errors.Is(err, errMissing) {
		if item.AccountUID != "" && sa.Metadata.UID != item.AccountUID {
			return errors.New("the application publisher ServiceAccount identity changed")
		}
		if sa.Metadata.DeletionTime != nil {
			return queue.Finish(ctx, item, applicationpublish.Progress{State: "retry"})
		}
		if !matchesAccount(sa, account) {
			return errors.New("could not confirm the owned application publisher ServiceAccount")
		}
	}
	job, err := client.read(ctx, jobsPath, "jobs", "batch", jobName)
	if err != nil && !errors.Is(err, errMissing) {
		return err
	}
	found := !errors.Is(err, errMissing)
	if found {
		accountUID := sa.Metadata.UID
		if item.AccountUID != "" {
			accountUID = item.AccountUID
		}
		if accountUID == "" || item.JobUID != "" && job.Metadata.UID != item.JobUID {
			return errors.New("the application publisher Job identity changed")
		}
		if job.Metadata.DeletionTime != nil {
			if item.JobUID == "" {
				return errors.New("an unconfirmed application publisher Job is deleting")
			}
			return queue.Finish(ctx, item, applicationpublish.Progress{State: "retry"})
		}
		if !matchesJob(job, c.cfg.job(item.Order, jobName, accountUID)) {
			return errors.New("could not confirm the exact application publisher Job")
		}
	}
	switch item.State {
	case "published", "failed":
		return cleanup(ctx, queue, client, item, sa, job)
	case "running":
		if !found {
			return queue.Finish(ctx, item, applicationpublish.Progress{State: "failed", AccountUID: item.AccountUID, JobUID: item.JobUID})
		}
	case "pending":
		if !found {
			return c.start(ctx, queue, client, item, account, sa, jobName)
		}
	default:
		return errors.New("invalid application image import state")
	}
	if sa.Metadata.UID == "" {
		return queue.Finish(ctx, item, applicationpublish.Progress{State: "failed", AccountUID: item.AccountUID, JobUID: item.JobUID})
	}
	// The Kubernetes Job must still be bound to the same application
	// identity after its status read, including the first terminal result.
	confirmed, err := client.read(ctx, accountsPath, "serviceaccounts", "", account.Metadata.Name)
	if err != nil || !matchesAccount(confirmed, account) || confirmed.Metadata.UID != sa.Metadata.UID {
		return errors.New("the application publisher ServiceAccount changed")
	}
	result, err := readJobResult(job.Status, image)
	if err != nil {
		return err
	}
	state := result.State
	if state == "pending" {
		state = "running"
	}
	return queue.Finish(ctx, item, applicationpublish.Progress{State: state, AccountUID: sa.Metadata.UID, JobUID: job.Metadata.UID})
}

func (c *Controller) start(ctx context.Context, queue Queue, client session, item applicationpublish.Claim, account, sa nativeObject, jobName string) error {
	if sa.Metadata.UID == "" {
		until, err := queue.CreatePermit(ctx, item)
		if err != nil {
			return err
		}
		if until.IsZero() {
			return queue.Finish(ctx, item, applicationpublish.Progress{State: "parked"})
		}
		create, cancel := context.WithDeadline(ctx, until)
		sa, err = client.ensure(create, accountsPath, "serviceaccounts", "", account, until)
		cancel()
		if err != nil || !matchesAccount(sa, account) {
			return errors.New("could not create or confirm the exact application publisher ServiceAccount")
		}
	}
	until, err := queue.CreatePermit(ctx, item)
	if err != nil {
		return err
	}
	if until.IsZero() {
		return cleanup(ctx, queue, client, item, sa, nativeObject{})
	}
	expected := c.cfg.job(item.Order, jobName, sa.Metadata.UID)
	create, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	confirmed, err := client.read(create, accountsPath, "serviceaccounts", "", account.Metadata.Name)
	if err != nil || !matchesAccount(confirmed, account) || confirmed.Metadata.UID != sa.Metadata.UID {
		return errors.New("the application publisher ServiceAccount changed before Job creation")
	}
	job, err := client.ensure(create, jobsPath, "jobs", "batch", expected, until)
	if err != nil || !matchesJob(job, expected) {
		return errors.New("could not create or confirm the exact application publisher Job")
	}
	confirmed, err = client.read(ctx, accountsPath, "serviceaccounts", "", account.Metadata.Name)
	if err != nil || !matchesAccount(confirmed, account) || confirmed.Metadata.UID != sa.Metadata.UID {
		return errors.New("the application publisher ServiceAccount changed")
	}
	return queue.Finish(ctx, item, applicationpublish.Progress{State: "running", AccountUID: sa.Metadata.UID, JobUID: job.Metadata.UID})
}

func cleanup(ctx context.Context, queue Queue, client session, item applicationpublish.Claim, sa, job nativeObject) error {
	if job.Metadata.UID != "" || sa.Metadata.UID != "" {
		until, err := queue.CleanupPermit(ctx, item)
		if err != nil || until.IsZero() {
			return err
		}
		// Foreground Job deletion retains the Job until its Pods have been
		// removed. A subsequent authoritative read confirms absence before
		// the account can be deleted. UID and version fence replacement.
		if job.Metadata.UID != "" {
			err = client.delete(ctx, jobsPath, "jobs", "batch", job, until)
		} else {
			err = client.delete(ctx, accountsPath, "serviceaccounts", "", sa, until)
		}
		if err != nil {
			return err
		}
		return queue.Finish(ctx, item, applicationpublish.Progress{State: "retry"})
	}
	state := "cleaned"
	if item.State == "pending" {
		state = "parked"
	}
	return queue.Finish(ctx, item, applicationpublish.Progress{State: state})
}
