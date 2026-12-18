// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameregistry

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
)

func vaultQuery(kind string, address store.Address, itemID string) (Query, bool) {
	if !vaultinput.ValidItemID(kind, itemID) {
		return Query{}, false
	}
	return scopedQuery(kind, address, itemID)
}

func scopedQuery(kind string, address store.Address, itemID string) (Query, bool) {
	if !kanameID.MatchString(address.AccountID) || !kanameID.MatchString(address.ProjectID) ||
		!applicationIDPattern.MatchString(address.ApplicationID) {
		return Query{}, false
	}
	query := Query{AccountID: address.AccountID, ProjectID: address.ProjectID}
	project, account := "project:"+address.ProjectID, "account:"+address.AccountID
	application := "iori_application:" + address.ApplicationID
	if kind == "application" {
		query.Object, query.Ancestors = application, []string{project, account}
		return query, address.EnvironmentID == "" && itemID == ""
	}
	if !environmentIDPattern.MatchString(address.EnvironmentID) {
		return Query{}, false
	}
	environment := "iori_environment:" + address.EnvironmentID
	if kind == "environment" {
		query.Object, query.Ancestors = environment, []string{application, project, account}
		return query, itemID == ""
	}
	query.Object = "iori_" + kind + ":" + itemID
	query.Ancestors = []string{environment, application, project, account}
	return query, true
}

func (a *Adapter) read(ctx context.Context, query Query) (Result, error) {
	query.Model = a.model
	if query.TraceID == "" {
		query.TraceID = rand.Text()
	}
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	if ctx.Err() != nil {
		return Result{}, unavailable()
	}
	outbound := query
	outbound.Ancestors = slices.Clone(query.Ancestors)
	started := a.now()
	result, err := a.reader.CheckRegistration(ctx, outbound)
	finished := a.now()
	if ctx.Err() != nil {
		return Result{}, unavailable()
	}
	if errors.Is(err, ErrPermissionDenied) {
		return Result{}, apierror.DependencyFor(apierror.SourceKaname, ErrPermissionDenied)
	}
	if err != nil {
		return Result{}, unavailable()
	}
	switch result.Outcome {
	case Confirmed, NeverRegistered:
		if !matchesObservation(query, result, started, finished) {
			return Result{}, unavailable()
		}
		return result, nil
	case MissingOrMismatch:
		if result.Snapshot == nil {
			return result, nil
		}
	case PermissionDenied:
		return Result{}, apierror.DependencyFor(apierror.SourceKaname, ErrPermissionDenied)
	case Unavailable:
		return Result{}, unavailable()
	}
	return Result{}, unavailable()
}

func matchesObservation(query Query, result Result, started, finished time.Time) bool {
	fact := result.Snapshot
	if fact == nil || fact.ObservedAt.IsZero() || fact.ObservedAt.Before(started) || fact.ObservedAt.After(finished) ||
		fact.Object != query.Object || fact.ProjectID != query.ProjectID || fact.SourceVersion != query.SourceVersion ||
		fact.Model != query.Model || fact.NativeCreatorMatched != (query.ExpectedNativeCreator != "") ||
		(query.ExpectedNativeCreator != "" && result.Outcome != Confirmed) {
		return false
	}
	if strings.HasPrefix(query.Object, "project:") {
		return result.Outcome == Confirmed && fact.Active && kanameID.MatchString(fact.AccountID) &&
			len(fact.Ancestors) == 1 && fact.Ancestors[0] == "account:"+fact.AccountID
	}
	if fact.AccountID != query.AccountID || !slices.Equal(fact.Ancestors, query.Ancestors) {
		return false
	}
	if result.Outcome == Confirmed {
		return fact.Active
	}
	kind, id, _ := strings.Cut(strings.TrimPrefix(query.Object, "iori_"), ":")
	return !fact.Active && fact.HistoryComplete && (vaultinput.ValidItemID(kind, id) ||
		kind == "database" && databaseidentity.ValidSourceID(id))
}

func unavailable() error {
	return apierror.DependencyFor(apierror.SourceKaname, ErrUnavailable)
}
