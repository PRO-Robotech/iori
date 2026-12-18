// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/kanameregistry"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
)

func (c *Clients) CheckRegistration(ctx context.Context, query kanameregistry.Query) (kanameregistry.Result, error) {
	return c.registration.CheckRegistration(ctx, query)
}

// CheckRegistration reads and verifies an exact registration snapshot.
func (c *RegistrationClient) CheckRegistration(ctx context.Context, query kanameregistry.Query) (kanameregistry.Result, error) {
	if c == nil || c.conn == nil {
		return kanameregistry.Result{}, kanameregistry.ErrUnavailable
	}
	method := c.contract.method
	request := dynamicpb.NewMessage(method.Input())
	if !writeRegistrationRequest(request, query) {
		return kanameregistry.Result{}, kanameregistry.ErrUnavailable
	}
	reply, code := invokeOwner(ctx, c.conn, method, request)
	if code == codes.PermissionDenied {
		return kanameregistry.Result{}, kanameregistry.ErrPermissionDenied
	}
	if code != codes.OK || !onlyMappedFields(reply, registrationReply) {
		return kanameregistry.Result{}, kanameregistry.ErrUnavailable
	}
	outcome := c.contract.outcomes[get(reply, "outcome").Enum()]
	hasSnapshot := reply.Has(field(reply, "snapshot"))
	switch outcome {
	case kanameregistry.Confirmed, kanameregistry.NeverRegistered:
		if hasSnapshot {
			snapshot := readRegistrationSnapshot(get(reply, "snapshot").Message())
			if matchesRegistration(query, outcome, snapshot) {
				return kanameregistry.Result{Outcome: outcome, Snapshot: snapshot}, nil
			}
		}
	case kanameregistry.MissingOrMismatch:
		if !hasSnapshot {
			return kanameregistry.Result{Outcome: outcome}, nil
		}
	case kanameregistry.PermissionDenied:
		if !hasSnapshot {
			return kanameregistry.Result{}, kanameregistry.ErrPermissionDenied
		}
	}
	return kanameregistry.Result{}, kanameregistry.ErrUnavailable
}

func writeRegistrationRequest(request *dynamicpb.Message, query kanameregistry.Query) bool {
	revision, err := strconv.ParseInt(query.Model.Revision, 10, 64)
	if err != nil || revision <= 0 || strconv.FormatInt(revision, 10) != query.Model.Revision ||
		query.Object == "" || query.ProjectID == "" || query.TraceID == "" || query.Model.Digest == "" {
		return false
	}
	if query.Object == "project:"+query.ProjectID {
		if query.AccountID != "" || query.SourceVersion != "" || len(query.Ancestors) != 0 || query.ExpectedNativeCreator != "" {
			return false
		}
	} else {
		version, valid := registrationversion.Parse(query.SourceVersion)
		timestamp := timestamppb.New(version)
		if !valid || timestamp.CheckValid() != nil || query.AccountID == "" || len(query.Ancestors) == 0 {
			return false
		}
		set(request, "source_version", protoreflect.ValueOfMessage(timestamp.ProtoReflect()))
		set(request, "account_id", protoreflect.ValueOfString(query.AccountID))
		ancestors := request.Mutable(field(request, "ancestors")).List()
		for _, ancestor := range query.Ancestors {
			ancestors.Append(protoreflect.ValueOfString(ancestor))
		}
	}
	if query.ExpectedNativeCreator != "" {
		creator := request.Descriptor().Fields().ByName(registrationCreatorRequest.name)
		if creator == nil {
			return false
		}
		request.Set(creator, protoreflect.ValueOfString(query.ExpectedNativeCreator))
	}
	set(request, "object", protoreflect.ValueOfString(query.Object))
	set(request, "project_id", protoreflect.ValueOfString(query.ProjectID))
	set(request, "model_revision", protoreflect.ValueOfInt64(revision))
	set(request, "model_digest", protoreflect.ValueOfString(query.Model.Digest))
	set(request, "trace_id", protoreflect.ValueOfString(query.TraceID))
	return true
}

func readRegistrationSnapshot(message protoreflect.Message) *kanameregistry.Snapshot {
	observed, ok := readTimestamp(message, "observed_at")
	if !ok || !onlyMappedFields(message, registrationSnapshotFields) {
		return nil
	}
	version := ""
	if message.Has(field(message, "source_version")) {
		instant, ok := readTimestamp(message, "source_version")
		if !ok || !registrationversion.Valid(instant) {
			return nil
		}
		version = registrationversion.Format(instant)
	}
	wireAncestors := get(message, "ancestors").List()
	ancestors := make([]string, wireAncestors.Len())
	for i := range ancestors {
		ancestors[i] = wireAncestors.Get(i).String()
	}
	matched := message.Descriptor().Fields().ByName(registrationCreatorMatch.name)
	return &kanameregistry.Snapshot{
		Object: get(message, "object").String(), AccountID: get(message, "account_id").String(), ProjectID: get(message, "project_id").String(),
		Ancestors: ancestors, SourceVersion: version, ObservedAt: observed,
		Model: kanameregistry.ModelPin{
			Revision: strconv.FormatInt(get(message, "model_revision").Int(), 10), Digest: get(message, "model_digest").String(),
		},
		Active: get(message, "active").Bool(), HistoryComplete: get(message, "history_complete").Bool(),
		NativeCreatorMatched: matched != nil && message.Get(matched).Bool(),
	}
}

func matchesRegistration(query kanameregistry.Query, outcome kanameregistry.Outcome, snapshot *kanameregistry.Snapshot) bool {
	if snapshot == nil || snapshot.Object != query.Object || snapshot.ProjectID != query.ProjectID ||
		snapshot.SourceVersion != query.SourceVersion || snapshot.Model != query.Model ||
		snapshot.NativeCreatorMatched != (query.ExpectedNativeCreator != "") ||
		(query.ExpectedNativeCreator != "" && outcome != kanameregistry.Confirmed) {
		return false
	}
	if query.Object == "project:"+query.ProjectID {
		return outcome == kanameregistry.Confirmed && snapshot.Active && snapshot.AccountID != "" &&
			slices.Equal(snapshot.Ancestors, []string{"account:" + snapshot.AccountID})
	}
	if snapshot.AccountID != query.AccountID || !slices.Equal(snapshot.Ancestors, query.Ancestors) {
		return false
	}
	if outcome == kanameregistry.Confirmed {
		return snapshot.Active
	}
	kind, id, _ := strings.Cut(strings.TrimPrefix(query.Object, "iori_"), ":")
	return !snapshot.Active && snapshot.HistoryComplete && (vaultinput.ValidItemID(kind, id) ||
		kind == "database" && databaseidentity.ValidSourceID(id))
}
