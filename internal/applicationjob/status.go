// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package applicationjob

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/iori/internal/applicationpublish"
)

type jobStatus struct {
	Active, Failed, Succeeded, Ready, Terminating int
	StartTime, CompletionTime                     *time.Time
	Conditions                                    []jobCondition
	CompletedIndexes                              string
	FailedIndexes                                 *string
	UncountedTerminatedPods                       struct{ Succeeded, Failed []string }
}

type jobCondition struct {
	Type, Status, Reason, Message     string
	LastProbeTime, LastTransitionTime *time.Time
}

func readJobResult(raw json.RawMessage, image string) (applicationpublish.Result, error) {
	var zero applicationpublish.Result
	invalid := errors.New("invalid application publisher Job status")
	var status jobStatus
	reader := json.NewDecoder(bytes.NewReader(raw))
	reader.DisallowUnknownFields()
	if len(raw) == 0 || raw[0] != '{' || reader.Decode(&status) != nil ||
		status.Active < 0 || status.Active > 1 || status.Succeeded < 0 || status.Succeeded > 1 ||
		status.Failed < 0 || status.Failed > 1 || status.Ready < 0 || status.Ready > status.Active || status.Terminating < 0 ||
		status.CompletedIndexes != "" || status.FailedIndexes != nil {
		return zero, invalid
	}
	condition := make(map[string]bool)
	for _, entry := range status.Conditions {
		switch entry.Type {
		case "Complete", "Failed", "FailureTarget", "SuccessCriteriaMet", "Suspended":
		default:
			return zero, invalid
		}
		if condition[entry.Type] || entry.Status != "True" {
			return zero, invalid
		}
		condition[entry.Type] = true
	}
	if condition["Suspended"] || (condition["Complete"] || condition["SuccessCriteriaMet"]) &&
		(condition["Failed"] || condition["FailureTarget"] || status.Failed != 0) ||
		(condition["FailureTarget"] || condition["Failed"]) && status.Succeeded != 0 {
		return zero, invalid
	}
	terminal := condition["Complete"] || condition["Failed"]
	uncounted := status.UncountedTerminatedPods
	if terminal && (status.Active != 0 || status.Terminating != 0 || len(uncounted.Succeeded)+len(uncounted.Failed) != 0) {
		return zero, invalid
	}
	if condition["Complete"] {
		if status.Succeeded != 1 || status.StartTime == nil || status.CompletionTime == nil ||
			status.StartTime.IsZero() || status.CompletionTime.Before(*status.StartTime) {
			return zero, invalid
		}
		return applicationpublish.Result{State: "published", Image: image}, nil
	}
	if status.CompletionTime != nil {
		return zero, invalid
	}
	if condition["Failed"] {
		return applicationpublish.Result{State: "failed"}, nil
	}
	return applicationpublish.Result{State: "pending"}, nil
}
