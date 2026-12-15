// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	assignedProjectPageSize int32 = 20
	maxAssignedProjectPages       = 40
)

var errAssignedProjects = errors.New("invalid or incomplete assigned Project discovery")

type accountDiscovery struct {
	reader   AccountReader
	template Enrollment
}

func (c *Controller) visitAssignedProjects(ctx context.Context, visit func(Enrollment), onError func(Event)) {
	template := &c.account.template
	pageSize := assignedProjectPageSize
	var token *string
	var previous string
	seenTokens := make(map[string]bool)
	for ctx.Err() == nil {
		page, err := c.account.reader.ListAssignedProjects(ctx, &ioriv1.ListAssignedProjectsRequest{PageSize: &pageSize, PageToken: token})
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			onError(Event{Address: template.Address, Err: err})
			return
		}
		if page == nil || len(page.GetProjectIds()) > int(pageSize) {
			onError(Event{Address: template.Address, Err: errAssignedProjects})
			return
		}
		for _, projectID := range page.GetProjectIds() {
			if !jwsv1.ValidID(projectID) || projectID <= previous {
				onError(Event{Address: template.Address, Err: errAssignedProjects})
				return
			}
			previous = projectID
		}
		for _, projectID := range page.GetProjectIds() {
			if ctx.Err() != nil {
				return
			}
			scope := fenceproof.Address{AccountID: template.Address.AccountID, ProjectID: projectID}
			c.visitProjectTargets(ctx, scope, projectTargets{template: template}, visit, onError)
		}
		next := page.GetNextPageToken()
		if next == "" {
			return
		}
		if seenTokens[next] || len(seenTokens) >= maxAssignedProjectPages-1 {
			onError(Event{Address: template.Address, Err: errAssignedProjects})
			return
		}
		seenTokens[next] = true
		token = &next
	}
}
