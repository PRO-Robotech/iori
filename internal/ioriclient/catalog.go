// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// CatalogPage distinguishes omitted pagination parameters from explicit values.
type CatalogPage struct {
	Size  *int32
	Token *string
}

func (c *Client) ListApplications(ctx context.Context, projectID string, page CatalogPage) (*ioriv1.ListApplicationsResponse, ResponseMeta, error) {
	if !kanameID.MatchString(projectID) {
		return nil, ResponseMeta{}, inputError("invalid Iori project ID")
	}
	query, err := page.query("projectId", projectID)
	if err != nil {
		return nil, ResponseMeta{}, err
	}
	raw, meta, err := c.do(ctx, http.MethodGet, "/iori/v1/applications", query, nil, "")
	if err != nil {
		return nil, meta, err
	}
	result := new(ioriv1.ListApplicationsResponse)
	invalid := protocolError("invalid Iori application list")
	if wireJSON.Unmarshal(raw, result) != nil || !validCatalogPage(raw, "applications", len(result.Applications), result.NextPageToken) {
		return nil, meta, invalid
	}
	for _, app := range result.Applications {
		if app.GetProjectId() != projectID || !applicationID.MatchString(app.GetId()) || !kanameID.MatchString(app.GetAccountId()) ||
			!validCatalogResource(app.GetName(), app.GetRegistration()) || app.GetCreatedAt().CheckValid() != nil {
			return nil, meta, invalid
		}
	}
	return result, meta, nil
}

func (c *Client) ListEnvironments(ctx context.Context, appID string, page CatalogPage) (*ioriv1.ListEnvironmentsResponse, ResponseMeta, error) {
	if !applicationID.MatchString(appID) {
		return nil, ResponseMeta{}, inputError("invalid Iori application ID")
	}
	query, err := page.query("applicationId", appID)
	if err != nil {
		return nil, ResponseMeta{}, err
	}
	raw, meta, err := c.do(ctx, http.MethodGet, environmentListPath, query, nil, "")
	if err != nil {
		return nil, meta, err
	}
	result := new(ioriv1.ListEnvironmentsResponse)
	invalid := protocolError("invalid Iori environment list")
	if wireJSON.Unmarshal(raw, result) != nil || !validCatalogPage(raw, "environments", len(result.Environments), result.NextPageToken) {
		return nil, meta, invalid
	}
	for _, env := range result.Environments {
		if env.GetApplicationId() != appID || !environmentID.MatchString(env.GetId()) || !kanameID.MatchString(env.GetAccountId()) ||
			!kanameID.MatchString(env.GetProjectId()) || !validCatalogResource(env.GetName(), env.GetRegistration()) || env.GetCreatedAt().CheckValid() != nil {
			return nil, meta, invalid
		}
	}
	return result, meta, nil
}

func (p CatalogPage) query(parentKey, parentID string) (url.Values, error) {
	query := url.Values{parentKey: {parentID}}
	if p.Size != nil {
		if *p.Size < 0 || *p.Size > 100 {
			return nil, inputError("invalid Iori catalog page size")
		}
		query.Set("pageSize", strconv.FormatInt(int64(*p.Size), 10))
	}
	if p.Token != nil {
		if !tokenValid(*p.Token) {
			return nil, inputError("invalid Iori catalog page token")
		}
		query.Set("pageToken", *p.Token)
	}
	return query, nil
}

func validCatalogPage(raw []byte, arrayName string, count int, next *string) bool {
	if count > 100 {
		return false
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil {
		return false
	}
	array := object[arrayName]
	if len(array) == 0 || array[0] != '[' {
		return false
	}
	_, hasNext := object["nextPageToken"]
	return hasNext == (next != nil) && (next == nil || tokenValid(*next))
}

func validCatalogResource(name, registration string) bool {
	return dnsLabel.MatchString(name) && (registration == "pending" || registration == "confirmed")
}
