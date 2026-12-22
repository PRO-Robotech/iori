// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// CatalogPage distinguishes omitted pagination parameters from explicit values.
type CatalogPage struct {
	Size  *int32
	Token *string
}

// ValidCatalogName recognizes the names used in exact Iori catalog filters.
func ValidCatalogName(name string) bool { return nameform.OK(name) }

// ValidPageToken checks the wire format shared by catalogs and revision history.
func ValidPageToken(token string) bool { return tokenValid(token) }

// GetApplication reads an application by its exact ID.
func (c *Client) GetApplication(ctx context.Context, id string) (*ioriv1.Application, ResponseMeta, error) {
	if !applicationID.MatchString(id) {
		return nil, ResponseMeta{}, inputError("invalid Iori application ID")
	}
	raw, meta, err := c.do(ctx, http.MethodGet, applicationListPath+"/"+id, nil, nil, "")
	if err != nil {
		return nil, meta, err
	}
	result := new(ioriv1.Application)
	var fields map[string]json.RawMessage
	var createdAt string
	if wireJSON.Unmarshal(raw, result) != nil || result.GetId() != id || !validCatalogApplication(result) ||
		json.Unmarshal(raw, &fields) != nil || fields["workloadEnrollment"] != nil || fields["workload_enrollment"] != nil ||
		json.Unmarshal(fields["createdAt"], &createdAt) != nil || !operationTimeUTC.MatchString(createdAt) {
		return nil, meta, protocolError("invalid Iori application response")
	}
	return result, meta, nil
}

func (c *Client) ListApplications(ctx context.Context, projectID string, page CatalogPage) (*ioriv1.ListApplicationsResponse, ResponseMeta, error) {
	return c.listApplications(ctx, projectID, "", page)
}

func (c *Client) ListApplicationsByName(ctx context.Context, projectID, name string, page CatalogPage) (*ioriv1.ListApplicationsResponse, ResponseMeta, error) {
	if !ValidCatalogName(name) {
		return nil, ResponseMeta{}, inputError("invalid Iori application name")
	}
	return c.listApplications(ctx, projectID, name, page)
}

func (c *Client) listApplications(ctx context.Context, projectID, name string, page CatalogPage) (*ioriv1.ListApplicationsResponse, ResponseMeta, error) {
	if !kanameID.MatchString(projectID) {
		return nil, ResponseMeta{}, inputError("invalid Iori project ID")
	}
	query, err := page.query()
	if err != nil {
		return nil, ResponseMeta{}, err
	}
	query.Set("projectId", projectID)
	if name != "" {
		query.Set("filter", `name="`+name+`"`)
	}
	raw, meta, err := c.do(ctx, http.MethodGet, applicationListPath, query, nil, "")
	if err != nil {
		return nil, meta, err
	}
	result := new(ioriv1.ListApplicationsResponse)
	invalid := protocolError("invalid Iori application list")
	if wireJSON.Unmarshal(raw, result) != nil || !validCatalogPage(raw, "applications", len(result.Applications), result.NextPageToken) {
		return nil, meta, invalid
	}
	for _, app := range result.Applications {
		if app.GetProjectId() != projectID || !validCatalogApplication(app) || (name != "" && app.GetName() != name) {
			return nil, meta, invalid
		}
	}
	return result, meta, nil
}

func (c *Client) ListEnvironments(ctx context.Context, appID string, page CatalogPage) (*ioriv1.ListEnvironmentsResponse, ResponseMeta, error) {
	return c.listEnvironments(ctx, appID, "", page)
}

func (c *Client) ListEnvironmentsByName(ctx context.Context, appID, name string, page CatalogPage) (*ioriv1.ListEnvironmentsResponse, ResponseMeta, error) {
	if !ValidCatalogName(name) {
		return nil, ResponseMeta{}, inputError("invalid Iori environment name")
	}
	return c.listEnvironments(ctx, appID, name, page)
}

func (c *Client) listEnvironments(ctx context.Context, appID, name string, page CatalogPage) (*ioriv1.ListEnvironmentsResponse, ResponseMeta, error) {
	if !applicationID.MatchString(appID) {
		return nil, ResponseMeta{}, inputError("invalid Iori application ID")
	}
	query, err := page.query()
	if err != nil {
		return nil, ResponseMeta{}, err
	}
	query.Set("applicationId", appID)
	if name != "" {
		query.Set("filter", `name="`+name+`"`)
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
			!kanameID.MatchString(env.GetProjectId()) || !validCatalogResource(env.GetName(), env.GetRegistration()) ||
			env.GetCreatedAt().CheckValid() != nil || (name != "" && env.GetName() != name) {
			return nil, meta, invalid
		}
	}
	return result, meta, nil
}

func (p CatalogPage) query() (url.Values, error) {
	query := url.Values{}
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

func validCatalogApplication(app *ioriv1.Application) bool {
	return applicationID.MatchString(app.GetId()) && kanameID.MatchString(app.GetAccountId()) && kanameID.MatchString(app.GetProjectId()) &&
		validCatalogResource(app.GetName(), app.GetRegistration()) && app.GetCreatedAt().CheckValid() == nil
}

func validCatalogResource(name, registration string) bool {
	return ValidCatalogName(name) && (registration == "pending" || registration == "confirmed")
}
