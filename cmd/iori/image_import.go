// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/acrlevel"
	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/cliintent"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
)

const (
	imageImportPath               = "/pipeline/v1/applications/"
	imageImportRegistry           = "zot.prt-zot.svc.cluster.local:5000"
	imageImportTimeout            = 4 * time.Minute
	imageImportRequestTimeout     = 15 * time.Second
	imageImportPollInterval       = time.Second
	imageImportUnavailableRetries = 3
	imageImportResponseLimit      = 2048
	imageImportNotesExample       = "notes"
	imageImportNotesRepository    = "iori/imports/" + imageImportNotesExample
)

type adminNotesImageKey struct{}

var (
	imageImportRepository     = regexp.MustCompile(`^iori/imports/[a-z0-9]+([._-][a-z0-9]+)*$`)
	errImageImportReply       = errors.New("Iori returned an invalid image publication response")
	errImageImportAuth        = errors.New("image import requires a current Iori browser login at ACR 2 or higher; use iori auth login --acr 2")
	errImageImportDenied      = errors.New("Iori denied image publication for this Application")
	errImageImportRejected    = errors.New("Iori rejected image publication permanently")
	errImageImportUnavailable = errors.New("Iori image publication returned HTTP 503")
	errImageImportSource      = errors.New("image import requires a canonical digest-pinned source in REGISTRY:PORT/iori/imports")
	errImageImportNotes       = errors.New("the notes example is unavailable in this console. Use image import --source with an approved digest-pinned image")
)

type imageImportOptions struct {
	applicationID string
	accountID     string
	example       string
	source        string
	digest        string
}

type imageImportRequest struct {
	Source string `json:"source"`
}

type imageImportReply struct {
	State string `json:"state"`
	Image string `json:"image,omitempty"`
}

func parseImageImportCommand(cmd *command, flags *commandFlags, args []string) (command, error) {
	options := &cmd.imageImport
	singleStringFlag(flags, "app", &options.applicationID)
	singleStringFlag(flags, "source", &options.source)
	singleStringFlag(flags, "example", &options.example)
	if err := flags.parse(args); err != nil {
		return *cmd, err
	}
	if err := flags.validateOutput(cmd.output, "json"); err != nil {
		return *cmd, err
	}
	if options.applicationID != "" {
		reference := options.applicationID
		options.applicationID = resourceArgument("app", reference)
		if !jwsv1.ValidApplicationID(options.applicationID) &&
			(!strings.HasPrefix(reference, "app/") || !validContextName(options.applicationID)) {
			return *cmd, errors.New("image import requires --app to be an exact application ID or app/NAME")
		}
	}
	if options.example != "" {
		if options.example != imageImportNotesExample || options.source != "" {
			return *cmd, errors.New("use either --source IMAGE or --example notes")
		}
		return *cmd, nil
	}
	digest, err := imageImportSourceDigest(options.source, "")
	options.digest = digest
	return *cmd, err
}

func imageImportSourceDigest(source, exactRepository string) (string, error) {
	ref, err := spec.ParseImage(source)
	if err != nil || !strings.Contains(ref.Registry, ":") || ref.Registry == imageImportRegistry ||
		!imageImportRepository.MatchString(ref.Repository) || source != ref.Registry+"/"+ref.Repository+"@"+ref.Digest ||
		(exactRepository != "" && ref.Repository != exactRepository) {
		return "", errImageImportSource
	}
	return ref.Digest, nil
}

func runImageImport(ctx context.Context, cmd command, stdout, stderr io.Writer) int {
	options := cmd.imageImport
	if options.example == imageImportNotesExample {
		source, _ := ctx.Value(adminNotesImageKey{}).(string)
		digest, err := imageImportSourceDigest(source, imageImportNotesRepository)
		if err != nil {
			fmt.Fprintln(stderr, errImageImportNotes)
			return 2
		}
		options.source, options.digest = source, digest
	}
	if _, hasFileToken := os.LookupEnv("IORI_TOKEN_FILE"); hasFileToken {
		fmt.Fprintln(stderr, errImageImportAuth)
		return 3
	}
	path, err := profilePath(cmd.profile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	p, err := loadProfile(path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	origin, err := ioriclient.NormalizeOrigin(p.APIURL)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	verifier, err := p.verifier()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 3
	}
	tokenPath, err := credentialPath(cmd.profile)
	if err != nil {
		fmt.Fprintln(stderr, errImageImportAuth)
		return 3
	}
	verified, err := verifiedStoredCredentialProvider(verifier, p, tokenPath, false)(ctx)
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, ctx.Err())
		return ioriclient.ExitCode(ctx.Err())
	}
	user, ok := strings.CutPrefix(verified.Credential.SubjectID, "user:")
	if err != nil || !ok || !ids.IsValid(user, "usr") || !acrlevel.Satisfies(verified.ACR, "2") {
		fmt.Fprintln(stderr, errImageImportAuth)
		return 3
	}
	ctx, cancel := context.WithTimeout(ctx, imageImportTimeout)
	defer cancel()
	if !jwsv1.ValidApplicationID(options.applicationID) {
		meta, err := resolveImageImportApplication(ctx, p, cmd.profile, verified.Credential, &options)
		if err != nil {
			return reportContextNameError(stderr, meta, err)
		}
	}
	transport, err := ioriclient.NewSingleExchangeTransport(p.CAFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ioriclient.ExitCode(err)
	}
	defer transport.CloseIdleConnections()

	image, err := waitImageImport(ctx, transport, origin, verified.Credential.Bearer, options, imageImportPollInterval)
	if err != nil {
		fmt.Fprintln(stderr, err)
		switch err {
		case errImageImportAuth:
			return 3
		case errImageImportDenied:
			fmt.Fprintln(stderr, "Check your access to this application. The project owner can check its exact Iori image grants.")
			return 4
		default:
			return ioriclient.ExitCode(err)
		}
	}
	if err := json.NewEncoder(stdout).Encode(struct {
		Image string `json:"image"`
	}{Image: image}); err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori image publication response")
		return 1
	}
	return 0
}

func resolveImageImportApplication(ctx context.Context, p profile, name string, credential ioriclient.Credential,
	options *imageImportOptions,
) (ioriclient.ResponseMeta, error) {
	selected, err := readSelectedContext(name)
	if err != nil || selected.Scope.ProjectID == "" {
		return ioriclient.ResponseMeta{}, errNamedProject
	}
	if vaultFileMode() || !selected.matchesProfile(name, p) || selected.Actor != credentialActor(credential) ||
		(credential.ActiveAccount != "" && credential.ActiveAccount != selected.Scope.AccountID) {
		return ioriclient.ResponseMeta{}, fmt.Errorf("%w. %s", cliintent.ErrIdentityMismatch, contextLoginError(name))
	}
	if options.applicationID == "" && selected.Scope.ApplicationID == "" {
		return ioriclient.ResponseMeta{}, errNamedApp
	}
	client, err := ioriclient.New(ioriclient.Config{Origin: p.APIURL, CAFile: p.CAFile, Credentials: func(context.Context) (ioriclient.Credential, error) {
		return credential, nil
	}})
	if err != nil {
		return ioriclient.ResponseMeta{}, err
	}
	defer client.CloseIdleConnections()
	if options.applicationID != "" {
		app, meta, err := findContextApplication(ctx, client, selected.Scope, options.applicationID)
		if err != nil {
			return meta, err
		}
		options.applicationID = app.GetId()
	} else {
		app, meta, err := client.GetApplication(ctx, selected.Scope.ApplicationID)
		if err != nil {
			return meta, err
		}
		if !matchesContextScope(selected.Scope, app) || app.GetId() != selected.Scope.ApplicationID || app.GetRegistration() != "confirmed" {
			return meta, errNamedMissing
		}
		options.applicationID = selected.Scope.ApplicationID
	}
	options.accountID = selected.Scope.AccountID
	return ioriclient.ResponseMeta{}, nil
}

func waitImageImport(ctx context.Context, transport *http.Transport, origin, bearer string, options imageImportOptions, interval time.Duration) (string, error) {
	input, _ := json.Marshal(imageImportRequest{Source: options.source})
	endpoint := origin + imageImportPath + options.applicationID + ":importImage"
	remainingUnavailableRetries := imageImportUnavailableRetries
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		image, err := postImageImport(ctx, transport, endpoint, bearer, input, options)
		if err == errImageImportUnavailable && remainingUnavailableRetries > 0 {
			remainingUnavailableRetries--
		} else if err != nil || image != "" {
			return image, err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(interval):
		}
	}
}

func postImageImport(ctx context.Context, transport *http.Transport, endpoint, bearer string, input []byte, options imageImportOptions) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, imageImportRequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(input))
	if err != nil {
		return "", errImageImportReply
	}
	req.GetBody = nil
	req.Close = true
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := transport.RoundTrip(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", errors.New("cannot reach the configured Iori image publication endpoint over HTTPS")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable && resp.TLS != nil && len(resp.TLS.VerifiedChains) > 0 {
		return "", errImageImportUnavailable
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return "", errImageImportAuth
	case http.StatusForbidden:
		return "", errImageImportDenied
	case http.StatusUnprocessableEntity:
		return "", errImageImportRejected
	case http.StatusAccepted, http.StatusOK:
	default:
		return "", fmt.Errorf("Iori image publication returned HTTP %d", resp.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || len(resp.Header.Values("Content-Type")) != 1 || len(resp.Header.Values("Content-Encoding")) != 0 {
		return "", errImageImportReply
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, imageImportResponseLimit+1))
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil || len(raw) > imageImportResponseLimit {
		return "", errImageImportReply
	}
	var reply imageImportReply
	if resp.StatusCode == http.StatusAccepted && decodePortalJSON(raw, &reply, "state") && reply.State == "pending" {
		return "", nil
	}
	if resp.StatusCode == http.StatusOK && decodePortalJSON(raw, &reply, "state", "image") && reply.State == "published" && options.matches(reply.Image) {
		return reply.Image, nil
	}
	return "", errImageImportReply
}

func (o imageImportOptions) matches(image string) bool {
	repository, ok := strings.CutPrefix(image, imageImportRegistry+"/iori/apps/")
	account, suffix, separated := strings.Cut(repository, "--")
	return ok && separated && ids.IsValid(account, "acc") && (o.accountID == "" || account == o.accountID) &&
		suffix == o.applicationID+"@"+o.digest
}
