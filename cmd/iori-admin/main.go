// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
)

const (
	usage = `Usage:
  iori-admin vault-intent close --env ID --intent ID --reason CODE --ticket ID --idempotency-key KEY
    --api-url HTTPS_ORIGIN --peer-uri SPIFFE_URI --ca-file PATH
    --client-cert-file PATH --client-key-file PATH --token-file PATH
  iori-admin database-qualification install --config PATH --evidence PATH

Reasons: initiator_unavailable, outcome_unverifiable, incident_stop.`

	closePath       = "/v1/vault-intents:close"
	requestTimeout  = 8 * time.Second
	maxRequestSize  = 4 << 10
	maxResponseSize = 16 << 10
	maxCertFileSize = 256 << 10
	maxKeyFileSize  = 64 << 10
)

type options struct {
	input                                              ioriclient.VaultIntentCloseInput
	origin, peer, caFile, certFile, keyFile, tokenFile string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 && args[0] == "database-qualification" {
		return runDatabaseQualification(ctx, args[1:], stdout, stderr)
	}
	opts, err := parseOptions(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	payload, err := opts.input.Encode()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	client, err := opts.client()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	secret, err := trustedfile.Read(opts.tokenFile, ioriclient.MaxOriginalBearerBytes+2, true)
	if err != nil {
		fmt.Fprintln(stderr, "cannot read the protected Iori operator token file")
		return 3
	}
	defer clear(secret)
	token := secret
	if trimmed, ok := bytes.CutSuffix(token, []byte("\n")); ok {
		token = bytes.TrimSuffix(trimmed, []byte("\r"))
	}
	bearer := string(token)
	if !ioriclient.ValidMutationCredentials(bearer, opts.input.IdempotencyKey) {
		fmt.Fprintln(stderr, "invalid Iori operator credential")
		return 3
	}

	raw, status, err := client.PostMutation(ctx, payload, bearer, opts.input.IdempotencyKey)
	if err != nil {
		return unknownOutcome(ctx, stderr)
	}
	defer clear(raw)
	if status != http.StatusOK {
		err := ioriclient.DecodeVaultIntentCloseError(raw, status)
		if errors.Is(err, ioriclient.ErrAmbiguous) {
			return unknownOutcome(ctx, stderr)
		}
		fmt.Fprintln(stderr, err)
		return ioriclient.ExitCode(err)
	}
	op, err := ioriclient.DecodeVaultIntentClose(raw, opts.input)
	if err != nil || ctx.Err() != nil {
		return unknownOutcome(ctx, stderr)
	}
	result, err := protojson.Marshal(op)
	if err == nil {
		_, err = stdout.Write(append(result, '\n'))
	}
	if err != nil {
		fmt.Fprintln(stderr, "cannot write the Iori close receipt")
		return 1
	}
	return 0
}

func unknownOutcome(ctx context.Context, stderr io.Writer) int {
	fmt.Fprintln(stderr, "Iori Vault intent close outcome is unknown. Retry the exact request with the same idempotency key.")
	if errors.Is(ctx.Err(), context.Canceled) {
		return 130
	}
	return 10
}

func parseOptions(args []string) (options, error) {
	var opts options
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		return opts, flag.ErrHelp
	}
	if len(args) < 2 || args[0] != "vault-intent" || args[1] != "close" {
		return opts, errors.New("expected iori-admin vault-intent close")
	}
	flags := flag.NewFlagSet("vault-intent close", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&opts.input.EnvironmentID, "env", "", "exact Environment ID")
	flags.StringVar(&opts.input.IntentID, "intent", "", "original Vault intent ID")
	flags.StringVar(&opts.input.Reason, "reason", "", "close reason")
	flags.StringVar(&opts.input.TicketID, "ticket", "", "investigation ticket ID")
	flags.StringVar(&opts.input.IdempotencyKey, "idempotency-key", "", "stable retry key")
	flags.StringVar(&opts.origin, "api-url", "", "maintenance HTTPS origin")
	flags.StringVar(&opts.peer, "peer-uri", "", "exact maintenance SPIFFE URI")
	flags.StringVar(&opts.caFile, "ca-file", "", "explicit server trust bundle")
	flags.StringVar(&opts.certFile, "client-cert-file", "", "maintenance client certificate chain")
	flags.StringVar(&opts.keyFile, "client-key-file", "", "protected client private key")
	flags.StringVar(&opts.tokenFile, "token-file", "", "protected original operator bearer")
	if err := flags.Parse(args[2:]); errors.Is(err, flag.ErrHelp) {
		return opts, err
	} else if err != nil || flags.NArg() != 0 || opts.origin == "" || opts.peer == "" ||
		opts.caFile == "" || opts.certFile == "" || opts.keyFile == "" || opts.tokenFile == "" {
		return opts, errors.New("invalid iori-admin arguments. See iori-admin --help.")
	}
	return opts, nil
}

func (opts options) client() (*ownerhttp.Client, error) {
	ca, err := trustedfile.Read(opts.caFile, maxCertFileSize, false)
	if err != nil {
		return nil, errors.New("cannot read the trusted Iori maintenance CA file")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid Iori maintenance CA bundle")
	}
	cert, err := trustedfile.Read(opts.certFile, maxCertFileSize, false)
	if err != nil {
		return nil, errors.New("cannot read the trusted Iori maintenance certificate file")
	}
	key, err := trustedfile.Read(opts.keyFile, maxKeyFileSize, true)
	if err != nil {
		return nil, errors.New("cannot read the protected Iori maintenance key file")
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, errors.New("invalid Iori maintenance TLS key pair")
	}
	return ownerhttp.New(ownerhttp.Config{
		Origin: opts.origin, Path: closePath, PeerURI: opts.peer, RootCAs: roots,
		ClientCertificate: pair, Timeout: requestTimeout, RequestLimit: maxRequestSize, ResponseLimit: maxResponseSize,
	})
}
