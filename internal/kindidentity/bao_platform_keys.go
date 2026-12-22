// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

const platformKeyWriterTokenFile = "/var/run/iori/bao-platform-key-auth/token"

// ReconcileOpenBaoPlatformKeys is a separate periodic leg. Downstream Helm
// releases must be able to install their consumers before this leg completes.
func ReconcileOpenBaoPlatformKeys(ctx context.Context, kubernetesOrigin string) error {
	profile, err := configuredKindPKIProfile()
	if err != nil {
		return err
	}
	api, err := openPlatformAPIOrigin(kubernetesOrigin)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	auditor, closeAudit, err := openPlatformAudit(ctx)
	if err != nil {
		return err
	}
	defer closeAudit()
	config, err := readBaoAudit(ctx, auditor, FoundationKVConfigPath)
	if err != nil {
		return err
	}
	if config["cas_required"] != true {
		return errors.New("OpenBao platform key storage does not require CAS")
	}

	ctx, cancel := context.WithDeadline(ctx, auditor.until)
	defer cancel()
	read := platformsecrets.NewHTTPStore(auditor.bao.http, auditor.bao.origin, auditor.token)
	put := newPlatformKeyWriter(platformKeyWriterTokenFile, os.Getenv("IORI_CONTROLLER_POD_NAME"), os.Getenv("IORI_CONTROLLER_POD_UID"), func() (baoClient, error) {
		return openPlatformListener()
	})
	ensure := ensurePublicPlatformKey(read.Metadata, put)
	browserEnabled := gatewayBrowserEnabled()
	var problems []error
	for _, consumer := range FoundationConsumers() {
		namespace := consumer.Reader.Namespace
		active, err := api.consumerCANamespaceActive(ctx, namespace)
		if err == nil && active {
			var envoyImage string
			envoyImage, err = api.platformConsumerImage(ctx, namespace)
			if err == nil {
				consumer.Keys = platformKeyTargets(consumer, browserEnabled)
				err = api.reconcilePlatformKeys(ctx, consumer, envoyImage, ensure)
			}
		}
		if err != nil && !errors.Is(err, errKubernetesNotFound) && !errors.Is(err, errPlatformKeyConsumerPending) {
			problems = append(problems, fmt.Errorf("platform keys for %s: %w", namespace, err))
		}
		if ctx.Err() != nil {
			return errors.Join(append(problems, ctx.Err())...)
		}
	}
	if profile == databaseKindPKIProfile || profile == fullKindPKIProfile {
		if err := api.reconcileD5LeaseKey(ctx, read); err != nil && !errors.Is(err, errKubernetesNotFound) && !errors.Is(err, errPlatformKeyConsumerPending) {
			problems = append(problems, err)
		}
	}
	return errors.Join(problems...)
}

// The controller provisions the browser key under the Iori installation reservation.
func platformKeyTargets(consumer FoundationConsumer, browserEnabled bool) []platformsecrets.Key {
	if browserEnabled && consumer.Reader.Namespace == "prt-iori" {
		return append(consumer.Keys, platformsecrets.IoriGatewayBrowserSession)
	}
	return consumer.Keys
}

type platformKeyMetadata func(context.Context, platformsecrets.Key) (platformsecrets.Metadata, error)
type createPlatformKey func(context.Context, platformsecrets.Key, []byte) error

func ensurePublicPlatformKey(metadata platformKeyMetadata, create createPlatformKey) ensurePlatformKey {
	return func(ctx context.Context, key platformsecrets.Key, mode platformsecrets.Mode) error {
		err := validPlatformKeyMetadata(ctx, metadata, key)
		if mode != platformsecrets.ModeBootstrap || !errors.Is(err, platformsecrets.ErrNotFound) {
			return err
		}
		value, err := platformsecrets.Generate(key)
		if err != nil {
			return err
		}
		defer clear(value)
		if err := ctx.Err(); err != nil {
			return err
		}
		writeErr := create(ctx, key, value)
		// A lost response or concurrent CAS0 can be accepted only after a
		// separate metadata observation confirms the immutable first version.
		if err := validPlatformKeyMetadata(ctx, metadata, key); err != nil {
			return errors.Join(errors.New("could not confirm the platform key created by CAS0"), writeErr, err)
		}
		return nil
	}
}

func validPlatformKeyMetadata(ctx context.Context, read platformKeyMetadata, key platformsecrets.Key) error {
	version, err := read(ctx, key)
	if err != nil {
		return err
	}
	if version.CurrentVersion != 1 || version.Deleted || version.Destroyed {
		return errors.New("the expected first platform key version is unavailable")
	}
	return ctx.Err()
}

func newPlatformKeyWriter(tokenFile, podName, podUID string, open func() (baoClient, error)) createPlatformKey {
	allowed := make(map[platformsecrets.Key]bool)
	browserEnabled := gatewayBrowserEnabled()
	for _, consumer := range FoundationConsumers() {
		for _, key := range platformKeyTargets(consumer, browserEnabled) {
			allowed[key] = true
		}
	}
	return func(ctx context.Context, key platformsecrets.Key, value []byte) error {
		if !allowed[key] {
			return errors.New("unconfigured OpenBao platform key target")
		}
		actor := foundationPlatformKeyWriter()
		jwt, claims, err := readPlatformPodToken(ctx, tokenFile, actor.Audience(), kubernetesIssuer, podName, podUID)
		if err != nil {
			return errors.New("OpenBao platform key writer Pod token is unavailable")
		}
		bao, err := open()
		if err != nil {
			return err
		}
		defer bao.http.CloseIdleConnections()
		ctx, cancel := context.WithDeadline(ctx, time.Unix(claims.expiresAt, 0))
		defer cancel()
		token, until, err := bao.loginKubernetesBatch(ctx, "auth/"+FoundationAuthMount+"/login", jwt, claims.accountUID, actor, FoundationTokenTTLSeconds*time.Second)
		if err != nil {
			return err
		}
		ctx, expire := context.WithDeadline(ctx, until)
		defer expire()
		return platformsecrets.NewHTTPStore(bao.http, bao.origin, token).Create(ctx, key, value)
	}
}
