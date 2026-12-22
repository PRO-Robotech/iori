// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"errors"
	"time"
)

const kyvernoProfileNamespace = "prt-kyverno"

// Kyverno v1.20 reads a separate CA Secret per webhook. Both contain only
// the public system root. kube-apiserver verifies each distinct Service DNS
// name and cert-manager keeps the two serving keys in separate Secrets.
func kyvernoWebhookTrust(rootPEM []byte, now time.Time) (consumerCAGroup, error) {
	root, err := kindRoot(string(rootPEM), now)
	if err != nil || !bytes.Equal(rootPEM, trustManagerPEM(root)) {
		return consumerCAGroup{}, errors.New("invalid projected OpenBao root for Kyverno webhooks")
	}
	return consumerCAGroup{namespace: kyvernoProfileNamespace, secrets: []cnpgPublicSecret{
		consumerCASecret(kyvernoProfileNamespace, "iori-kyverno-svc.prt-kyverno.svc.kyverno-tls-ca", "tls.crt", rootPEM),
		consumerCASecret(kyvernoProfileNamespace, "kyverno-cleanup-controller.prt-kyverno.svc.kyverno-tls-ca", "tls.crt", rootPEM),
	}}, nil
}
