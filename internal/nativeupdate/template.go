// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package nativeupdate

import (
	"encoding/json"

	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

type object = map[string]any

func expectedTemplate(raw json.RawMessage, applicationID string) (object, error) {
	template, err := nativecreate.DecodeObject(raw)
	if err != nil {
		return nil, ErrMismatch
	}
	pod, _ := template["spec"].(object)
	if pod["serviceAccountName"] != applicationID || pod["automountServiceAccountToken"] != false ||
		pod["enableServiceLinks"] != false {
		return nil, ErrMismatch
	}
	nativecreate.DefaultDeploymentPodTemplate(template)
	// The renderer supplies an explicit token expiration and a projected
	// token volume. Deployment defaulting adds the projected file mode.
	// https://github.com/kubernetes/kubernetes/blob/v1.36.1/pkg/apis/core/v1/defaults.go#L258-L269
	volumes, _ := pod["volumes"].([]any)
	for _, value := range volumes {
		volume, _ := value.(object)
		if projected, ok := volume["projected"].(object); ok && projected["defaultMode"] == nil {
			projected["defaultMode"] = json.Number("420")
		}
	}
	// The ordinary renderer can emit an HTTP readiness probe. Kubernetes
	// defaults a zero or omitted probe threshold to the following values.
	// https://github.com/kubernetes/kubernetes/blob/v1.36.1/pkg/apis/core/v1/defaults.go#L221-L234
	containers, _ := pod["containers"].([]any)
	for _, value := range containers {
		container, _ := value.(object)
		if probe, ok := container["readinessProbe"].(object); ok {
			for field, value := range map[string]json.Number{
				"timeoutSeconds": "1", "periodSeconds": "10", "successThreshold": "1", "failureThreshold": "3",
			} {
				if current := probe[field]; current == nil || current == json.Number("0") {
					probe[field] = value
				}
			}
		}
	}
	return template, nil
}
