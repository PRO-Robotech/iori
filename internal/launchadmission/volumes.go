// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package launchadmission

import "encoding/json"

// A Kubernetes Volume and a projected source each contain one source field.
// Keeping their complete field sets lets the gate reject mixed and new sources.
type volume = map[string]json.RawMessage

type volumeMount struct {
	Name        string `json:"name"`
	Path        string `json:"mountPath"`
	ReadOnly    *bool  `json:"readOnly,omitempty"`
	SubPath     string `json:"subPath"`
	SubPathExpr string `json:"subPathExpr"`
	Propagation string `json:"mountPropagation"`
	Recursive   string `json:"recursiveReadOnly"`
}

func (m volumeMount) exact(expected string, readOnly bool) bool {
	return m.Path == expected && isTrue(m.ReadOnly) == readOnly &&
		m.SubPath == "" && m.SubPathExpr == "" &&
		(m.Propagation == "" || m.Propagation == "None") &&
		(m.Recursive == "" || m.Recursive == "Disabled")
}
