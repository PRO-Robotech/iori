//go:build !unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

func loadInstalledPublicPinValues([]string) (map[string]string, error) {
	return nil, errInstalledPublicPins
}

func loadProjectedPublicPinValues(string, []string) (map[string]string, error) {
	return nil, errInstalledPublicPins
}
