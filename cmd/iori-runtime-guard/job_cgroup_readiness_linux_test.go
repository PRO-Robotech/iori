// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"testing"

	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

func TestJobCgroupRuntimeReadinessRequiresExactDriversAndHandler(t *testing.T) {
	for _, tc := range []struct {
		name, driver, runtimeType, sandboxer, options string
		global                                        *cri.LinuxRuntimeConfiguration
		handler                                       string
		ready                                         bool
		wantDriver, wantHandler                       bool
	}{
		{"systemd", "systemd", "io.containerd.runc.v2", "podsandbox", `{"SystemdCgroup":true}`,
			&cri.LinuxRuntimeConfiguration{CgroupDriver: cri.CgroupDriver_SYSTEMD}, "iori-runc", true, true, true},
		{"cgroupfs", "cgroupfs", "io.containerd.runc.v2", "podsandbox", `{"SystemdCgroup":false}`,
			&cri.LinuxRuntimeConfiguration{CgroupDriver: cri.CgroupDriver_CGROUPFS}, "iori-runc", true, true, true},
		{"absent global config", "systemd", "io.containerd.runc.v2", "podsandbox", `{"SystemdCgroup":true}`,
			nil, "iori-runc", true, false, true},
		{"different global driver", "systemd", "io.containerd.runc.v2", "podsandbox", `{"SystemdCgroup":true}`,
			&cri.LinuxRuntimeConfiguration{CgroupDriver: cri.CgroupDriver_CGROUPFS}, "iori-runc", true, false, true},
		{"different handler driver", "systemd", "io.containerd.runc.v2", "podsandbox", `{"SystemdCgroup":false}`,
			&cri.LinuxRuntimeConfiguration{}, "iori-runc", true, true, false},
		{"implicit handler driver", "cgroupfs", "io.containerd.runc.v2", "podsandbox", `{}`,
			&cri.LinuxRuntimeConfiguration{CgroupDriver: cri.CgroupDriver_CGROUPFS}, "iori-runc", true, true, false},
		{"other shim", "systemd", "io.other.v2", "podsandbox", `{"SystemdCgroup":true}`,
			&cri.LinuxRuntimeConfiguration{}, "iori-runc", true, true, false},
		{"other sandboxer", "systemd", "io.containerd.runc.v2", "shim", `{"SystemdCgroup":true}`,
			&cri.LinuxRuntimeConfiguration{}, "iori-runc", true, true, false},
		{"missing registered handler", "systemd", "io.containerd.runc.v2", "podsandbox", `{"SystemdCgroup":true}`,
			&cri.LinuxRuntimeConfiguration{}, "unobserved", true, true, false},
		{"runtime not ready", "systemd", "io.containerd.runc.v2", "podsandbox", `{"SystemdCgroup":true}`,
			&cri.LinuxRuntimeConfiguration{}, "iori-runc", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := jobPodCgroupConfig{RuntimeHandler: "iori-runc", Driver: tc.driver}
			body := fmt.Sprintf(`{"containerd":{"runtimes":{"iori-runc":{"runtimeType":%q,"sandboxer":%q,"options":%s}}}}`,
				tc.runtimeType, tc.sandboxer, tc.options)
			status := &cri.StatusResponse{
				Status:          &cri.RuntimeStatus{Conditions: []*cri.RuntimeCondition{{Type: cri.RuntimeReady, Status: tc.ready}}},
				RuntimeHandlers: []*cri.RuntimeHandler{{Name: tc.handler}},
				Info:            map[string]string{"config": body},
			}
			if got := cfg.matchesRuntimeDriver(tc.global); got != tc.wantDriver {
				t.Fatalf("CRI driver match = %v, want %v", got, tc.wantDriver)
			}
			if got := cfg.matchesRuntimeHandler(status); got != tc.wantHandler {
				t.Fatalf("CRI handler match = %v, want %v", got, tc.wantHandler)
			}
		})
	}
}
