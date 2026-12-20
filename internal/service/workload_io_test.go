// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"testing"

	"github.com/PRO-Robotech/iori/internal/workloadusage"
	"github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

func TestWorkloadIOSumsEachPairAcrossAllPods(t *testing.T) {
	pods := []string{"first", "second"}
	points := map[string]workloadusage.PodMeasurement{
		"first":  {Network: &workloadusage.NetworkRates{Receive: 15, Transmit: 2}, BlockIO: &workloadusage.BlockIORates{Read: 0, Write: 10}},
		"second": {Network: &workloadusage.NetworkRates{Receive: 20, Transmit: 3}},
	}
	network, block := summarizeWorkloadIO(points, pods)
	if network.Status != contract.Available || *network.ReceiveBytesPerSecond != 35 || *network.TransmitBytesPerSecond != 5 ||
		block.Status != contract.NoSamples || block.ReadBytesPerSecond != nil || block.WriteBytesPerSecond != nil {
		t.Fatalf("incomplete cohort: network=%+v, disk=%+v", network, block)
	}
	points["second"] = workloadusage.PodMeasurement{BlockIO: &workloadusage.BlockIORates{Read: 0, Write: 20}}
	network, block = summarizeWorkloadIO(points, pods)
	if network.Status != contract.NoSamples || network.ReceiveBytesPerSecond != nil || network.TransmitBytesPerSecond != nil ||
		block.Status != contract.Available || *block.ReadBytesPerSecond != 0 || *block.WriteBytesPerSecond != 30 {
		t.Fatalf("incomplete cohort: network=%+v, disk=%+v", network, block)
	}
}
