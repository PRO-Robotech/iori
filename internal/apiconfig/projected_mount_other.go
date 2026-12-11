//go:build unix && !linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

func readOnlyProjectionMount(int, int) bool { return false }
