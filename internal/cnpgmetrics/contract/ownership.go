// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package contract

import (
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	Namespace            = "prt-cnpg"
	Database             = "application"
	MaxOwnershipLifetime = 10 * time.Second
)

var (
	ErrUnavailable = errors.New("CNPG metrics unavailable")
	ErrOwnership   = errors.New("CNPG metrics ownership unconfirmed")
)

var clusterName = regexp.MustCompile(`^iori-[0-9a-f]{24}-pg$`)
var podSuffix = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)

func ValidClusterName(name string) bool { return clusterName.MatchString(name) }

func ValidPodName(cluster, pod string) bool {
	suffix, ok := strings.CutPrefix(pod, cluster+"-")
	return ValidClusterName(cluster) && ok && podSuffix.MatchString(suffix)
}

// Ownership describes the interval proven for the current primary Pod and
// PostgreSQL container. Observe obtains it through bounded native reads.
type Ownership struct {
	ClusterID   string    `json:"clusterId"`
	ClusterName string    `json:"clusterName"`
	ClusterUID  string    `json:"clusterUid"`
	DatabaseUID string    `json:"databaseUid"`
	PodName     string    `json:"podName"`
	PodUID      string    `json:"podUid"`
	Since       time.Time `json:"since"`
	ObservedAt  time.Time `json:"observedAt"`
	FreshUntil  time.Time `json:"freshUntil"`
}

func (o Ownership) Valid(now time.Time) bool {
	return jwsv1.ValidID(o.ClusterID) && ValidPodName(o.ClusterName, o.PodName) && jwsv1.ValidJTI(o.ClusterUID) &&
		jwsv1.ValidJTI(o.PodUID) && jwsv1.ValidJTI(o.DatabaseUID) && o.ClusterUID != o.PodUID &&
		o.DatabaseUID != o.ClusterUID && o.DatabaseUID != o.PodUID && !o.Since.IsZero() &&
		!o.Since.After(o.ObservedAt) && !o.ObservedAt.After(now) && now.Before(o.FreshUntil) &&
		!o.FreshUntil.After(o.ObservedAt.Add(MaxOwnershipLifetime))
}

func (o Ownership) SameLifetime(other Ownership) bool {
	return o.ClusterID == other.ClusterID && o.ClusterName == other.ClusterName && o.ClusterUID == other.ClusterUID &&
		o.DatabaseUID == other.DatabaseUID && o.PodName == other.PodName && o.PodUID == other.PodUID && o.Since.Equal(other.Since)
}
