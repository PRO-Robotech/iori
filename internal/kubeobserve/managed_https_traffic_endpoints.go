// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"encoding/json"
	"net/netip"
	"slices"
)

const (
	managedHTTPSServiceNameLabel   = "kubernetes.io/service-name"
	managedHTTPSEndpointOwnerLabel = "endpointslice.kubernetes.io/managed-by"
	managedHTTPSEndpointController = "endpointslice-controller.k8s.io"
)

func managedHTTPSServiceFamilies(raw json.RawMessage) (map[string]bool, error) {
	var clusterIP string
	var clusterIPs, families []string
	var publishNotReady bool
	if readObject(raw, map[string]any{"clusterIP": &clusterIP, "clusterIPs": &clusterIPs,
		"ipFamilies": &families, "publishNotReadyAddresses": &publishNotReady,
	}) != nil {
		return nil, ErrInvalidResponse
	}
	if publishNotReady || len(clusterIPs) == 0 || len(clusterIPs) > 2 ||
		len(clusterIPs) != len(families) || clusterIP != clusterIPs[0] {
		return nil, ErrManagedHTTPSMismatch
	}
	result := make(map[string]bool, len(families))
	for i, family := range families {
		_, actual, ok := managedHTTPSAddress(clusterIPs[i])
		if !ok || actual != family || result[family] {
			return nil, ErrManagedHTTPSMismatch
		}
		result[family] = true
	}
	return result, nil
}

func managedHTTPSPodAddresses(raw json.RawMessage, primary string, families map[string]bool) ([]netip.Addr, error) {
	var status json.RawMessage
	var podIPs []struct{ IP string }
	if readObject(raw, map[string]any{"status": &status}) != nil ||
		readObject(status, map[string]any{"podIPs": &podIPs}) != nil || len(podIPs) > 2 {
		return nil, ErrInvalidResponse
	}
	primaryIP, _, ok := managedHTTPSAddress(primary)
	if !ok {
		return nil, ErrManagedHTTPSMismatch
	}
	if len(podIPs) == 0 {
		podIPs = append(podIPs, struct{ IP string }{primary})
	}
	var addresses []netip.Addr
	seen := make(map[string]bool, len(podIPs))
	for i, podIP := range podIPs {
		ip, family, ok := managedHTTPSAddress(podIP.IP)
		if !ok || seen[family] || (i == 0 && ip != primaryIP) {
			return nil, ErrManagedHTTPSMismatch
		}
		seen[family] = true
		if families[family] {
			addresses = append(addresses, ip)
		}
	}
	if len(addresses) != len(families) {
		return nil, ErrManagedHTTPSPending
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	return addresses, nil
}

func managedHTTPSAddress(raw string) (netip.Addr, string, bool) {
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.IsGlobalUnicast() || ip.Zone() != "" || ip.Is4In6() {
		return netip.Addr{}, "", false
	}
	if ip.Is4() {
		return ip, "IPv4", true
	}
	return ip, "IPv6", true
}

type managedHTTPSEndpointPort struct {
	Name, Protocol string
	Port           uint16
	AppProtocol    *string
}

type managedHTTPSEndpoint struct {
	Addresses  []string
	NodeName   string
	Conditions struct{ Ready, Serving, Terminating *bool }
	TargetRef  struct {
		Kind, APIVersion, Namespace, Name, UID, ResourceVersion, FieldPath string
	}
}

func verifyManagedHTTPSEndpointSlice(raw json.RawMessage, plan *ManagedHTTPSRoute, serviceUID string,
	families map[string]bool, expected map[netip.Addr]managedHTTPSPodEndpoint,
) error {
	var meta json.RawMessage
	var family string
	var ports []managedHTTPSEndpointPort
	var endpoints []managedHTTPSEndpoint
	var owners []OwnerReference
	var labels podLabels
	if readObject(raw, map[string]any{"metadata": &meta, "addressType": &family, "ports": &ports, "endpoints": &endpoints}) != nil ||
		readObject(meta, map[string]any{"ownerReferences": &owners, "labels": &labels}) != nil ||
		endpoints == nil || len(endpoints) > maxPods {
		return ErrInvalidResponse
	}
	service := OwnerReference{APIVersion: "v1", Kind: "Service", Name: plan.backendName(), UID: UID(serviceUID), Controller: true}
	if !families[family] || len(owners) != 1 || owners[0] != service ||
		labels[managedHTTPSEndpointOwnerLabel] != managedHTTPSEndpointController {
		return ErrManagedHTTPSMismatch
	}
	if len(ports) == 0 && len(endpoints) == 0 {
		return nil
	}
	if len(ports) != 1 || ports[0].Name != "http" || ports[0].Protocol != "TCP" || ports[0].Port != plan.target.Port ||
		(ports[0].AppProtocol != nil && *ports[0].AppProtocol != "http") {
		return ErrManagedHTTPSMismatch
	}
	for _, endpoint := range endpoints {
		if err := endpoint.check(family, expected); err != nil {
			return err
		}
	}
	return nil
}

func (endpoint managedHTTPSEndpoint) check(family string, expected map[netip.Addr]managedHTTPSPodEndpoint) error {
	conditions, target := endpoint.Conditions, endpoint.TargetRef
	if len(endpoint.Addresses) != 1 || target.Kind != "Pod" || (target.APIVersion != "" && target.APIVersion != "v1") ||
		target.FieldPath != "" {
		return ErrManagedHTTPSMismatch
	}
	ip, actual, ok := managedHTTPSAddress(endpoint.Addresses[0])
	want, found := expected[ip]
	if !ok || actual != family || !found || target.Namespace != want.pod.Namespace ||
		target.Name != want.pod.Name || target.UID != want.pod.UID ||
		(endpoint.NodeName != "" && endpoint.NodeName != want.nodeName) {
		return ErrManagedHTTPSMismatch
	}
	if conditions.Ready == nil || !*conditions.Ready || conditions.Serving == nil || !*conditions.Serving ||
		conditions.Terminating == nil || *conditions.Terminating {
		return ErrManagedHTTPSPending
	}
	delete(expected, ip)
	return nil
}
