// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"

	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/spec"
)

// resolveJobPodCgroup trusts Kubernetes for the Pod shape and QoS. The request
// only selects which object to verify. The installed handler is the operator's
// mapping for the policy's terminal Job RuntimeClass.
func (p *KubernetesPolicy) resolveJobPodCgroup(ctx context.Context, scope kubeobserve.ManifestBirthScope,
	request *cri.RunPodSandboxRequest, driver podCgroupDriver, handler string,
) (podCgroupAdmission, kubeobserve.UID, error) {
	sandbox := request.GetConfig().GetMetadata()
	namespace, found := p.namespaces[sandbox.GetNamespace()]
	if !found || !namespace.Managed || scope.NodeUID != string(p.nodeUID) || request.GetRuntimeHandler() != handler ||
		!policyDNSName(sandbox.GetName()) || !jwsv1.ValidJTI(sandbox.GetUid()) {
		return podCgroupAdmission{}, "", ErrCreateDenied
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	token, err := p.policyToken(ctx)
	if err != nil {
		return podCgroupAdmission{}, "", err
	}
	pod, err := p.readSandboxPod(ctx, token, sandbox, namespace.UID)
	if err != nil {
		return podCgroupAdmission{}, "", err
	}

	parent := podCgroupParent(driver, pod.Status.QoSClass, pod.Metadata.UID)
	if parent == "" || request.GetConfig().GetLinux().GetCgroupParent() != parent || !policyDNSName(pod.Spec.ServiceAccountName) ||
		len(pod.Spec.Containers) != 1 || pod.Spec.Containers[0].Name != managedContainerName {
		return podCgroupAdmission{}, "", ErrCreateDenied
	}
	app, err := spec.ParseImage(pod.Spec.Containers[0].Image)
	if err != nil {
		return podCgroupAdmission{}, "", ErrCreateDenied
	}
	jobUID, _, _, err := p.terminalJobPrepare(ctx, token, pod, CreateDecision{
		NamespaceUID: namespace.UID,
		Expected: kubeobserve.ExpectedImageConfig{
			Repository: app.Registry + "/" + app.Repository, ManifestDigest: app.Digest,
		},
	})
	if err != nil {
		return podCgroupAdmission{}, "", err
	}
	if jobUID == "" {
		return podCgroupAdmission{}, "", ErrCreateDenied
	}
	if err := p.confirmSandboxScope(ctx, token, sandbox.GetNamespace(), namespace.UID); err != nil {
		return podCgroupAdmission{}, "", err
	}
	return podCgroupAdmission{
		Scope: scope, NamespaceUID: namespace.UID, QoS: pod.Status.QoSClass, RuntimeHandler: handler,
		Pod: kubeobserve.Pod{
			Name: pod.Metadata.Name, Namespace: pod.Metadata.Namespace, UID: pod.Metadata.UID,
			ResourceVersion: pod.Metadata.ResourceVersion, NodeName: pod.Spec.NodeName,
			ServiceAccountName: pod.Spec.ServiceAccountName, HostNetwork: pod.Spec.HostNetwork,
		},
	}, jobUID, nil
}
