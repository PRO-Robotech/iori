// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package criguard

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	cri "k8s.io/cri-api/pkg/apis/runtime/v1"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	managedContainerName = "app"
	maxPolicyObjectBytes = 4 << 20
	maxPolicyTokenBytes  = 16 << 10
)

var (
	ErrInvalidPolicy     = errors.New("invalid CREATE policy configuration")
	ErrCreateDenied      = errors.New("CREATE does not match the installed Kubernetes policy")
	ErrPolicyUnavailable = errors.New("Kubernetes CREATE policy observation unavailable")

	policyDNSLabel  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	policyDigest    = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	policySandboxID = regexp.MustCompile(`^[a-f0-9]{64}$`)
	policyBearer    = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`)
)

type KubernetesPolicyConfig struct {
	Origin                  string
	RootCAs                 *x509.CertPool
	Credentials             kubeobserve.CredentialProvider
	Timeout                 time.Duration
	NodeName                string
	NodeUID                 kubeobserve.UID
	Namespaces              map[string]NamespacePolicy
	TerminalJobRuntimeClass string
}

// NamespacePolicy protects every regular app container in a managed Namespace.
// Other containers require a separate pin to a Pod lifetime or ServiceAccount.
type NamespacePolicy struct {
	UID        kubeobserve.UID `json:"uid"`
	Managed    bool            `json:"managed"`
	Exemptions []ContainerPin  `json:"exemptions"`
}

// ContainerPin allows an explicitly profiled container outside the regular
// managed app shape. It still needs the same OCI manifest attestation.
// A ServiceAccount pin without a Pod identity permits replacement Pods. The
// installation controls which Pods can use a ServiceAccount granted this way.
type ContainerPin struct {
	PodName            string          `json:"podName"`
	PodUID             kubeobserve.UID `json:"podUid"`
	ServiceAccountName string          `json:"serviceAccountName"`
	ContainerName      string          `json:"containerName"`
	Image              string          `json:"image"`
	ConfigDigest       string          `json:"configDigest"`
	Init               bool            `json:"init"`
}

// CreateDecision is valid for the inspected CREATE only. Exempt identifies a
// matched explicit profile. Every decision requires durable OCI birth evidence.
type CreateDecision struct {
	Pod              kubeobserve.Pod
	NamespaceUID     kubeobserve.UID
	Expected         kubeobserve.ExpectedImageConfig
	RuntimeClassName string
	Exempt           bool
	TerminalJobUID   kubeobserve.UID
	PrepareQuery     workloaddelivery.PrepareQuery
	PrepareWriterUID uint32
}

type KubernetesPolicy struct {
	origin                  url.URL
	http                    *http.Client
	credentials             kubeobserve.CredentialProvider
	timeout                 time.Duration
	nodeName                string
	nodeUID                 kubeobserve.UID
	namespaces              map[string]NamespacePolicy
	terminalJobRuntimeClass string
}

func NewKubernetesPolicy(cfg KubernetesPolicyConfig) (*KubernetesPolicy, error) {
	origin, err := ioriclient.NormalizeOrigin(cfg.Origin)
	if err != nil || cfg.RootCAs == nil || cfg.RootCAs.Equal(x509.NewCertPool()) || cfg.Credentials == nil ||
		cfg.Timeout <= 0 || cfg.Timeout > 30*time.Second || !policyDNSName(cfg.NodeName) ||
		!jwsv1.ValidID(string(cfg.NodeUID)) || len(cfg.Namespaces) == 0 ||
		(cfg.TerminalJobRuntimeClass != "" && !policyDNSName(cfg.TerminalJobRuntimeClass)) {
		return nil, ErrInvalidPolicy
	}
	namespaces := make(map[string]NamespacePolicy, len(cfg.Namespaces))
	for namespace, profile := range cfg.Namespaces {
		if !policyDNSLabel.MatchString(namespace) || !jwsv1.ValidID(string(profile.UID)) ||
			(!profile.Managed && len(profile.Exemptions) == 0) {
			return nil, ErrInvalidPolicy
		}
		pins := make(map[ContainerPin]struct{}, len(profile.Exemptions))
		for _, pin := range profile.Exemptions {
			_, duplicate := pins[pin]
			if duplicate || !pin.valid(profile.Managed) {
				return nil, ErrInvalidPolicy
			}
			pins[pin] = struct{}{}
		}
		profile.Exemptions = append([]ContainerPin(nil), profile.Exemptions...)
		namespaces[namespace] = profile
	}
	endpoint, err := url.Parse(origin)
	if err != nil {
		return nil, ErrInvalidPolicy
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return &KubernetesPolicy{
		origin: *endpoint, credentials: cfg.Credentials, timeout: cfg.Timeout, nodeName: cfg.NodeName, nodeUID: cfg.NodeUID,
		namespaces: namespaces, terminalJobRuntimeClass: cfg.TerminalJobRuntimeClass,
		http: &http.Client{
			Transport: &http.Transport{
				DialContext:     (&net.Dialer{Timeout: cfg.Timeout}).DialContext,
				TLSClientConfig: &tls.Config{RootCAs: cfg.RootCAs.Clone(), ServerName: endpoint.Hostname(), MinVersion: tls.VersionTLS12},
				Protocols:       protocols, TLSHandshakeTimeout: cfg.Timeout, DisableCompression: true,
				MaxConnsPerHost: 8, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second, MaxResponseHeaderBytes: 32 << 10,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (pin ContainerPin) valid(managed bool) bool {
	if !policyDNSLabel.MatchString(pin.ContainerName) || (managed && (!pin.Init || pin.ContainerName == managedContainerName)) ||
		!policyDigest.MatchString(pin.ConfigDigest) {
		return false
	}
	if image, err := spec.ParseImage(pin.Image); err != nil || image.Digest == pin.ConfigDigest {
		return false
	}
	if pin.PodName == "" && pin.PodUID == "" {
		return policyDNSName(pin.ServiceAccountName)
	}
	return policyDNSName(pin.PodName) && jwsv1.ValidID(string(pin.PodUID)) &&
		(pin.ServiceAccountName == "" || policyDNSName(pin.ServiceAccountName))
}

// ResolveCreate requires the guard to supply metadata read from the actual
// upstream sandbox for request.PodSandboxId. A direct kubelet transport is
// responsible for the remaining execution parameters such as mounts and args.
func (p *KubernetesPolicy) ResolveCreate(ctx context.Context, request *cri.CreateContainerRequest,
	sandbox *cri.PodSandboxMetadata,
) (CreateDecision, error) {
	if p == nil || p.http == nil {
		return CreateDecision{}, ErrInvalidPolicy
	}
	requested := request.GetSandboxConfig().GetMetadata()
	config := request.GetConfig()
	name := config.GetMetadata().GetName()
	image := config.GetImage()
	profile, pinned := p.namespaces[sandbox.GetNamespace()]
	if !pinned || !policyDNSName(sandbox.GetName()) || !jwsv1.ValidID(sandbox.GetUid()) ||
		requested.GetNamespace() != sandbox.GetNamespace() || requested.GetName() != sandbox.GetName() ||
		requested.GetUid() != sandbox.GetUid() || requested.GetAttempt() != sandbox.GetAttempt() ||
		!policySandboxID.MatchString(request.GetPodSandboxId()) || !policyDNSLabel.MatchString(name) ||
		!policyDigest.MatchString(image.GetImage()) || len(image.GetUserSpecifiedImage()) > 512 {
		return CreateDecision{}, ErrCreateDenied
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	token, err := p.policyToken(ctx)
	if err != nil {
		return CreateDecision{}, err
	}
	pod, err := p.readSandboxPod(ctx, token, sandbox, profile.UID)
	if err != nil {
		return CreateDecision{}, err
	}
	decision, err := profile.classify(pod, name, image)
	if err != nil {
		return CreateDecision{}, err
	}
	if err := p.confirmSandboxScope(ctx, token, sandbox.GetNamespace(), profile.UID); err != nil {
		return CreateDecision{}, err
	}
	if !decision.Exempt {
		decision.TerminalJobUID, decision.PrepareQuery, decision.PrepareWriterUID, err = p.terminalJobPrepare(ctx, token, pod, decision)
		if err != nil {
			return CreateDecision{}, err
		}
	}
	return decision, nil
}

func (p *KubernetesPolicy) policyToken(ctx context.Context) (string, error) {
	token, err := p.credentials(ctx)
	if err != nil || ctx.Err() != nil || len(token) > maxPolicyTokenBytes || !policyBearer.MatchString(token) {
		return "", ErrPolicyUnavailable
	}
	return token, nil
}

func (p *KubernetesPolicy) readSandboxPod(ctx context.Context, token string, sandbox *cri.PodSandboxMetadata,
	namespaceUID kubeobserve.UID,
) (policyPod, error) {
	if err := p.checkNode(ctx, token); err != nil {
		return policyPod{}, err
	}
	namespacePath := "/api/v1/namespaces/" + sandbox.GetNamespace()
	if err := p.checkNamespace(ctx, namespacePath, token, sandbox.GetNamespace(), namespaceUID); err != nil {
		return policyPod{}, err
	}
	var pod policyPod
	if err := p.read(ctx, namespacePath+"/pods/"+sandbox.GetName(), token, &pod); err != nil {
		return policyPod{}, err
	}
	if pod.APIVersion != "v1" || pod.Kind != "Pod" || pod.Metadata.Name != sandbox.GetName() ||
		pod.Metadata.Namespace != sandbox.GetNamespace() || string(pod.Metadata.UID) != sandbox.GetUid() ||
		pod.Metadata.DeletionTimestamp != nil || !jwsv1.ValidID(string(pod.Metadata.ResourceVersion)) ||
		pod.Spec.NodeName != p.nodeName {
		return policyPod{}, ErrCreateDenied
	}
	return pod, nil
}

func (p *KubernetesPolicy) confirmSandboxScope(ctx context.Context, token, namespace string, uid kubeobserve.UID) error {
	if err := p.checkNamespace(ctx, "/api/v1/namespaces/"+namespace, token, namespace, uid); err != nil {
		return err
	}
	return p.checkNode(ctx, token)
}

func (profile NamespacePolicy) classify(pod policyPod, name string, image *cri.ImageSpec) (CreateDecision, error) {
	var specImage string
	var found, init bool
	for i, containers := range [][]policyContainer{pod.Spec.Containers, pod.Spec.InitContainers, pod.Spec.EphemeralContainers} {
		for _, candidate := range containers {
			if candidate.Name != name {
				continue
			}
			if found || i == 2 {
				return CreateDecision{}, ErrCreateDenied
			}
			specImage, found, init = candidate.Image, true, i == 1
		}
	}
	if !found || specImage == "" || specImage != image.GetUserSpecifiedImage() {
		return CreateDecision{}, ErrCreateDenied
	}
	parsed, err := spec.ParseImage(specImage)
	if err != nil || parsed.Digest == image.GetImage() {
		return CreateDecision{}, ErrCreateDenied
	}
	decision := CreateDecision{
		Pod: kubeobserve.Pod{
			Name: pod.Metadata.Name, Namespace: pod.Metadata.Namespace, UID: pod.Metadata.UID,
			ResourceVersion: pod.Metadata.ResourceVersion, NodeName: pod.Spec.NodeName,
			ServiceAccountName: pod.Spec.ServiceAccountName, HostNetwork: pod.Spec.HostNetwork,
		},
		NamespaceUID:     profile.UID,
		RuntimeClassName: pod.Spec.RuntimeClassName,
		// The config digest comes from the CRI request. The native reader
		// must verify its binding to the selected manifest before Start.
		Expected: kubeobserve.ExpectedImageConfig{
			Repository: parsed.Registry + "/" + parsed.Repository, ManifestDigest: parsed.Digest, ConfigDigest: image.GetImage(),
		},
	}
	if profile.Managed && name == managedContainerName {
		if init {
			return CreateDecision{}, ErrCreateDenied
		}
		return decision, nil
	}
	for _, pin := range profile.Exemptions {
		if (pin.PodName == "" || (pin.PodName == pod.Metadata.Name && pin.PodUID == pod.Metadata.UID)) &&
			(pin.ServiceAccountName == "" || pin.ServiceAccountName == pod.Spec.ServiceAccountName) &&
			pin.ContainerName == name && pin.Init == init && pin.Image == specImage && pin.ConfigDigest == image.GetImage() {
			decision.Exempt = true
			return decision, nil
		}
	}
	return CreateDecision{}, ErrCreateDenied
}

type policyMetadata struct {
	Name              string                      `json:"name"`
	Namespace         string                      `json:"namespace"`
	UID               kubeobserve.UID             `json:"uid"`
	ResourceVersion   kubeobserve.ResourceVersion `json:"resourceVersion"`
	DeletionTimestamp *time.Time                  `json:"deletionTimestamp"`
}

type policyContainer struct {
	Name            string                  `json:"name"`
	Image           string                  `json:"image"`
	Command         []string                `json:"command"`
	Args            []string                `json:"args"`
	VolumeMounts    []policyMount           `json:"volumeMounts"`
	VolumeDevices   []json.RawMessage       `json:"volumeDevices"`
	SecurityContext policyContainerSecurity `json:"securityContext"`
}

type policyContainerSecurity struct {
	RunAsUser                int64  `json:"runAsUser"`
	RunAsGroup               int64  `json:"runAsGroup"`
	RunAsNonRoot             bool   `json:"runAsNonRoot"`
	ReadOnlyRootFilesystem   bool   `json:"readOnlyRootFilesystem"`
	Privileged               bool   `json:"privileged"`
	AllowPrivilegeEscalation *bool  `json:"allowPrivilegeEscalation"`
	ProcMount                string `json:"procMount"`
	Capabilities             struct {
		Add  []string `json:"add"`
		Drop []string `json:"drop"`
	} `json:"capabilities"`
}

type policyPod struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		policyMetadata
		Annotations     map[string]string      `json:"annotations,omitempty"`
		OwnerReferences []policyOwnerReference `json:"ownerReferences,omitempty"`
	} `json:"metadata"`
	Spec struct {
		NodeName                     string            `json:"nodeName"`
		ServiceAccountName           string            `json:"serviceAccountName"`
		RuntimeClassName             string            `json:"runtimeClassName"`
		RestartPolicy                string            `json:"restartPolicy,omitempty"`
		AutomountServiceAccountToken *bool             `json:"automountServiceAccountToken"`
		HostNetwork                  bool              `json:"hostNetwork"`
		HostPID                      bool              `json:"hostPID"`
		HostIPC                      bool              `json:"hostIPC"`
		ShareProcessNamespace        bool              `json:"shareProcessNamespace"`
		Containers                   []policyContainer `json:"containers"`
		InitContainers               []policyContainer `json:"initContainers"`
		EphemeralContainers          []policyContainer `json:"ephemeralContainers"`
		Volumes                      []policyVolume    `json:"volumes"`
	} `json:"spec"`
	Status struct {
		QoSClass podCgroupQoS `json:"qosClass"`
	} `json:"status"`
}

func (p *KubernetesPolicy) checkNode(ctx context.Context, token string) error {
	var node struct {
		APIVersion string         `json:"apiVersion"`
		Kind       string         `json:"kind"`
		Metadata   policyMetadata `json:"metadata"`
	}
	if err := p.read(ctx, "/api/v1/nodes/"+p.nodeName, token, &node); err != nil {
		return err
	}
	if node.APIVersion != "v1" || node.Kind != "Node" || node.Metadata.Name != p.nodeName ||
		node.Metadata.Namespace != "" || node.Metadata.UID != p.nodeUID || node.Metadata.DeletionTimestamp != nil {
		return ErrCreateDenied
	}
	return nil
}

func (p *KubernetesPolicy) checkNamespace(ctx context.Context, path, token, name string, uid kubeobserve.UID) error {
	var namespace struct {
		APIVersion string         `json:"apiVersion"`
		Kind       string         `json:"kind"`
		Metadata   policyMetadata `json:"metadata"`
		Status     struct {
			Phase string `json:"phase"`
		} `json:"status"`
	}
	if err := p.read(ctx, path, token, &namespace); err != nil {
		return err
	}
	if namespace.APIVersion != "v1" || namespace.Kind != "Namespace" || namespace.Metadata.Name != name ||
		namespace.Metadata.Namespace != "" || namespace.Metadata.UID != uid ||
		namespace.Metadata.DeletionTimestamp != nil || namespace.Status.Phase != "Active" {
		return ErrCreateDenied
	}
	return nil
}

func (p *KubernetesPolicy) read(ctx context.Context, path, token string, out any) error {
	endpoint := p.origin
	endpoint.Path = path
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return ErrPolicyUnavailable
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Cache-Control", "no-cache, no-store")
	response, err := p.http.Do(request)
	if err != nil {
		return ErrPolicyUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return ErrCreateDenied
	}
	mediaType, parameters, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	charset, hasCharset := parameters["charset"]
	if response.StatusCode != http.StatusOK || err != nil || mediaType != "application/json" ||
		(hasCharset && !strings.EqualFold(charset, "utf-8")) || len(response.Header.Values("Content-Type")) != 1 ||
		len(response.Header.Values("Content-Encoding")) != 0 || response.ContentLength > maxPolicyObjectBytes {
		return ErrPolicyUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxPolicyObjectBytes+1))
	if err != nil || ctx.Err() != nil || len(body) > maxPolicyObjectBytes || !utf8.Valid(body) || json.Unmarshal(body, out) != nil {
		return ErrPolicyUnavailable
	}
	return nil
}

func policyDNSName(value string) bool {
	if len(value) > 253 {
		return false
	}
	for label := range strings.SplitSeq(value, ".") {
		if !policyDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}
