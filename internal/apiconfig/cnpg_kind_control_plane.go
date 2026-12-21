// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	cnpgKindAuditPolicyDigest  = "527fa5e1dfcc3498b95919f6c96541eae0e38955bfbadf1a863b5f87559e489f"
	cnpgKindAuditImageDigest   = "sha256:01f809fd8e1fc928f22ea4e21aaee74f52f7feda0a0b9dacc539acb269e07ca3"
	cnpgKindAuditImageRepo     = "/iori/upstream/registry.k8s.io/kube-apiserver"
	cnpgKindAuditFile          = "/var/log/iori-cnpg-audit/private/events.jsonl"
	cnpgKindAuditPodPath       = "/api/v1/namespaces/kube-system/pods/kube-apiserver-"
	cnpgKindAuditNamespacePath = "/api/v1/namespaces/prt-cnpg"
)

var cnpgKindNodeName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,47}[a-z0-9])?-control-plane$`)

var cnpgKindAuditArgs = []string{
	"--audit-policy-file=/etc/kubernetes/iori-cnpg-audit.yaml",
	"--audit-log-path=" + cnpgKindAuditFile, "--audit-log-format=json", "--audit-log-version=audit.k8s.io/v1",
	"--audit-log-mode=blocking-strict", "--audit-log-truncate-enabled=false",
	"--audit-log-maxsize=32", "--audit-log-maxbackup=2", "--audit-log-maxage=1",
}

// The fixed Kind profile pins the host's public serving certificate and audit
// policy through read-only file mounts. Only the holder of the installation
// control plane can replace these inputs. No API server key is mounted.
type cnpgKindControlPlane struct {
	Node                   string `json:"node"`
	Address                string `json:"address"`
	PodUID                 string `json:"podUid"`
	CAFile                 string `json:"caFile"`
	TokenFile              string `json:"tokenFile"`
	ServingCertificateFile string `json:"servingCertificateFile"`
	PolicyFile             string `json:"policyFile"`
}

type cnpgKindAuditPeer struct {
	enrollment cnpgKindControlPlane
	roots      *x509.CertPool
	epoch      dbordereffect.CNPGNativeAuditCoverageEpoch
	client     *http.Client
	readToken  func(context.Context) (string, error)
}

func (p cnpgKindControlPlane) open(ctx context.Context, timeout time.Duration) (*cnpgKindAuditPeer, error) {
	address, err := netip.ParseAddr(p.Address)
	if err != nil || !address.Is4() || !address.IsPrivate() || address.String() != p.Address || !cnpgKindNodeName.MatchString(p.Node) ||
		!jwsv1.ValidJTI(p.PodUID) || timeout <= 0 || timeout > 30*time.Second ||
		!distinctAssignmentDatabaseFiles(nil, p.CAFile, p.TokenFile, p.ServingCertificateFile, p.PolicyFile) {
		return nil, dborderowner.ErrInvalid
	}
	roots, err := LoadRoots(p.CAFile)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	serving, err := readMaterial(p.ServingCertificateFile, maxCertificateSize, false)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	leaf, rest := pem.Decode(serving)
	if leaf == nil || leaf.Type != "CERTIFICATE" || len(leaf.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, dborderowner.ErrDenied
	}
	cert, err := x509.ParseCertificate(leaf.Bytes)
	if err != nil || cert.IsCA {
		return nil, dborderowner.ErrDenied
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: p.Address, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return nil, dborderowner.ErrDenied
	}
	if !p.validPolicy() {
		return nil, fmt.Errorf("verify mounted Kind CNPG audit policy: %w", dborderowner.ErrDenied)
	}
	pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	transport, err := dbordereffect.NewCNPGKubernetesTransport(p.CAFile, roots, pin)
	if err != nil {
		return nil, err
	}
	transport.DisableCompression = true
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	api := dbordereffect.CNPGWriterGuardAPIServer{Origin: "https://" + p.Address + ":6443", UID: p.PodUID, SPKISHA256: pin}
	peer := &cnpgKindAuditPeer{enrollment: p, roots: roots, client: client, readToken: effectTokenFile(p.TokenFile, true)}
	peer.epoch.APIServer = api
	ns, err := peer.namespace(ctx)
	if err != nil {
		return nil, err
	}
	peer.epoch.Namespace = dbordereffect.NamespaceTarget{Scope: dborderowner.Scope{InstallationID: "iori-mvp"}, ClusterID: "iori-kind", Namespace: databaseInfrastructureNamespace, NamespaceUID: ns}
	peer.epoch.ConfigurationSHA256 = sha256.Sum256([]byte(strings.Join([]string{"iori/cnpg/kind/blocking-strict/v1", p.Node, api.UID,
		api.Origin, hex.EncodeToString(pin[:]), ns, cnpgKindAuditImageDigest, cnpgKindAuditPolicyDigest, strings.Join(cnpgKindAuditArgs, "\n")}, "\x00")))
	return peer, nil
}

func (p cnpgKindControlPlane) validPolicy() bool {
	// This public hostPath is a file bind mount from the unpacked release.
	// The installer and the audit process need not share a Unix identity.
	if p.PolicyFile == cnpgKindAuditPolicyFile {
		return verifyCNPGKindPolicyMount()
	}
	body, err := readMaterial(p.PolicyFile, 8192, false)
	return err == nil && sha256.Sum256(body) == cnpgAuditSHA256(cnpgKindAuditPolicyDigest)
}

type cnpgKindObjectMeta struct {
	Name, Namespace, UID, ResourceVersion string
	DeletionTimestamp                     *time.Time
	Annotations                           map[string]string
}

func (k *cnpgKindAuditPeer) namespace(ctx context.Context) (string, error) {
	raw, err := k.get(ctx, cnpgKindAuditNamespacePath, false)
	if err != nil {
		return "", err
	}
	var ns struct {
		APIVersion, Kind string
		Metadata         cnpgKindObjectMeta
		Status           struct{ Phase string }
	}
	if json.Unmarshal(raw, &ns) != nil || ns.APIVersion != "v1" || ns.Kind != "Namespace" || ns.Metadata.Name != databaseInfrastructureNamespace ||
		!jwsv1.ValidJTI(ns.Metadata.UID) || ns.Metadata.DeletionTimestamp != nil || ns.Status.Phase != "Active" || ns.Metadata.ResourceVersion == "" {
		return "", dborderowner.ErrDenied
	}
	return ns.Metadata.UID, nil
}

type cnpgKindAPIPod struct {
	APIVersion, Kind string
	Metadata         cnpgKindObjectMeta
	Spec             struct {
		NodeName    string
		HostNetwork bool
		Containers  []struct {
			Name, Image   string
			Command, Args []string
			VolumeMounts  []struct {
				Name, MountPath, SubPath, SubPathExpr string
				ReadOnly                              bool
			}
		}
		Volumes []struct {
			Name     string
			HostPath *struct{ Path, Type string }
		}
	}
	Status struct {
		Phase, HostIP, PodIP string
		ContainerStatuses    []struct {
			Name, ImageID  string
			Started, Ready bool
			RestartCount   *int
			State          struct {
				Running *struct{ StartedAt time.Time }
			}
		}
	}
}

func (p cnpgKindControlPlane) verifyPod(raw []byte) (time.Time, error) {
	var obj cnpgKindAPIPod
	if json.Unmarshal(raw, &obj) != nil || obj.Kind != "Pod" || obj.APIVersion != "v1" {
		return time.Time{}, dborderowner.ErrDenied
	}
	meta, spec, status := obj.Metadata, obj.Spec, obj.Status
	if meta.UID != p.PodUID || meta.Name != "kube-apiserver-"+p.Node || meta.Namespace != "kube-system" || meta.DeletionTimestamp != nil ||
		meta.Annotations["kubernetes.io/config.source"] != "file" || meta.Annotations["kubernetes.io/config.mirror"] == "" ||
		!spec.HostNetwork || spec.NodeName != p.Node || len(spec.Containers) != 1 || status.HostIP != p.Address || status.PodIP != p.Address ||
		status.Phase != "Running" || len(status.ContainerStatuses) != 1 {
		return time.Time{}, dborderowner.ErrDenied
	}
	c, state := spec.Containers[0], status.ContainerStatuses[0]
	if c.Name != "kube-apiserver" || state.Name != c.Name || len(c.Args) != 0 || len(c.Command) == 0 || c.Command[0] != c.Name ||
		!strings.HasSuffix(c.Image, cnpgKindAuditImageRepo+":v1.37.0@"+cnpgKindAuditImageDigest) ||
		state.ImageID != strings.TrimSuffix(c.Image, ":v1.37.0@"+cnpgKindAuditImageDigest)+"@"+cnpgKindAuditImageDigest ||
		!state.Started || !state.Ready || state.RestartCount == nil || *state.RestartCount != 0 || state.State.Running == nil || state.State.Running.StartedAt.IsZero() {
		return time.Time{}, dborderowner.ErrDenied
	}
	var audit []string
	for _, arg := range c.Command[1:] {
		if strings.HasPrefix(arg, "--audit-") {
			audit = append(audit, arg)
		}
		if strings.HasPrefix(arg, "--audit_") || strings.HasPrefix(arg, "--disabled-metrics") || strings.HasPrefix(arg, "--allow-metric-labels") {
			return time.Time{}, dborderowner.ErrDenied
		}
	}
	if !slices.Equal(audit, cnpgKindAuditArgs) {
		return time.Time{}, dborderowner.ErrDenied
	}
	for _, m := range []struct {
		name, source, path, kind string
		ro                       bool
	}{
		{"iori-cnpg-policy", "/etc/kubernetes/iori-registry/cnpg-audit-policy.yaml", "/etc/kubernetes/iori-cnpg-audit.yaml", "File", true},
		{"iori-cnpg-events", "/var/log/iori-cnpg-audit", "/var/log/iori-cnpg-audit", "DirectoryOrCreate", false},
	} {
		volume, mount := false, false
		for _, v := range spec.Volumes {
			if v.Name == m.name {
				if volume || v.HostPath == nil || v.HostPath.Path != m.source || v.HostPath.Type != m.kind {
					return time.Time{}, dborderowner.ErrDenied
				}
				volume = true
			}
		}
		for _, v := range c.VolumeMounts {
			if v.Name == m.name || v.MountPath == m.path {
				if mount || v.Name != m.name || v.MountPath != m.path || v.ReadOnly != m.ro || v.SubPath != "" || v.SubPathExpr != "" {
					return time.Time{}, dborderowner.ErrDenied
				}
				mount = true
			}
		}
		if !volume || !mount {
			return time.Time{}, dborderowner.ErrDenied
		}
	}
	return state.State.Running.StartedAt.UTC(), nil
}

func (k *cnpgKindAuditPeer) sample(ctx context.Context) (dbordereffect.CNPGKindAuditSample, error) {
	var none dbordereffect.CNPGKindAuditSample
	if !k.enrollment.validPolicy() {
		return none, dborderowner.ErrDenied
	}
	ns, err := k.namespace(ctx)
	if err != nil {
		return none, err
	}
	if ns != k.epoch.Namespace.NamespaceUID {
		return none, dborderowner.ErrDenied
	}
	raw, err := k.get(ctx, cnpgKindAuditPodPath+k.enrollment.Node, false)
	if err != nil {
		return none, err
	}
	started, err := k.enrollment.verifyPod(raw)
	if err != nil {
		return none, err
	}
	metrics, err := k.get(ctx, "/metrics", true)
	if err != nil {
		return none, err
	}
	defer clear(metrics)
	s, err := parseCNPGKindAuditMetrics(metrics, k.epoch)
	if err != nil || s.ProcessStart.Sub(started).Abs() > 3*time.Second {
		return none, dborderowner.ErrDenied
	}
	return s, nil
}

func (k *cnpgKindAuditPeer) get(ctx context.Context, path string, metrics bool) ([]byte, error) {
	if metrics != (path == "/metrics") || (!metrics && path != cnpgKindAuditNamespacePath && path != cnpgKindAuditPodPath+k.enrollment.Node &&
		path != cnpgKindWriterAccountPath && path != cnpgKindQualifierAccountPath && path != cnpgKindProfilePath &&
		path != cnpgKindPasswordOperatorPath && path != cnpgKindPasswordPolicyPath && path != cnpgKindPasswordBindingPath &&
		path != cnpgKindTenantCAPath && path != cnpgKindTenantIssuerPath && path != cnpgKindMigrationApprovalKeyPath) {
		return nil, dborderowner.ErrInvalid
	}
	tok, err := k.readToken(ctx)
	if err != nil || !installationProjectedJWT.MatchString(tok) {
		return nil, dborderowner.ErrUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.epoch.APIServer.Origin+path, nil)
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	media, limit := "application/json", 1<<20
	if metrics {
		media, limit = "text/plain", cnpgKindAuditMetricsLimit
		req.Header.Set("Accept", "text/plain; version=0.0.4")
	} else {
		req.Header.Set("Accept", media)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Cache-Control", "no-store")
	response, err := k.client.Do(req)
	if err != nil {
		return nil, dborderowner.ErrUnavailable
	}
	defer response.Body.Close()
	kind, params, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || response.StatusCode != http.StatusOK || kind != media || len(response.Header.Values("Content-Type")) != 1 ||
		len(response.Header.Values("Content-Encoding")) != 0 || response.ContentLength > int64(limit) || (metrics && params["version"] != "0.0.4") {
		return nil, dborderowner.ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil || len(raw) > limit || ctx.Err() != nil {
		clear(raw)
		return nil, dborderowner.ErrUnavailable
	}
	return raw, nil
}
