// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	certificatePublicationInventory       = "bao-certificate-publication"
	certificatePublicationAPIVersion      = "cert-manager.io/v1"
	certificatePublicationWriterNamespace = "prt-cert-manager"
	certificatePublicationWriter          = "cert-manager"
)

var (
	errCertificatePublicationPending = errors.New("waiting for the certificate publication inventory or current issuance")
	certificatePublicationName       = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
)

type certificatePublicationInventorySpec struct {
	Version              int                                     `json:"version"`
	Profile              string                                  `json:"profile"`
	RolesSHA256          string                                  `json:"rolesSha256"`
	QualificationCapture bool                                    `json:"qualificationCapture"`
	Certificates         map[string]certificatePublicationTarget `json:"certificates"`
}

type certificatePublicationTarget struct {
	Name   string `json:"name"`
	Secret string `json:"secretName"`
}

type certificatePublicationGroup struct {
	namespace string
	release   string
}

var certificatePublications = [...]certificatePublicationGroup{
	{"prt-openbao", "openbao"},
	{"prt-kaname", "kaname"},
	{"prt-oci-publish", "application-publisher"},
	{"prt-iori", "iori"},
}

// ReconcileOpenBaoServing gates the OpenBao release on its own live TLS
// listener and endpoint pins, independently of later consumer releases.
func ReconcileOpenBaoServing(ctx context.Context, kubernetesOrigin string) error {
	return reconcileIssuedGroups(ctx, kubernetesOrigin, certificatePublications[:1])
}

// ReconcileBaoCertificatePublications observes cert-manager issuance for
// consumer releases. These namespaces can be absent during initial install.
func ReconcileBaoCertificatePublications(ctx context.Context, kubernetesOrigin string) error {
	return reconcileIssuedGroups(ctx, kubernetesOrigin, certificatePublications[1:])
}

func reconcileIssuedGroups(ctx context.Context, kubernetesOrigin string, groups []certificatePublicationGroup) error {
	profile, err := configuredKindPKIProfile()
	if err != nil || ctx == nil {
		return errors.New("invalid certificate publication configuration")
	}
	nativeJobs, err := ConfiguredNativeJobs()
	if err != nil {
		return err
	}
	api, err := openPlatformAPIOrigin(kubernetesOrigin)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()
	now := time.Now()
	anchors, err := projectedPlatformTrust(now, profile, func(name string) ([]byte, error) {
		return readProjected(filepath.Join(consumerCATrustDir, name))
	})
	if err != nil {
		return err
	}
	return api.reconcileCertificatePublications(ctx, groups, profile, nativeJobs, now, anchors, func(name string) ([]byte, error) {
		return readProjected(filepath.Join(platformBootstrapDir, name))
	})
}

func (api *kubernetesAPI) reconcileCertificatePublications(ctx context.Context, groups []certificatePublicationGroup, profile kindPKIProfile, nativeJobs bool,
	now time.Time, anchors map[string]string, readBootstrap func(string) ([]byte, error),
) error {
	var problems []error
	for _, group := range groups {
		active, err := api.consumerCANamespaceActive(ctx, group.namespace)
		if err == nil && !active && group.namespace == openBaoNamespace {
			err = errCertificatePublicationPending
		}
		if err == nil && active {
			err = api.reconcileCertificatePublication(ctx, group, profile, nativeJobs, now, anchors, readBootstrap)
		}
		if err != nil && (group.namespace == openBaoNamespace || !errors.Is(err, errCertificatePublicationPending)) {
			problems = append(problems, fmt.Errorf("%s certificate publication: %w", group.namespace, err))
		}
		if ctx.Err() != nil {
			return errors.Join(append(problems, ctx.Err())...)
		}
	}
	return errors.Join(problems...)
}

func (api *kubernetesAPI) reconcileCertificatePublication(ctx context.Context, group certificatePublicationGroup,
	profile kindPKIProfile, nativeJobs bool, now time.Time, anchors map[string]string, readBootstrap func(string) ([]byte, error),
) error {
	inventory, stamp, err := api.readCertificatePublicationInventory(ctx, group)
	if err != nil {
		return err
	}
	roles, err := enrolledCertificatePublicationRoles(group, inventory, profile, nativeJobs)
	if err != nil {
		return err
	}
	writer, err := readDatabasePhysicalServiceAccount(ctx, *api, certificatePublicationWriterNamespace, certificatePublicationWriter)
	if err != nil {
		return err
	}
	byFile := map[string][]byte{"root.crt": []byte(anchors["root.crt"])}
	proofs := make([]certificatePublicationProof, 0, len(roles))
	for _, role := range roles {
		chain, proof, err := api.verifiedCertificateRequestChain(ctx, group, inventory.Certificates[role.name], role, writer, now)
		if err != nil {
			return fmt.Errorf("certificate %s: %w", role.name, err)
		}
		proofs = append(proofs, proof)
		byFile[role.name+".crt"] = chain
		if role.authority != kindRootAuthority {
			byFile[role.name+".issuer.crt"] = []byte(anchors[role.authority+".ca.crt"])
		}
	}
	read := func(file string) ([]byte, error) {
		if value := byFile[file]; len(value) > 0 {
			return value, nil
		}
		return nil, errors.New("missing verified public certificate material")
	}

	var publications map[string]map[string]string
	if group.namespace == openBaoNamespace {
		if _, err := verifyBaoCertificates(roles, now, read); err != nil {
			return err
		}
		for file, projection := range map[string]string{
			bootstrapPublicFile:        bootstrapPublicFile,
			"openbao-transport.ca.crt": "serving-issuer.crt",
		} {
			public, err := readBootstrap(projection)
			if err != nil {
				return errCertificatePublicationPending
			}
			byFile[file] = public
		}
		if err := verifyOpenBaoTransportAnchors(now, read); err != nil {
			return err
		}
		if err := VerifyOpenBaoServing(ctx, platformLoginOrigin, now, byFile["openbao-server.crt"], byFile["openbao-server.issuer.crt"], byFile["root.crt"]); err != nil {
			return err
		}
		if profile == databaseKindPKIProfile {
			pins, err := databaseV2EndpointPins(now, read)
			if err != nil {
				return err
			}
			publications = map[string]map[string]string{databaseV2EndpointMap: pins}
		}
	} else {
		publications, err = verifiedPublications(group.namespace, inventory.Profile, inventory.RolesSHA256, now, read)
		if err != nil {
			return err
		}
		if !inventory.QualificationCapture {
			delete(publications, cnpgCaptureClientsMap)
		}
	}
	_, current, err := api.readCertificatePublicationInventory(ctx, group)
	if err != nil || current != stamp {
		return errors.New("certificate publication inventory changed")
	}
	if err := verifyDatabaseCertificateServiceAccount(ctx, *api, certificatePublicationWriterNamespace, certificatePublicationWriter, writer); err != nil {
		return err
	}
	for _, proof := range proofs {
		if err := proof.confirm(ctx, api); err != nil {
			return err
		}
	}
	names := make([]string, 0, len(publications))
	for name := range publications {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		current, err := api.readPublicTrust(ctx, name)
		if err != nil {
			return err
		}
		if (current.Immutable && !maps.Equal(current.Data, publications[name])) ||
			(!current.Immutable && len(current.Data) != 0) {
			return fmt.Errorf("verified certificate publication %s differs from the reserved record", name)
		}
	}
	for _, name := range names {
		switch name {
		case databaseV2EndpointMap, databaseAuditClientMap, cnpgCaptureClientsMap:
			err = api.sealPublicTrust(ctx, name, publications[name], nil)
		default:
			err = api.publishProfilePublicTrust(ctx, name, publications[name], inventory.Profile)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

type certificatePublicationStamp struct{ uid, version string }

func (api *kubernetesAPI) readCertificatePublicationInventory(ctx context.Context, group certificatePublicationGroup) (
	certificatePublicationInventorySpec, certificatePublicationStamp, error,
) {
	var inventory certificatePublicationInventorySpec
	var stamp certificatePublicationStamp
	var cm publishedConfigMap
	path := "/api/v1/namespaces/" + group.namespace + "/configmaps/" + certificatePublicationInventory
	if err := api.get(ctx, path, &cm); err != nil {
		if errors.Is(err, errKubernetesNotFound) {
			return inventory, stamp, errCertificatePublicationPending
		}
		return inventory, stamp, err
	}
	if !publicTrustOwner(cm, certificatePublicationInventory, group.namespace, group.release) || !cm.Immutable ||
		!jwsv1.ValidJTI(cm.Metadata.UID) || !jwsv1.ValidID(cm.Metadata.ResourceVersion) || cm.Metadata.ResourceVersion == "0" ||
		len(cm.Data) != 1 {
		return inventory, stamp, errors.New("invalid certificate publication inventory")
	}
	raw := []byte(cm.Data["certificates.json"])
	canonical, err := jcs.Transform(raw)
	if err != nil || len(canonical) > 16<<10 {
		return inventory, stamp, errors.New("invalid certificate publication inventory data")
	}
	decoder := json.NewDecoder(bytes.NewReader(canonical))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&inventory); err != nil || inventory.Version != 1 {
		return inventory, stamp, errors.New("unsupported certificate publication inventory")
	}
	return inventory, certificatePublicationStamp{cm.Metadata.UID, cm.Metadata.ResourceVersion}, nil
}

func enrolledCertificatePublicationRoles(group certificatePublicationGroup, inventory certificatePublicationInventorySpec,
	profile kindPKIProfile, nativeJobs bool,
) ([]kindPKIRole, error) {
	var roles []kindPKIRole
	var err error
	if group.namespace == openBaoNamespace {
		if inventory.Profile != "" || inventory.RolesSHA256 != "" {
			return nil, errors.New("unexpected working certificate inventory profile")
		}
		for _, role := range profile.installationRoles(nativeJobs) {
			if role.namespace == openBaoNamespace {
				roles = append(roles, role)
			}
		}
	} else {
		roles, err = baoCertificateVerificationRoles(group.namespace, inventory.Profile, inventory.RolesSHA256)
		if err != nil {
			return nil, err
		}
	}
	if inventory.QualificationCapture && (group.namespace != "prt-iori" || inventory.Profile != ioriDatabaseCertificateProfile) {
		return nil, errors.New("unexpected CNPG capture publication profile")
	}
	if len(roles) == 0 || len(inventory.Certificates) != len(roles) {
		return nil, errors.New("certificate publication roster differs from the installed profile")
	}
	names, secrets := map[string]bool{}, map[string]bool{}
	for _, role := range roles {
		if role.name == migrationApprovalSigner && (profile != databaseKindPKIProfile || !nativeJobs || !inventory.QualificationCapture) {
			return nil, errors.New("migration approval requires native Jobs and managed database qualification")
		}
		entry, ok := inventory.Certificates[role.name]
		if !ok || !validCertificatePublicationName(entry.Name, 230) || !validCertificatePublicationName(entry.Secret, 253) ||
			names[entry.Name] || secrets[entry.Secret] {
			return nil, errors.New("invalid or duplicate certificate publication target")
		}
		names[entry.Name], secrets[entry.Secret] = true, true
	}
	return roles, nil
}

func validCertificatePublicationName(value string, max int) bool {
	return len(value) <= max && certificatePublicationName.MatchString(value)
}

// VerifyOpenBaoServing checks the listener before sealing an endpoint pin. A
// renewed CertificateRequest may be ready before the listener reloads it.
func VerifyOpenBaoServing(ctx context.Context, origin string, now time.Time, chain, issuer, root []byte) error {
	leaf, err := OpenBaoServingCertificate(chain, issuer, root, now)
	if err != nil {
		return err
	}
	roots, err := openBaoCARoots(root, now)
	if err != nil {
		return err
	}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12,
		ServerName: OpenBaoServerName, RootCAs: roots}, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/sys/health", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return errCertificatePublicationPending
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return errCertificatePublicationPending
	}
	if !leaf.Equal(resp.TLS.PeerCertificates[0]) {
		return errors.Join(errCertificatePublicationPending, errors.New("OpenBao returned a different serving certificate"))
	}
	return ctx.Err()
}
