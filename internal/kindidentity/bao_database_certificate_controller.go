// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

const (
	databaseCertificateRequesterNamespace  = "prt-cert-manager"
	databaseCertificateRequesterAccount    = "cert-manager"
	databaseCertificateDataReaderNamespace = databaseDataCertificateNamespace
	databaseCertificateDataReaderAccount   = "iori-api"
)

// ErrBaoDatabaseCertificatePending means the expected Kubernetes objects or
// the public issuance are still pending. The caller can retry on its next pass.
var ErrBaoDatabaseCertificatePending = errors.New("OpenBao database data certificate issuance is pending")

// BaoDatabaseCertificateControllerConfig pins the projected platform controller
// Pod, cert-manager and iori-api ServiceAccounts, and OpenBao trust for issuance.
type BaoDatabaseCertificateControllerConfig struct {
	KubernetesCAFile, KubernetesTokenFile string
	PodName, PodUID, CertManagerUID       string
	DataReaderUID                         string
	D5IssuerID, KubernetesAccessor        string
	OpenBaoTLSCA                          []byte
	Anchors                               map[string]string
	ServerSPKISHA256                      [sha256.Size]byte
	Confirm                               func(context.Context, dborderowner.Key) (BaoDatabaseDataPKIConfirmation, error)
}

// ReconcileBaoDatabaseCertificate creates or verifies the Certificate and its
// owned Kubernetes resources. A verified public issuance permits the exact
// TLS Secret GET grant to iori-api.
func ReconcileBaoDatabaseCertificate(ctx context.Context, cfg BaoDatabaseCertificateControllerConfig,
	publication dborderowner.Publication, plan BaoDatabaseDataPKIPlan,
) (DatabaseDataEnrollmentDesired, error) {
	return runDatabaseCertificateController(ctx, cfg, publication, plan, true)
}

// ReadBaoDatabaseCertificateIssuance checks the public objects and their
// existing TLS Secret GET grant using exact-name reads.
func ReadBaoDatabaseCertificateIssuance(ctx context.Context, cfg BaoDatabaseCertificateControllerConfig,
	publication dborderowner.Publication, plan BaoDatabaseDataPKIPlan,
) (DatabaseDataEnrollmentDesired, error) {
	return runDatabaseCertificateController(ctx, cfg, publication, plan, false)
}

func runDatabaseCertificateController(ctx context.Context, cfg BaoDatabaseCertificateControllerConfig,
	publication dborderowner.Publication, plan BaoDatabaseDataPKIPlan, create bool,
) (DatabaseDataEnrollmentDesired, error) {
	var none DatabaseDataEnrollmentDesired
	if ctx == nil || ctx.Err() != nil || cfg.Confirm == nil || !jwsv1.ValidJTI(cfg.CertManagerUID) ||
		!jwsv1.ValidJTI(cfg.DataReaderUID) || cfg.DataReaderUID == cfg.CertManagerUID ||
		cfg.ServerSPKISHA256 == ([sha256.Size]byte{}) {
		return none, errDatabaseDataCertificate
	}
	expected, err := PlanBaoDatabaseDataPKI(publication, cfg.D5IssuerID, cfg.OpenBaoTLSCA, cfg.KubernetesAccessor)
	if err != nil || !reflect.DeepEqual(expected, plan) {
		return none, errDatabaseDataCertificate
	}
	if root, _ := databaseDataCertificateAuthorities(cfg.Anchors); root == nil {
		return none, errDatabaseDataCertificate
	}
	kube, deadline, err := openDatabaseCertificateControllerAPI(cfg)
	if err != nil {
		return none, err
	}
	defer kube.client.CloseIdleConnections()
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	return reconcileDatabaseCertificateObjects(ctx, cfg, kube, publication, expected, create)
}

func reconcileDatabaseCertificateObjects(ctx context.Context, cfg BaoDatabaseCertificateControllerConfig, kube kubernetesAPI,
	publication dborderowner.Publication, plan BaoDatabaseDataPKIPlan, create bool,
) (DatabaseDataEnrollmentDesired, error) {
	var none DatabaseDataEnrollmentDesired
	ctx, cancel := context.WithTimeout(ctx, databaseEnrollmentReconcileTimeout)
	defer cancel()
	confirm := BaoDatabaseDataPKIConfig{Confirm: cfg.Confirm, ServerSPKISHA256: cfg.ServerSPKISHA256}
	before, err := confirmDatabaseDataPKI(ctx, confirm, publication)
	if err != nil {
		return none, err
	}
	checkFresh := func(ctx context.Context) (time.Time, error) {
		current, err := confirmDatabaseDataPKI(ctx, confirm, publication)
		if err != nil || !current.sameAssignment(before) {
			return time.Time{}, errDatabaseDataCertificate
		}
		return current.ValidUntil, nil
	}
	if err := verifyDatabaseCertificateRequester(ctx, kube, cfg.CertManagerUID); err != nil {
		return none, err
	}
	want, err := BuildBaoDatabaseDataCertificate(publication)
	if err != nil {
		return none, err
	}
	root := databaseCertificateControllerRoot(publication, want)
	certificate, err := ensureDatabaseCertificateObject(ctx, kube, root, create, checkFresh)
	if err != nil {
		return none, err
	}
	if certificate.uid == cfg.CertManagerUID || certificate.uid == cfg.DataReaderUID {
		return none, errDatabaseDataCertificate
	}
	checkOwnedWrite := func(ctx context.Context) (time.Time, error) {
		if err := recheckDatabaseCertificateObservation(ctx, kube, root, certificate); err != nil {
			return time.Time{}, err
		}
		if err := verifyDatabaseCertificateRequester(ctx, kube, cfg.CertManagerUID); err != nil {
			return time.Time{}, err
		}
		return checkFresh(ctx)
	}
	objects := databaseCertificateControllerChildren(want, plan, certificate.uid)
	uids := map[string]bool{certificate.uid: true, cfg.CertManagerUID: true, cfg.DataReaderUID: true}
	var observed [4]databaseCertificateControllerObservation
	for i, obj := range objects {
		result, err := ensureDatabaseCertificateObject(ctx, kube, obj, create, checkOwnedWrite)
		if err != nil {
			return none, err
		}
		if uids[result.uid] {
			return none, errDatabaseDataCertificate
		}
		uids[result.uid] = true
		observed[i] = result
	}
	for i, obj := range objects {
		result, err := readDatabaseCertificateObject(ctx, kube, obj)
		if err := sameDatabaseCertificateObservation(observed[i], result, err); err != nil {
			return none, err
		}
		observed[i] = result
	}
	if !databaseCertificateControllerIssuerReady(observed[len(observed)-1].raw) {
		return none, ErrBaoDatabaseCertificatePending
	}
	current, err := readDatabaseCertificateObject(ctx, kube, root)
	if err := sameDatabaseCertificateObservation(certificate, current, err); err != nil {
		return none, err
	}
	desired, issued, notAfter, err := readDatabaseCertificateControllerIssuance(ctx, kube, cfg, publication, current.raw, uids)
	if err != nil {
		return none, err
	}
	ctx, expire := context.WithDeadline(ctx, notAfter)
	defer expire()
	uids[issued.uid] = true
	checkGrant := func(ctx context.Context) (time.Time, error) {
		for i, obj := range objects {
			if err := recheckDatabaseCertificateObservation(ctx, kube, obj, observed[i]); err != nil {
				return time.Time{}, err
			}
		}
		_, latestRequest, err := readDatabaseCertificateRequest(ctx, kube, issued.name)
		if err := sameDatabaseCertificateObservation(issued, latestRequest, err); err != nil {
			return time.Time{}, err
		}
		if err := recheckDatabaseCertificateObservation(ctx, kube, root, current); err != nil {
			return time.Time{}, err
		}
		if err := verifyDatabaseCertificateRequester(ctx, kube, cfg.CertManagerUID); err != nil {
			return time.Time{}, err
		}
		if err := verifyDatabaseCertificateServiceAccount(ctx, kube, databaseCertificateDataReaderNamespace, databaseCertificateDataReaderAccount, cfg.DataReaderUID); err != nil {
			return time.Time{}, err
		}
		return checkFresh(ctx)
	}
	if err := reconcileDatabaseCertificateReadGrant(ctx, kube, want, current.uid, cfg.DataReaderUID, uids, create, checkGrant); err != nil {
		return none, err
	}
	if err := databaseEnrollmentContextErr(ctx); err != nil {
		return none, err
	}
	return desired, nil
}

func openDatabaseCertificateControllerAPI(cfg BaoDatabaseCertificateControllerConfig) (kubernetesAPI, time.Time, error) {
	var none kubernetesAPI
	if len(cfg.PodName) > 253 || !jwsv1.ValidJTI(cfg.PodUID) ||
		!filepath.IsAbs(cfg.KubernetesCAFile) || filepath.Clean(cfg.KubernetesCAFile) != cfg.KubernetesCAFile ||
		!filepath.IsAbs(cfg.KubernetesTokenFile) || filepath.Clean(cfg.KubernetesTokenFile) != cfg.KubernetesTokenFile ||
		cfg.KubernetesCAFile == cfg.KubernetesTokenFile {
		return none, time.Time{}, errDatabaseKubernetesToken
	}
	for label := range strings.SplitSeq(cfg.PodName, ".") {
		if !databaseTokenPodLabel.MatchString(label) {
			return none, time.Time{}, errDatabaseKubernetesToken
		}
	}
	publicCA, err := readProjected(cfg.KubernetesCAFile)
	roots, caErr := openBaoCARoots(publicCA, time.Now())
	if err != nil || caErr != nil {
		return none, time.Time{}, errDatabaseKubernetesToken
	}
	token, expiry, err := readDatabaseCertificateControllerToken(cfg)
	if err != nil {
		return none, time.Time{}, err
	}
	endpoint, err := url.Parse(FoundationKubernetesHost)
	if err != nil {
		return none, time.Time{}, errDatabaseKubernetesToken
	}
	return kubernetesAPI{client: newAPIClient(roots, endpoint.Hostname()), origin: *endpoint, token: token}, expiry, nil
}

func readDatabaseCertificateControllerToken(cfg BaoDatabaseCertificateControllerConfig) (string, time.Time, error) {
	raw, err := readProjected(cfg.KubernetesTokenFile)
	defer clear(raw)
	if err != nil {
		return "", time.Time{}, errDatabaseKubernetesToken
	}
	token := string(bytes.TrimSpace(raw))
	actor, err := kubeobserve.ManagedHTTPSProjectedWriter(token)
	controller := FoundationAuditor()
	if err != nil || actor.Namespace != controller.Namespace || actor.ServiceAccount != controller.ServiceAccount ||
		actor.PodName != cfg.PodName || actor.PodUID != cfg.PodUID || !jwsv1.ValidJTI(actor.UID) {
		return "", time.Time{}, errDatabaseKubernetesToken
	}
	_, encoded, _ := strings.Cut(token, ".")
	encoded, _, _ = strings.Cut(encoded, ".")
	payload, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	defer clear(payload)
	if err != nil {
		return "", time.Time{}, errDatabaseKubernetesToken
	}
	claims, err := nativecreate.DecodeObject(payload)
	iat, nbf, exp := databaseTokenInteger(claims["iat"]), databaseTokenInteger(claims["nbf"]), databaseTokenInteger(claims["exp"])
	now := time.Now()
	latest := now.Add(databaseKubernetesClockSkew).Unix()
	if err != nil || claims["iss"] != kubernetesIssuer || !databaseTokenAudience(claims["aud"], kubernetesIssuer) ||
		iat <= 0 || iat > latest || nbf < iat || nbf > latest || exp <= now.Unix() || exp <= nbf ||
		exp-iat > databaseKubernetesTokenLifetime {
		return "", time.Time{}, errDatabaseKubernetesToken
	}
	return token, time.Unix(exp, 0), nil
}

func readDatabaseCertificateControllerIssuance(ctx context.Context, kube kubernetesAPI, cfg BaoDatabaseCertificateControllerConfig,
	publication dborderowner.Publication, certificateRaw json.RawMessage, ownedUIDs map[string]bool,
) (DatabaseDataEnrollmentDesired, databaseCertificateControllerObservation, time.Time, error) {
	var none DatabaseDataEnrollmentDesired
	var unobserved databaseCertificateControllerObservation
	var certificate BaoDatabaseDataCertificate
	if json.Unmarshal(certificateRaw, &certificate) != nil {
		return none, unobserved, time.Time{}, errDatabaseDataCertificate
	}
	if certificate.Status == nil || (certificate.Status.Revision == 0 && !databaseDataCertificateReady(certificate)) {
		return none, unobserved, time.Time{}, ErrBaoDatabaseCertificatePending
	}
	requestName, _ := databaseDataCertificateRequestIdentity(certificate)
	if requestName == "" {
		return none, unobserved, time.Time{}, errDatabaseDataCertificate
	}
	request, observed, err := readDatabaseCertificateRequest(ctx, kube, requestName)
	if err != nil {
		return none, unobserved, time.Time{}, err
	}
	if ownedUIDs[observed.uid] || !databaseDataCertificateRequestOwner(certificate, request, cfg.CertManagerUID) {
		return none, unobserved, time.Time{}, errDatabaseDataCertificate
	}
	for _, condition := range request.Status.Conditions {
		if condition.Type == "Denied" || (condition.Type == "Ready" && condition.Status == "False" && condition.Reason == "Failed") {
			return none, unobserved, time.Time{}, errDatabaseDataCertificate
		}
	}
	if !databaseDataCertificateReady(certificate) || len(request.Status.Certificate) == 0 {
		return none, unobserved, time.Time{}, ErrBaoDatabaseCertificatePending
	}
	desired, err := VerifyBaoDatabaseDataCertificateIssuance(publication, certificate, observed.raw, cfg.CertManagerUID, cfg.Anchors)
	return desired, observed, certificate.Status.NotAfter, err
}
