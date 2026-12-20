// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

type cnpgMaterialProvenance struct {
	password  func(context.Context, dbordereffect.CNPGMaterialSourceProof) (time.Time, error)
	tenantTLS func(context.Context, dbordereffect.NamespaceTarget) error
}

type cnpgMaterialObservation struct {
	current    dbordereffect.CNPGMaterialCurrent
	target     dbordereffect.CNPGMaterialTarget
	accepted   dborderowner.AcceptedOrder
	profile    dbordereffect.CNPGOrderPlanProfile
	plan       dborderowner.FrozenEffectPlan
	validUntil time.Time
}

func (p databaseQualificationCaptureEnrollment) protectedMaterialHandler(audit *cnpgAuditCutAuthority,
	cfg AssignmentDatabaseQualificationReadConfig, caller AssignmentDatabaseQualificationPeer, provenance cnpgMaterialProvenance,
) (http.Handler, error) {
	if audit.kind == nil || len(audit.signingKey) != ed25519.PrivateKeySize || p.materialGrants == nil ||
		!p.ServerMetadata || provenance.password == nil || provenance.tenantTLS == nil {
		return nil, dborderowner.ErrInvalid
	}
	return qualificationOwnerHandler(assignmentCNPGMaterialPath, assignmentCNPGMaterialRequestLimit, p.Read.Timeout.Value(), caller,
		func(ctx context.Context, raw []byte) ([]byte, error) {
			var request cnpgMaterialRequest
			if !decodeDatabaseOwnerPacket(raw, &request) || request.Version != 1 || request.Source == nil || !jwsv1.ValidJTI(request.Challenge) {
				return nil, dborderowner.ErrInvalid
			}
			if ctx.Err() != nil || !audit.armed(ctx) {
				return nil, dborderowner.ErrUnavailable
			}
			reply := cnpgMaterialResponse{Request: request}
			defer func() { reply.Values.erase() }()
			if err := p.observeMaterial(ctx, audit, cfg, request, func(ctx context.Context, observed cnpgMaterialObservation,
				reader *dbordereffect.CNPGMaterialReader,
			) error {
				return readCNPGVerifiedMaterial(ctx, audit, observed, reader, provenance, &reply)
			}); err != nil {
				return nil, err
			}
			proof, err := reply.proofBody()
			defer clear(proof)
			if err != nil || ctx.Err() != nil {
				return nil, dborderowner.ErrUnavailable
			}
			reply.Signature = ed25519.Sign(audit.signingKey, proof)
			packet, err := json.Marshal(reply)
			if err != nil || len(packet) > assignmentCNPGMaterialResponseLimit {
				clear(packet)
				return nil, dborderowner.ErrUnavailable
			}
			return packet, nil
		}), nil
}

// observeMaterial holds only the existing, independently confirmed exact read
// grant. Both the public witness and the private read recheck the live state
// and public certificate after the grant has been revoked.
func (p databaseQualificationCaptureEnrollment) observeMaterial(ctx context.Context, audit *cnpgAuditCutAuthority,
	cfg AssignmentDatabaseQualificationReadConfig, request cnpgMaterialRequest,
	use func(context.Context, cnpgMaterialObservation, *dbordereffect.CNPGMaterialReader) error,
) error {
	q, order := request.Query, request.Order
	if q.Namespace != cfg.CNPG.namespace(order.Key.Scope, cfg.Registry.ClusterID) || !validCNPGQualificationOrder(cfg.Registry.InstallationID, order) {
		return dborderowner.ErrDenied
	}
	_, authority, err := cfg.open(ctx, order)
	if err != nil {
		return err
	}
	defer authority.Close()
	state, err := authority.Read(ctx, order)
	if err != nil || !state.Frozen || state.Closed || state.Namespace != q.Namespace {
		return dborderowner.ErrDenied
	}
	plan, err := authority.ReadFrozenPlan(ctx, order)
	if err != nil || plan.Plan.Order != order || (request.Source != nil && request.Source.ProviderPlanDigest != plan.Digest) {
		return dborderowner.ErrDenied
	}
	profiles, err := cfg.CNPG.qualificationReader(q.Namespace)
	if err != nil {
		return err
	}
	profile, err := profiles.Read(ctx)
	if err != nil {
		return err
	}
	target, err := cnpgMaterialServerTarget(request, state, profile, cfg.CNPG.qualificationActor())
	if err != nil {
		return err
	}

	certificate, err := profiles.ReadServerCertificate(ctx, profile, order)
	if err != nil || certificate.Secret.Item != q.TLSSecret {
		return dborderowner.ErrDenied
	}
	reader, err := p.orderMaterialReader(audit.epoch.APIServer, cfg.CNPG, q, profile, profiles.Read, certificate)
	if err != nil {
		return err
	}
	err = p.materialGrants.readWithGrant(ctx, cnpgMaterialGrantIntent{order: order, namespace: q.Namespace,
		purpose: cnpgMaterialBindingGrant, migration: cfg.CNPG.file.Migration != nil}, func(ctx context.Context) error {
		current, err := reader.ReadCurrent(ctx, q)
		if err != nil {
			return err
		}
		current.MeasuredAt = current.MeasuredAt.UTC()
		observed := cnpgMaterialObservation{current: current, target: target, accepted: state.Accepted,
			profile: profile, plan: plan, validUntil: authority.ValidUntil()}
		// The immutable CREATE body is checked against the frozen plan before
		// attesting this owner. V3 uses postgres, prior orders keep their owner.
		observed.target.DatabaseOwner = current.Database.Owner
		return use(ctx, observed, reader)
	})
	if err != nil {
		return err
	}

	// Read back the public leaf and live assignment after transient access has
	// been revoked. Rotations and a concurrent order close invalidate a reply.
	closing, err := authority.Read(ctx, order)
	if err != nil || closing != state || ctx.Err() != nil {
		return dborderowner.ErrUnavailable
	}
	latest, err := profiles.ReadServerCertificate(ctx, profile, order)
	if err != nil || latest.Secret != certificate.Secret || latest.Certificate != certificate.Certificate ||
		latest.Request != certificate.Request || latest.LeafDERSHA256 != certificate.LeafDERSHA256 ||
		ctx.Err() != nil || !time.Now().Before(latest.NotAfter) {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func cnpgMaterialServerTarget(request cnpgMaterialRequest, state dbordereffect.CNPGQualificationState,
	profile dbordereffect.CNPGOrderPlanProfile, reader dbordereffect.WriterIdentity,
) (dbordereffect.CNPGMaterialTarget, error) {
	var none dbordereffect.CNPGMaterialTarget
	order, q := request.Order, request.Query
	trust, err := dbordereffect.CNPGAccountServerTrustCoordinates(profile, order)
	if err != nil {
		return none, err
	}
	trust.TLSSecret.UID = state.TLSSecretUID
	target, err := dbordereffect.CNPGMaterialTargetForOrder(q.Namespace, order)
	if err != nil {
		return none, err
	}
	target.ServerTrust = trust
	liveDigest, err := dbordereffect.CNPGOrderPlanProfileDigest(profile)
	if err != nil || liveDigest != state.ProfileDigest || profile.Namespace != q.Namespace || q.TLSSecret != trust.TLSSecret ||
		q.Cluster.Name != target.ClusterName || q.Database.Name != target.DatabaseName || q.RuntimeRole.Name != target.RuntimeRoleName ||
		q.PasswordSecret != target.RuntimeRoleName+"-password" || q.CASecret != trust.CASecret.Name || q.CASecretUID != trust.CASecret.UID {
		return none, dborderowner.ErrDenied
	}
	if source := request.Source; source != nil && (source.Order != order || source.Namespace != q.Namespace || source.Reader != reader ||
		source.Cluster.Item != q.Cluster || source.Database.Item != q.Database || source.RuntimeRole.Item != q.RuntimeRole ||
		source.CASecret.Item != trust.CASecret || source.TLSSecret.Item != trust.TLSSecret || !source.ValidUntil.IsZero() ||
		source.ObservedAt.IsZero() || time.Since(source.ObservedAt) > assignmentCNPGMaterialLifetime || source.ObservedAt.After(time.Now())) {
		return none, dborderowner.ErrDenied
	}
	return target, nil
}

func (p databaseQualificationCaptureEnrollment) orderMaterialReader(api dbordereffect.CNPGWriterGuardAPIServer,
	cnpg *AssignmentDatabaseCNPG, target dbordereffect.CNPGMaterialQuery, profile dbordereffect.CNPGOrderPlanProfile,
	readProfile dborderbridge.ReadCNPGQualificationProfile, certificate dborderbridge.CNPGServerCertificate,
) (*dbordereffect.CNPGMaterialReader, error) {
	ca := cnpg.file.Kubernetes.CAFile
	roots, err := LoadRoots(ca)
	if err != nil {
		return nil, err
	}
	token := effectTokenFile(p.DryRunTokenFile, true)
	actor := cnpg.qualificationActor()
	return dbordereffect.NewCNPGMaterialReader(dbordereffect.CNPGMaterialReaderConfig{
		APIServer: api, CAFile: ca, RootCAs: roots, Timeout: p.Read.Timeout.Value(), Target: target, Reader: actor,
		Profile: profile, ReadProfile: readProfile,
		Credentials: func(ctx context.Context, namespace dbordereffect.NamespaceTarget, expected dbordereffect.WriterIdentity) (string, error) {
			if namespace != target.Namespace || expected != actor {
				return "", dborderowner.ErrDenied
			}
			return token(ctx)
		},
		PublicServerCertificate: func(ctx context.Context, item dbordereffect.CNPGMaterialItem) (dbordereffect.CNPGMaterialRevision, []byte, error) {
			if ctx.Err() != nil || item != certificate.Secret.Item || !time.Now().Before(certificate.NotAfter) {
				return dbordereffect.CNPGMaterialRevision{}, nil, dborderowner.ErrDenied
			}
			return certificate.Secret, certificate.LeafChain, nil
		},
	})
}

func readCNPGVerifiedMaterial(ctx context.Context, audit *cnpgAuditCutAuthority, observed cnpgMaterialObservation,
	reader *dbordereffect.CNPGMaterialReader, provenance cnpgMaterialProvenance, reply *cnpgMaterialResponse,
) error {
	actual, err := observed.current.SourceProof(reply.Request.Order, observed.plan.Digest, observed.target, reply.Request.Query)
	if err != nil {
		return err
	}
	expected := actual
	expected.ObservedAt = reply.Request.Source.ObservedAt
	if expected != *reply.Request.Source {
		return dborderowner.ErrDenied
	}
	approval, err := observed.confirmWriters(ctx, audit, actual, provenance)
	if err != nil {
		return err
	}
	material, err := reader.ReadSecrets(ctx, actual.SecretQuery())
	values := &cnpgMaterialWireValues{MeasuredAt: material.MeasuredAt, Username: material.Username, Password: material.Password,
		PublicCA: material.PublicCA, PublicTLSCertificate: material.PublicTLSCertificate}
	if err != nil || material.Query != actual.SecretQuery() || material.Reader != actual.Reader || ctx.Err() != nil {
		values.erase()
		return dborderowner.ErrUnavailable
	}
	if err := provenance.tenantTLS(ctx, actual.Namespace); err != nil {
		values.erase()
		return err
	}
	if !time.Now().Before(approval.ValidUntil) || ctx.Err() != nil {
		values.erase()
		return dborderowner.ErrUnavailable
	}
	reply.Approval = &approval
	reply.Values = values
	return nil
}

func (o cnpgMaterialObservation) confirmWriters(ctx context.Context, audit *cnpgAuditCutAuthority,
	actual dbordereffect.CNPGMaterialSourceProof, provenance cnpgMaterialProvenance,
) (dbordereffect.CNPGMaterialWriterApproval, error) {
	var empty dbordereffect.CNPGMaterialWriterApproval
	if err := audit.kind.ConfirmMaterialCreateWriters(ctx, o.current, o.accepted, o.plan, o.profile.Writer, audit.webhookName); err != nil {
		return empty, err
	}
	passwordUntil, err := provenance.password(ctx, actual)
	if err != nil || !time.Now().Before(passwordUntil) {
		return empty, dborderowner.ErrDenied
	}
	if err := provenance.tenantTLS(ctx, actual.Namespace); err != nil {
		return empty, err
	}
	until := o.current.MeasuredAt.Add(assignmentCNPGMaterialLifetime)
	for _, expires := range []time.Time{o.validUntil, passwordUntil, o.current.RuntimeRole.PasswordExpiry} {
		if !expires.IsZero() && expires.Before(until) {
			until = expires
		}
	}
	if !time.Now().Before(until) || ctx.Err() != nil {
		return empty, dborderowner.ErrUnavailable
	}
	return dbordereffect.CNPGMaterialWriterApproval{ValidUntil: until.UTC(), AccountPKI: actual.AccountPKIWriters()}, nil
}
