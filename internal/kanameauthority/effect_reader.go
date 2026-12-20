// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kanameauthority

import (
	"context"
	"crypto/rand"
	"os"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
)

// EffectReader uses Kaname's current generic IAM Check on a dedicated
// mutually authenticated connection.
type EffectReader struct {
	conn *grpc.ClientConn
	iam  iamv1.InternalIAMServiceClient
}

// OpenEffectReader opens a permission-only client with its own connection.
// Registration and original-token admission use their own clients.
func OpenEffectReader(peer Peer) (*EffectReader, error) {
	if os.Getenv("GRPC_BINARY_LOG_FILTER") != "" || grpc.EnableTracing {
		return nil, errLogging
	}
	trust, expiry, err := pinnedTLS(peer)
	if err != nil {
		return nil, err
	}
	conn, err := ownerConn(peer.Address, newMutualTLS(trust, expiry))
	if err != nil {
		return nil, errPeer
	}
	return &EffectReader{conn: conn, iam: iamv1.NewInternalIAMServiceClient(conn)}, nil
}

func (c *EffectReader) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// CheckSubject asks an exact Iori resource question at higher consistency.
// The scoped projector identity supplies mTLS authentication for the request.
func (c *EffectReader) CheckSubject(ctx context.Context, subject, object, relation string) (bool, error) {
	kind, id, ok := strings.Cut(subject, ":")
	if !ok || !jwsv1.ValidID(id) ||
		(kind != "user" && kind != "service_account") || !validEffectQuestion(object, relation) ||
		(relation == "v_usedatabase" && (kind != "service_account" || !ids.IsValid(id, "sva"))) {
		return false, access.ErrUnavailable
	}
	return c.checkSubject(ctx, subject, object, relation)
}

// CheckDatabaseMigrationSubject only accepts a human subject and the exact
// registered database migration relation. Ordinary effect reads use CheckSubject.
func (c *EffectReader) CheckDatabaseMigrationSubject(ctx context.Context, subject, object, relation string) (bool, error) {
	user, human := strings.CutPrefix(subject, "user:")
	source, database := strings.CutPrefix(object, "iori_database:")
	if !human || !ids.IsValid(user, "usr") || !database || !databaseidentity.ValidSourceID(source) || relation != "v_migratedatabase" {
		return false, access.ErrUnavailable
	}
	return c.checkSubject(ctx, subject, object, relation)
}

func (c *EffectReader) checkSubject(ctx context.Context, subject, object, relation string) (bool, error) {
	if c == nil || c.iam == nil || ctx == nil || ctx.Err() != nil {
		return false, access.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(ctx, nil), callTimeout)
	defer cancel()
	reply, err := c.iam.Check(ctx, &iamv1.CheckRequest{SubjectId: subject, Object: object, Relation: relation,
		TraceId: rand.Text(), Consistency: iamv1.CheckRequest_HIGHER_CONSISTENCY})
	if err != nil || reply == nil || ctx.Err() != nil {
		return false, access.ErrUnavailable
	}
	return reply.GetAllowed(), nil
}

func validEffectQuestion(object, relation string) bool {
	kind, id, _ := strings.Cut(object, ":")
	switch kind {
	case "iori_environment":
		return jwsv1.ValidEnvironmentID(id) &&
			(relation == "v_writespec" || relation == "v_createconfig" || relation == "v_createsecret" || relation == "v_readcontrollertarget" || relation == "v_requestdatabase")
	case "iori_database":
		return relation == "v_usedatabase" && databaseidentity.ValidSourceID(id)
	case "iori_config":
		return vaultinput.ValidItemID("config", id) &&
			(relation == "v_readconfig" || relation == "v_readconfigvalues" || relation == "v_useconfig" ||
				relation == "v_updateconfig" || relation == "v_deleteconfig")
	case "iori_secret":
		return vaultinput.ValidItemID("secret", id) &&
			(relation == "v_readsecretvalue" || relation == "v_usesecret" ||
				relation == "v_updatesecret" || relation == "v_deletesecret")
	default:
		return false
	}
}
