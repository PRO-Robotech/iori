// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	cnpgItemReaderSA       = "iori-cnpg-item-reader"
	cnpgItemReaderUsername = "system:serviceaccount:prt-cnpg:" + cnpgItemReaderSA
	cnpgItemAudience       = "https://kubernetes.default.svc.cluster.local"
	cnpgItemRequestPath    = "/api/v1/namespaces/prt-cnpg/serviceaccounts/" + cnpgItemReaderSA + "/token"
)

type cnpgKindNode struct {
	Name string `json:"name"`
	UID  string `json:"uid"`
}

func (n cnpgKindNode) valid() bool {
	return cnpgKindNodeName.MatchString(n.Name) && jwsv1.ValidJTI(n.UID)
}

type cnpgKindItemTokenSpec struct {
	Audiences         [1]string `json:"audiences"`
	ExpirationSeconds int       `json:"expirationSeconds"`
	BoundObjectRef    struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		cnpgKindNode
	} `json:"boundObjectRef"`
}

func (r assignmentDatabaseOrderItemReader) expectedSpec() cnpgKindItemTokenSpec {
	s := cnpgKindItemTokenSpec{Audiences: [1]string{cnpgItemAudience}, ExpirationSeconds: 600}
	s.BoundObjectRef.APIVersion = "v1"
	s.BoundObjectRef.Kind = "Node"
	s.BoundObjectRef.cnpgKindNode = r.KindNode
	return s
}

// A Pod projection always belongs to the Pod's own ServiceAccount. The
// controller can request only the named, GET-only reader, bound to the UID
// of the installation's sole node. Keep that assertion in memory for one
// live read. The reader performs SelfSubjectReview and a UID check on every
// call, independently of the local response checks below.
func (r assignmentDatabaseOrderItemReader) credentials(writer dbordereffect.CNPGCreateClientConfig, timeout time.Duration) (func(context.Context) (string, error), error) {
	bootstrap := effectTokenFile(r.TokenFile, true)
	if r.KindNode == (cnpgKindNode{}) {
		return bootstrap, nil
	}
	if !r.KindNode.valid() || r.Username != cnpgItemReaderUsername || !jwsv1.ValidJTI(r.UID) || r.UID == r.KindNode.UID ||
		writer.Namespace.Namespace != databaseInfrastructureNamespace || writer.Namespace.ClusterID != "iori-kind" || writer.Namespace.Scope.InstallationID != "iori-mvp" ||
		writer.Writer.Username != "system:serviceaccount:prt-iori:iori-controller" || writer.Writer.UID == r.UID ||
		timeout <= 0 || timeout > 30*time.Second {
		return nil, dborderowner.ErrInvalid
	}
	transport, err := dbordereffect.NewCNPGKubernetesTransport(writer.CAFile, writer.RootCAs, writer.ServerSPKISHA256)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	body, err := json.Marshal(map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": r.expectedSpec()})
	if err != nil {
		return nil, dborderowner.ErrInvalid
	}
	return func(ctx context.Context) (string, error) {
		token, err := bootstrap(ctx)
		if err != nil || !installationProjectedJWT.MatchString(token) {
			return "", dborderowner.ErrUnavailable
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, writer.Origin+cnpgItemRequestPath, bytes.NewReader(body))
		if err != nil {
			return "", dborderowner.ErrInvalid
		}
		req.GetBody = nil
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Cache-Control", "no-store")
		reply, err := client.Do(req)
		if err != nil {
			return "", dborderowner.ErrUnavailable
		}
		defer reply.Body.Close()
		media, _, err := mime.ParseMediaType(reply.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || reply.StatusCode != http.StatusCreated || len(reply.Header.Values("Content-Type")) != 1 ||
			len(reply.Header.Values("Content-Encoding")) != 0 {
			return "", dborderowner.ErrUnavailable
		}
		const limit = 32 << 10
		raw, err := io.ReadAll(io.LimitReader(reply.Body, limit+1))
		defer clear(raw)
		if err != nil || len(raw) > limit || ctx.Err() != nil {
			return "", dborderowner.ErrUnavailable
		}
		return r.checkedToken(raw, time.Now().UTC())
	}, nil
}

func (r assignmentDatabaseOrderItemReader) checkedToken(raw []byte, now time.Time) (string, error) {
	var response struct {
		APIVersion, Kind string
		Spec             json.RawMessage
		Status           struct {
			Token               string
			ExpirationTimestamp time.Time
		}
	}
	normalized, err := jcs.Transform(raw)
	defer clear(normalized)
	if err != nil || json.Unmarshal(normalized, &response) != nil || response.APIVersion != "authentication.k8s.io/v1" || response.Kind != "TokenRequest" {
		return "", dborderowner.ErrDenied
	}
	want, _ := json.Marshal(r.expectedSpec())
	expected, err := jcs.Transform(want)
	tok, expires := response.Status.Token, response.Status.ExpirationTimestamp
	if err != nil || !bytes.Equal(expected, response.Spec) || len(tok) > 16<<10 || !installationProjectedJWT.MatchString(tok) || !expires.After(now) || expires.After(now.Add(610*time.Second)) {
		return "", dborderowner.ErrDenied
	}
	parts := strings.Split(tok, ".")
	body, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	defer clear(body)
	if err != nil {
		return "", dborderowner.ErrDenied
	}
	var claims struct {
		Iss, Sub   string
		Aud        []string
		Exp, Iat   int64
		Kubernetes struct {
			Namespace            string
			ServiceAccount, Node cnpgKindNode
			Pod, Secret          json.RawMessage
		} `json:"kubernetes.io"`
	}
	canonical, err := jcs.Transform(body)
	defer clear(canonical)
	if err != nil || json.Unmarshal(canonical, &claims) != nil || claims.Iss != cnpgItemAudience || claims.Sub != cnpgItemReaderUsername ||
		len(claims.Aud) != 1 || claims.Aud[0] != cnpgItemAudience || claims.Exp != expires.Unix() || claims.Iat > now.Unix()+10 || claims.Exp-claims.Iat != 600 ||
		claims.Kubernetes.Namespace != databaseInfrastructureNamespace || claims.Kubernetes.Node != r.KindNode ||
		claims.Kubernetes.ServiceAccount != (cnpgKindNode{Name: cnpgItemReaderSA, UID: r.UID}) || claims.Kubernetes.Pod != nil || claims.Kubernetes.Secret != nil {
		return "", dborderowner.ErrDenied
	}
	return tok, nil
}
