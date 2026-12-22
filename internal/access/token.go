package access

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/acrlevel"
	"github.com/PRO-Robotech/corelib/tokenpolicy"
)

const maxIntrospectionForm = 16 << 10

var canonicalID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$`)

// candidate reads the profile claims in the exact token that will be sent to
// Kaname. A candidate has no authority until introspection accepts that token.
func (k *Kaname) candidate(raw string, browser *browserReadAdmission) (Actor, string, error) {
	clientID, direct := k.portalClientID, k.requireDirectAudience
	if browser != nil {
		if k.browserReadClientID == "" || browser.clientID != k.browserReadClientID {
			return Actor{}, "", ErrUnauthenticated
		}
		clientID, direct = k.browserReadClientID, true
	}
	parts := strings.SplitN(raw, ".", 4)
	if len(parts) != 3 || strings.ContainsAny(raw, "\r\n") {
		return Actor{}, "", ErrUnauthenticated
	}
	encoding := base64.RawURLEncoding.Strict()
	headerBytes, headerErr := encoding.DecodeString(parts[0])
	claimBytes, claimErr := encoding.DecodeString(parts[1])
	signature, signatureErr := encoding.DecodeString(parts[2])
	if headerErr != nil || claimErr != nil || signatureErr != nil || len(signature) == 0 {
		return Actor{}, "", ErrUnauthenticated
	}
	header, err := decodeObject(headerBytes)
	if err != nil || header.string("typ") != tokenpolicy.TokenTypeAccess ||
		!tokenpolicy.AlgorithmAllowed(header.string("alg")) || header.string("kid") == "" {
		return Actor{}, "", ErrUnauthenticated
	}
	claims, err := decodeObject(claimBytes)
	if err != nil || claims.string("iss") != k.issuer || !claims.hasAudience(k.audience, direct) ||
		(k.excludedAudience != "" && claims.hasAudience(k.excludedAudience, false)) {
		return Actor{}, "", ErrUnauthenticated
	}
	_, delegated := claims["act"]
	if direct && delegated {
		return Actor{}, "", ErrUnauthenticated
	}
	if _, senderConstrained := claims["cnf"]; senderConstrained {
		return Actor{}, "", ErrUnauthenticated
	}
	subjectID := claims.string("kaname_principal_id")
	principalType := claims.string("kaname_principal_type")
	if browser != nil && principalType != "user" {
		return Actor{}, "", ErrUnauthenticated
	}
	jti := claims.string("jti")
	if !canonicalID.MatchString(subjectID) || !canonicalID.MatchString(jti) || claims.string("sub") != subjectID {
		return Actor{}, "", ErrUnauthenticated
	}
	expiresAt := claims.epoch("exp")
	if !time.Now().Before(expiresAt) {
		return Actor{}, "", ErrUnauthenticated
	}
	actor := Actor{SubjectID: principalType + ":" + subjectID, ExpiresAt: expiresAt}
	if !delegated && claims.hasAudience(k.audience, true) {
		actor.DirectAudience = k.audience
	}
	if _, hasAccount := claims["kaname_active_account"]; hasAccount {
		actor.AccountID = claims.string("kaname_active_account")
		if !canonicalID.MatchString(actor.AccountID) {
			return Actor{}, "", ErrUnauthenticated
		}
	}
	switch principalType {
	case "user":
		actor.ClientID = claims.string("client_id")
		actor.Level = acrlevel.Rank(claims.string("acr"))
		if clientID == "" || actor.ClientID != clientID ||
			actor.Level == 0 || (browser != nil && actor.Level < 2) || claims.epoch("auth_time").IsZero() {
			return Actor{}, "", ErrUnauthenticated
		}
		return actor, jti, nil
	case "service_account":
		actor.ClientID = claims.string("kaname_sa_key_id")
		if k.serviceAccountClients[actor.ClientID] != subjectID ||
			claims.string("kaname_external_id") != actor.ClientID ||
			actor.AccountID == "" || claims.string("kaname_account_id") != actor.AccountID {
			return Actor{}, "", ErrUnauthenticated
		}
		return actor, "", nil
	default:
		return Actor{}, "", ErrUnauthenticated
	}
}

type jsonObject map[string]json.RawMessage

func (o jsonObject) string(key string) string {
	var value string
	_ = json.Unmarshal(o[key], &value)
	return value
}

func (o jsonObject) epoch(key string) time.Time {
	var seconds int64
	if err := json.Unmarshal(o[key], &seconds); err != nil || seconds <= 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0).UTC()
}

func (o jsonObject) hasAudience(want string, single bool) bool {
	if o.string("aud") == want {
		return true
	}
	var audiences []string
	return json.Unmarshal(o["aud"], &audiences) == nil &&
		(!single || len(audiences) == 1) && slices.Contains(audiences, want)
}

// decodeObject rejects duplicate keys and trailing values at the trust boundary.
func decodeObject(data []byte) (jsonObject, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, errors.New("expected a JSON object")
	}
	values := make(jsonObject)
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		name := key.(string)
		if _, duplicate := values[name]; duplicate {
			return nil, errors.New("duplicate JSON key")
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, err
		}
		values[name] = raw
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, errors.New("expected end of JSON object")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("trailing JSON data")
	}
	return values, nil
}
