package access

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	introspectionPath = "/internal/tokens/introspect"
	maxAuthorityReply = 4 << 10
)

var ErrVaultExchangeDenied = errors.New("Vault exchange denied")

type VaultExchangeRequest struct {
	MetadataJWS string `json:"-"`
	RoleJWS     string `json:"-"`
}

type VaultExchangeResponse struct {
	JWT       string `json:"-"`
	ExpiresAt time.Time
}

// VaultExchangeTransport uses the original token only for the duration of the
// synchronous call to the installed Kaname endpoint.
type VaultExchangeTransport interface {
	ExchangeVaultGrant(ctx context.Context, accessToken []byte, proofs VaultExchangeRequest) (VaultExchangeResponse, error)
}

// KanameConfig is the trusted configuration of the installed Kaname authority.
type KanameConfig struct {
	IntrospectionURL string
	IAMAddress       string
	Issuer           string
	Audience         string
	ExcludedAudience string
	PortalClientID   string
	TLSConfig        *tls.Config
	Timeout          time.Duration
	// ReadTLS reloads the installed system trust and client credentials together.
	// Endpoints and certificate verification policy remain fixed for the client.
	ReadTLS func() (KanameTLSMaterial, error)

	// RequireDirectAudience accepts tokens for Audience alone and rejects act
	// claims. NewDirectKaname enables it for the credential relay.
	RequireDirectAudience bool

	// BrowserReadClientID pins the separate Gateway browser OAuth client on the
	// primary user authority. Admission also requires a WithBrowserRead context.
	BrowserReadClientID string

	// When set, both fields select a separate mTLS channel for IsRevoked only.
	RevocationAddress   string
	RevocationTLSConfig *tls.Config

	// ServiceAccountClients maps an allowed key ID to its raw Kaname service account ID.
	ServiceAccountClients map[string]string
	VaultExchange         VaultExchangeTransport
}

type kanameProfile struct {
	introspectionURL      string
	issuer                string
	audience              string
	excludedAudience      string
	requireDirectAudience bool
	portalClientID        string
	browserReadClientID   string
	serviceAccountClients map[string]string
	timeout               time.Duration
	vaultExchange         VaultExchangeTransport
}

// Kaname asks the pinned Kaname issuer and IAM authority for fresh decisions.
type Kaname struct {
	kanameProfile
	introspection        *http.Client
	connection           *grpc.ClientConn
	revocationConnection *grpc.ClientConn
	iam                  iamv1.InternalIAMServiceClient
	revocations          iamv1.InternalSessionRevocationsServiceClient
	rotation             *kanameRotation
	generation           *kanameGeneration
}

type actorVerification struct {
	authority      *Kaname
	actor          Actor
	request        context.Context
	browserRead    *browserReadAdmission
	tokenID        string
	revalidate     func(context.Context) error
	credentialCopy func() []byte
	digest         [sha256.Size]byte
}

var _ Authority = (*Kaname)(nil)

// NewKaname configures direct mTLS clients. The calls themselves determine
// whether the installed caller certificates and profiles have been admitted.
func NewKaname(cfg KanameConfig) (*Kaname, error) {
	if cfg.ReadTLS != nil {
		return newRotatingKaname(cfg)
	}
	return newKaname(cfg, nil)
}

func newKaname(cfg KanameConfig, generation *kanameGeneration) (*Kaname, error) {
	endpoint, err := url.Parse(cfg.IntrospectionURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" ||
		endpoint.User != nil || endpoint.EscapedPath() != introspectionPath ||
		endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		return nil, errors.New("Kaname introspection requires its HTTPS endpoint")
	}
	if !validAuthorityAddress(cfg.IAMAddress) {
		return nil, errors.New("Kaname IAM requires a host and port")
	}
	if cfg.Issuer == "" || cfg.Audience == "" || cfg.Timeout <= 0 ||
		cfg.Audience == cfg.ExcludedAudience || (cfg.PortalClientID == "" && len(cfg.ServiceAccountClients) == 0) {
		return nil, errors.New("Kaname requires an issuer, audience, allowed client and positive timeout")
	}
	if cfg.BrowserReadClientID != "" && (!browserOAuthClientID.MatchString(cfg.BrowserReadClientID) ||
		cfg.PortalClientID == "" || cfg.BrowserReadClientID == cfg.PortalClientID || cfg.RequireDirectAudience) {
		return nil, errors.New("Kaname browser reads require a separate OAuth client on the primary user authority")
	}
	if !verifiedClientTLS(cfg.TLSConfig) {
		return nil, errors.New("Kaname requires a client certificate and verified server TLS")
	}
	separateRevocation := cfg.RevocationAddress != "" || cfg.RevocationTLSConfig != nil
	if separateRevocation && (!validAuthorityAddress(cfg.RevocationAddress) ||
		!verifiedClientTLS(cfg.RevocationTLSConfig) || cfg.RevocationTLSConfig.RootCAs == nil ||
		cfg.RevocationTLSConfig.RootCAs.Equal(x509.NewCertPool())) {
		return nil, errors.New("Kaname session revocation requires a host and port, a client certificate and explicit server trust")
	}
	transport := reflect.ValueOf(cfg.VaultExchange)
	switch transport.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		if transport.IsNil() {
			return nil, errors.New("Kaname Vault exchange requires a concrete transport")
		}
	}
	clients := make(map[string]string, len(cfg.ServiceAccountClients))
	for clientID, subjectID := range cfg.ServiceAccountClients {
		if !canonicalID.MatchString(clientID) || !canonicalID.MatchString(subjectID) {
			return nil, errors.New("Kaname service account allowlist requires exact client and subject IDs")
		}
		clients[clientID] = subjectID
	}
	clientTLS := cfg.TLSConfig.Clone()
	clientTLS.MinVersion = max(clientTLS.MinVersion, tls.VersionTLS12)
	connection, err := dialAuthority(cfg.IAMAddress, clientTLS, generation)
	if err != nil {
		return nil, fmt.Errorf("configure Kaname IAM connection: %w", err)
	}

	var revocationConnection *grpc.ClientConn
	revocationClient := iamv1.NewInternalSessionRevocationsServiceClient(connection)
	if separateRevocation {
		revocationTLS := cfg.RevocationTLSConfig.Clone()
		revocationTLS.RootCAs = revocationTLS.RootCAs.Clone()
		revocationTLS.MinVersion = max(revocationTLS.MinVersion, tls.VersionTLS12)
		revocationConnection, err = dialAuthority(cfg.RevocationAddress, revocationTLS, generation)
		if err != nil {
			_ = connection.Close()
			return nil, fmt.Errorf("configure Kaname session revocation connection: %w", err)
		}
		revocationClient = iamv1.NewInternalSessionRevocationsServiceClient(revocationConnection)
	}
	introspectionTransport := &http.Transport{
		TLSClientConfig:   clientTLS.Clone(),
		ForceAttemptHTTP2: true,
		IdleConnTimeout:   90 * time.Second,
	}
	if generation != nil {
		introspectionTransport.DialTLSContext = generation.dialHTTP(introspectionTransport, cfg.Timeout)
	}
	return &Kaname{
		kanameProfile: kanameProfile{
			introspectionURL: endpoint.String(), issuer: cfg.Issuer, audience: cfg.Audience, excludedAudience: cfg.ExcludedAudience,
			requireDirectAudience: cfg.RequireDirectAudience, portalClientID: cfg.PortalClientID, serviceAccountClients: clients,
			browserReadClientID: cfg.BrowserReadClientID,
			timeout:             cfg.Timeout, vaultExchange: cfg.VaultExchange,
		},
		introspection: &http.Client{
			Transport:     introspectionTransport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		connection:           connection,
		revocationConnection: revocationConnection,
		iam:                  iamv1.NewInternalIAMServiceClient(connection),
		revocations:          revocationClient,
		generation:           generation,
	}, nil
}

func validAuthorityAddress(address string) bool {
	host, port, splitErr := net.SplitHostPort(address)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	return splitErr == nil && portErr == nil && portNumber != 0 && host != "" &&
		!strings.ContainsAny(host, "/?#@ \t\r\n")
}

func verifiedClientTLS(config *tls.Config) bool {
	return config != nil && !config.InsecureSkipVerify &&
		(len(config.Certificates) != 0 || config.GetClientCertificate != nil)
}

func dialAuthority(address string, config *tls.Config, generation *kanameGeneration) (*grpc.ClientConn, error) {
	transport := credentials.NewTLS(config)
	if generation != nil {
		transport = newKanameMutualTLS(config, generation.valid)
	}
	return grpc.NewClient("passthrough:///"+address,
		grpc.WithTransportCredentials(transport), grpc.WithNoProxy(),
		grpc.WithDisableRetry(), grpc.WithDisableServiceConfig(),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxAuthorityReply)),
	)
}

func (k *Kaname) Close() error {
	if k.rotation != nil {
		return k.rotation.close()
	}
	k.introspection.CloseIdleConnections()
	if k.revocationConnection != nil {
		return errors.Join(k.connection.Close(), k.revocationConnection.Close())
	}
	return k.connection.Close()
}

// Audience returns the configured audience checked by Authenticate.
func (k *Kaname) Audience() string {
	if k == nil {
		return ""
	}
	return k.audience
}

// Issuer returns the authority verified by Authenticate.
func (k *Kaname) Issuer() string {
	if k == nil {
		return ""
	}
	return k.issuer
}

func (k *Kaname) Authenticate(ctx context.Context, bearer string) (Actor, error) {
	// Compact JWTs and the form prefix contain only unescaped ASCII bytes.
	if len(bearer) == 0 || len(bearer)+len("token=") > maxIntrospectionForm {
		return Actor{}, ErrUnauthenticated
	}
	browser := browserReadFromContext(ctx)
	actor, jti, err := k.candidate(bearer, browser)
	if err != nil {
		return Actor{}, err
	}
	if k.rotation != nil {
		current, err := k.rotation.load()
		if err != nil {
			return Actor{}, apierror.DependencyFor(apierror.SourceKaname, ErrUnavailable)
		}
		k = current.client
	}
	requestContext := ctx
	// Keep the exact credential confined to a request-bound capability. The
	// application receives only verified claims and cannot read the bearer.
	revalidate := func(ctx context.Context) error {
		if requestContext.Err() != nil {
			return fmt.Errorf("%w: Kaname authentication attempt ended", ErrUnavailable)
		}
		err := k.revalidate(ctx, bearer, jti)
		if errors.Is(err, ErrUnavailable) {
			return apierror.DependencyFor(apierror.SourceKaname, err)
		}
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, k.timeout)
	defer cancel()
	if err := revalidate(ctx); err != nil {
		return Actor{}, err
	}
	if !time.Now().Before(actor.ExpiresAt) {
		return Actor{}, ErrUnauthenticated
	}
	actor.verification = &actorVerification{
		authority: k, actor: actor, request: requestContext, browserRead: browser, tokenID: jti, revalidate: revalidate,
	}
	if browser == nil {
		actor.verification.credentialCopy = func() []byte { return []byte(bearer) }
		actor.verification.digest = sha256.Sum256([]byte(bearer))
	}
	return actor, nil
}

func (k *Kaname) revalidate(ctx context.Context, bearer, jti string) error {
	if err := k.introspect(ctx, bearer); err != nil {
		return err
	}
	if jti != "" {
		if err := k.checkSessionRevocation(ctx, jti); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return fmt.Errorf("%w: Kaname authentication call ended", ErrUnavailable)
	}
	return nil
}

func (k *Kaname) introspect(ctx context.Context, bearer string) error {
	ctx, cancel := k.bindTransport(ctx)
	defer cancel()
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	form := url.Values{"token": {bearer}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, k.introspectionURL, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("%w: prepare Kaname token introspection", ErrUnavailable)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cache-Control", "no-store")
	resp, err := k.introspection.Do(req)
	if err != nil {
		return fmt.Errorf("%w: call Kaname token introspection", ErrUnavailable)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: Kaname token introspection HTTP %d", ErrUnavailable, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAuthorityReply+1))
	if err != nil || len(body) > maxAuthorityReply || ctx.Err() != nil || !k.transportValid() {
		return fmt.Errorf("%w: read Kaname token introspection reply", ErrUnavailable)
	}
	fields, err := decodeObject(body)
	var active *bool
	if err != nil || len(fields) != 1 || json.Unmarshal(fields["active"], &active) != nil || active == nil {
		return fmt.Errorf("%w: invalid Kaname token introspection reply", ErrUnavailable)
	}
	if !*active {
		return ErrUnauthenticated
	}
	return nil
}

func (k *Kaname) checkSessionRevocation(ctx context.Context, jti string) error {
	ctx, cancel := k.bindTransport(ctx)
	defer cancel()
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	reply, err := k.revocations.IsRevoked(metadata.NewOutgoingContext(ctx, nil), &iamv1.IsRevokedRequest{TokenJti: jti})
	if err != nil || reply == nil || ctx.Err() != nil || !k.transportValid() {
		return fmt.Errorf("%w: Kaname session revocation check (%s)", ErrUnavailable, status.Code(err))
	}
	if reply.GetRevoked() {
		return ErrUnauthenticated
	}
	return nil
}

var ioriRelation = regexp.MustCompile(`^v_[a-z][a-z0-9_]*$`)

func (k *Kaname) Check(ctx context.Context, actor Actor, object, relation string) (bool, error) {
	if browser := browserReadFromContext(ctx); browser != nil {
		if !browserReadQuestion(object, relation) {
			return false, ErrUnauthenticated
		}
		return k.askIAM(ctx, actor, actor.SubjectID, object, relation, browser)
	}
	// This question is valid only for the caller's own interactive session.
	// Keep it out of the general stored-initiator and controller checks.
	if source, database := strings.CutPrefix(object, "iori_database:"); database {
		user, human := strings.CutPrefix(actor.SubjectID, "user:")
		if !human || !ids.IsValid(user, "usr") || actor.InstallationController ||
			!databaseidentity.ValidSourceID(source) || relation != "v_migratedatabase" {
			return false, fmt.Errorf("%w: invalid database migration question", ErrUnavailable)
		}
		return k.askIAM(ctx, actor, actor.SubjectID, object, relation, nil)
	}
	return k.checkSubject(ctx, actor, actor.SubjectID, object, relation)
}

// Revalidate confirms the original credential for this attempt. It exposes no
// token and confers no permission on a resource owned by another authority.
func (k *Kaname) Revalidate(ctx context.Context, actor Actor) error {
	verification, err := k.verificationFor(actor, browserReadFromContext(ctx))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, k.timeout)
	defer cancel()
	return verification.check(ctx)
}

// CredentialDigest returns the hash of the exact original bearer after fresh
// admission. It binds a proof to the bearer without exporting the credential.
func (k *Kaname) CredentialDigest(ctx context.Context, actor Actor) ([sha256.Size]byte, error) {
	verification, err := k.verificationFor(actor, nil)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, k.timeout)
	defer cancel()
	if err := verification.check(ctx); err != nil {
		return [sha256.Size]byte{}, err
	}
	return verification.digest, nil
}

// DirectKaname is a dedicated direct-audience authority. Only this authority
// exposes the temporary bearer handoff needed by the protected route.
type DirectKaname struct {
	*Kaname
}

// NewDirectKaname uses ordinary OAuth introspection and IAM for one audience.
func NewDirectKaname(cfg KanameConfig) (*DirectKaname, error) {
	if cfg.VaultExchange != nil {
		return nil, errors.New("direct OAuth admission cannot configure an exchange")
	}
	cfg.RequireDirectAudience = true
	authority, err := NewKaname(cfg)
	if err != nil {
		return nil, err
	}
	return &DirectKaname{Kaname: authority}, nil
}

// WithOriginalCredential lends a temporary copy of the request's original
// bearer to a trusted synchronous callback, after fresh admission and preflight.
// The authority must require a direct audience. The callback must complete
// its use of the bytes before returning and keep them out of errors and logs.
func (k *DirectKaname) WithOriginalCredential(ctx context.Context, actor Actor, digest [sha256.Size]byte,
	preflight func(context.Context) error, use func(context.Context, []byte) error) error {
	if k == nil || k.Kaname == nil || !k.requireDirectAudience {
		return ErrUnavailable
	}
	return k.withOriginalCredential(ctx, actor, digest, preflight, use)
}

// ExchangeVaultGrant sends the freshly verified original credential only to the
// installed transport. The preflight receives the exchange context for its
// final check of mutable state.
func (k *Kaname) ExchangeVaultGrant(ctx context.Context, actor Actor, digest [sha256.Size]byte, proofs VaultExchangeRequest, preflight func(context.Context) error) (VaultExchangeResponse, error) {
	if k == nil || k.vaultExchange == nil || preflight == nil {
		return VaultExchangeResponse{}, ErrUnavailable
	}
	var response VaultExchangeResponse
	err := k.withOriginalCredential(ctx, actor, digest, preflight, func(ctx context.Context, credential []byte) error {
		var err error
		response, err = k.vaultExchange.ExchangeVaultGrant(metadata.NewOutgoingContext(ctx, nil), credential, proofs)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, ErrUnauthenticated):
			return ErrUnauthenticated
		case errors.Is(err, ErrVaultExchangeDenied):
			return ErrVaultExchangeDenied
		default:
			return ErrUnavailable
		}
	})
	if err != nil {
		return VaultExchangeResponse{}, err
	}
	return response, nil
}

// withOriginalCredential lends a temporary copy only after the last read in
// preflight. The synchronous transport must finish using the bytes before
// returning.
func (k *Kaname) withOriginalCredential(ctx context.Context, actor Actor, digest [sha256.Size]byte,
	preflight func(context.Context) error, use func(context.Context, []byte) error) error {
	verification, err := k.verificationFor(actor, nil)
	if err != nil {
		return err
	}
	if preflight == nil || use == nil {
		return ErrUnavailable
	}
	if verification.digest != digest {
		return ErrUnauthenticated
	}
	deadline := actor.ExpiresAt
	if sourceDeadline, ok := verification.request.Deadline(); ok && sourceDeadline.Before(deadline) {
		deadline = sourceDeadline
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	ctx, releaseTransport := verification.authority.bindTransport(ctx)
	defer releaseTransport()
	stop := context.AfterFunc(verification.request, cancel)
	defer stop()
	admission, finishAdmission := context.WithTimeout(ctx, k.timeout)
	err = verification.check(admission)
	finishAdmission()
	if err != nil {
		return err
	}
	if err := verification.exchangeContextError(ctx); err != nil {
		return err
	}
	if err := preflight(ctx); err != nil {
		return err
	}
	if err := verification.exchangeContextError(ctx); err != nil {
		return err
	}

	credential := verification.credentialCopy()
	defer clear(credential)
	if sha256.Sum256(credential) != digest {
		return ErrUnauthenticated
	}
	if err := verification.exchangeContextError(ctx); err != nil {
		return err
	}
	err = use(ctx, credential)
	if lifetimeErr := verification.exchangeContextError(ctx); lifetimeErr != nil {
		return lifetimeErr
	}
	return err
}

func (v *actorVerification) exchangeContextError(ctx context.Context) error {
	if !time.Now().Before(v.actor.ExpiresAt) {
		return ErrUnauthenticated
	}
	if v.request.Err() != nil || ctx.Err() != nil || !v.authority.transportValid() {
		return ErrUnavailable
	}
	if generation := v.authority.generation; generation != nil {
		if current, err := generation.rotation.load(); err != nil || current != generation {
			return ErrUnavailable
		}
	}
	return nil
}

// CheckProjectEditor checks the persisted initiator of an application reservation.
// The current provisioner still supplies the verified credential for this attempt.
func (k *Kaname) CheckProjectEditor(ctx context.Context, provisioner Actor, creatorSubjectID, projectID string) (bool, error) {
	return k.checkStoredInitiator(ctx, provisioner, creatorSubjectID, "project:"+projectID, "editor")
}

// CheckEnvironmentReserver checks the stored initiator on the exact parent Application.
func (k *Kaname) CheckEnvironmentReserver(ctx context.Context, provisioner Actor, creatorSubjectID, applicationID string) (bool, error) {
	return k.checkStoredInitiator(ctx, provisioner, creatorSubjectID, "iori_application:"+applicationID, "v_reserveenvironment")
}

// CheckControllerTarget confirms that the selected controller can use the
// exact Project and Environment. The installation's original operator
// credential remains the authentication context for every question.
func (k *Kaname) CheckControllerTarget(ctx context.Context, operator Actor, controllerID, projectID, environmentID string) (bool, error) {
	if !canonicalID.MatchString(controllerID) || !canonicalID.MatchString(projectID) || !jwsv1.ValidEnvironmentID(environmentID) {
		return false, ErrUnavailable
	}
	subject := "service_account:" + controllerID
	environment := "iori_environment:" + environmentID
	for _, question := range []struct{ object, relation string }{
		{"project:" + projectID, "v_get"},
		{environment, "v_readcontrollertarget"},
		{environment, "v_reportassignmentbarrier"},
		{environment, "v_reportstatus"},
	} {
		allowed, err := k.checkSubject(ctx, operator, subject, question.object, question.relation)
		if err != nil || !allowed {
			return false, err
		}
	}
	return true, nil
}

func (k *Kaname) checkStoredInitiator(ctx context.Context, provisioner Actor, creatorSubjectID, object, relation string) (bool, error) {
	kind, id, ok := strings.Cut(creatorSubjectID, ":")
	if !ok || !canonicalID.MatchString(id) || (kind != "user" && kind != "service_account") {
		return false, ErrUnavailable
	}
	return k.checkSubject(ctx, provisioner, creatorSubjectID, object, relation)
}

func (k *Kaname) checkSubject(ctx context.Context, actor Actor, subjectID, object, relation string) (bool, error) {
	if !allowedQuestion(object, relation) {
		return false, fmt.Errorf("%w: invalid Kaname permission question", ErrUnavailable)
	}
	return k.askIAM(ctx, actor, subjectID, object, relation, nil)
}

func (k *Kaname) askIAM(ctx context.Context, actor Actor, subjectID, object, relation string, browser *browserReadAdmission) (bool, error) {
	verification, err := k.verificationFor(actor, browser)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, k.timeout)
	defer cancel()
	if err := verification.check(ctx); err != nil {
		return false, err
	}
	allowed, err := verification.authority.checkIAM(ctx, subjectID, object, relation)
	if err != nil {
		return false, err
	}
	if !time.Now().Before(actor.ExpiresAt) {
		return false, ErrUnauthenticated
	}
	return allowed, nil
}

func (k *Kaname) checkIAM(ctx context.Context, subjectID, object, relation string) (bool, error) {
	ctx, cancel := k.bindTransport(ctx)
	defer cancel()
	if ctx.Err() != nil {
		return false, ErrUnavailable
	}
	traceID := TraceIDFromContext(ctx)
	if !canonicalID.MatchString(traceID) {
		traceID = rand.Text()
	}
	reply, err := k.iam.Check(metadata.NewOutgoingContext(ctx, nil), &iamv1.CheckRequest{
		SubjectId:   subjectID,
		Object:      object,
		Relation:    relation,
		TraceId:     traceID,
		Consistency: iamv1.CheckRequest_HIGHER_CONSISTENCY,
	})
	if err != nil || reply == nil || ctx.Err() != nil || !k.transportValid() {
		return false, apierror.DependencyFor(apierror.SourceKaname,
			fmt.Errorf("%w: Kaname permission check (%s)", ErrUnavailable, status.Code(err)))
	}
	return reply.GetAllowed(), nil
}

func (k *Kaname) verificationFor(actor Actor, browser *browserReadAdmission) (*actorVerification, error) {
	verification := actor.verification
	actor.verification = nil
	if k == nil || verification == nil || verification.browserRead != browser {
		return nil, ErrUnauthenticated
	}
	if browser != nil && (k.browserReadClientID != browser.clientID || actor.ClientID != browser.clientID || actor.InstallationController) {
		return nil, ErrUnauthenticated
	}
	// Private mTLS admission sets this field independently of Kaname.
	actor.InstallationController = false
	if verification.authority == nil || verification.actor != actor || !time.Now().Before(actor.ExpiresAt) {
		return nil, ErrUnauthenticated
	}
	if k.rotation != nil {
		if generation := verification.authority.generation; generation == nil || generation.rotation != k.rotation {
			return nil, ErrUnauthenticated
		}
		current, err := k.rotation.load()
		if err != nil || current.client != verification.authority {
			return nil, apierror.DependencyFor(apierror.SourceKaname, ErrUnavailable)
		}
	} else if verification.authority != k {
		return nil, ErrUnauthenticated
	}
	if !verification.authority.transportValid() {
		return nil, apierror.DependencyFor(apierror.SourceKaname, ErrUnavailable)
	}
	return verification, nil
}

func (v *actorVerification) check(ctx context.Context) error {
	if err := v.revalidate(ctx); err != nil {
		return err
	}
	if !time.Now().Before(v.actor.ExpiresAt) {
		return ErrUnauthenticated
	}
	return nil
}

func allowedQuestion(object, relation string) bool {
	kind, id, hasID := strings.Cut(object, ":")
	if !hasID || !canonicalID.MatchString(id) {
		return false
	}
	switch kind {
	case "project":
		return relation == "viewer" || relation == "editor" || relation == "v_get" || relation == "admin"
	case "iori_application", "iori_environment", "iori_secret", "iori_config":
		return ioriRelation.MatchString(relation)
	default:
		return false
	}
}
