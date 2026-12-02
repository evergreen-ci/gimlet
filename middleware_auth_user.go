package gimlet

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/coreos/go-oidc"
	"github.com/evergreen-ci/utility"
	"github.com/golang-jwt/jwt/v4"
	"github.com/mongodb/grip"
	"github.com/mongodb/grip/message"
	"github.com/pkg/errors"
	"go.opentelemetry.io/otel/attribute"
)

// UserMiddlewareConfiguration is an keyed-arguments struct used to
// produce the user manager middleware.
type UserMiddlewareConfiguration struct {
	SkipCookie      bool
	SkipHeaderCheck bool
	HeaderUserName  string
	HeaderKeyName   string
	OIDCConfigs     []*OIDCConfig
	CookieName      string
	CookiePath      string
	CookieTTL       time.Duration
	CookieDomain    string

	// StaticKeysDisabledForHumanUsers disables static API keys for users
	// that are not service users.
	StaticKeysDisabledForHumanUsers bool
}

// oidcClaims are the claims used to identify the user from a verified JWT.
type oidcClaims struct {
	Subject string `json:"sub"`
	Email   string `json:"email"`
	// SubID is a temporary claim holding the user's Okta user ID while CorpSecure migrates the
	// subject from the user's username to their Okta user ID.
	SubID string `json:"subid"`
}

// oktaUserIDRegexp matches Okta user IDs, such as "00ujy6u7xpRtaSiCJ0h7".
var oktaUserIDRegexp = regexp.MustCompile(`^00u[0-9A-Za-z]{17}$`)

// OIDCConfig configures the validation of JWTs provided as a header on requests.
type OIDCConfig struct {
	// HeaderName is the name of the header expected to contain the JWT.
	HeaderName string
	// Issuer is the expected issuer of the JWT.
	Issuer string
	// KeysetURL is a URL to download a remote keyset from to use for validating the JWT.
	KeysetURL string
	// DisplayNameFromID parses a display name from the user's ID. If not provided the
	// display name will default to the user's ID.
	DisplayNameFromID func(string) string
	// UsernameFromEmail returns the user ID for an email address, or an empty string if the email
	// address cannot be trusted to identify a user. It is used to link an Okta user ID to an
	// existing user when the token's subject is an Okta user ID. If not provided, an Okta user ID
	// subject can only resolve to a user already linked to it.
	UsernameFromEmail func(string) string
	// UserFromSPIFFEID returns the user linked to a SPIFFE ID, or nil if no user is linked to it.
	// If provided, a token whose subject is a SPIFFE ID only identifies a linked user and never
	// creates one. If not provided, a SPIFFE ID subject is treated as a username.
	UserFromSPIFFEID func(ctx context.Context, spiffeID string) (User, error)

	// verifier is a pre-configured verifier for the OIDC config.
	// It is cached in the UserMiddlewareConfiguration to avoid re-creating the verifier for each request.
	verifier *oidc.IDTokenVerifier
}

func (o *OIDCConfig) validate() error {
	if o == nil {
		return nil
	}

	catcher := grip.NewBasicCatcher()
	catcher.NewWhen(o.HeaderName == "", "header name must be provided")
	catcher.NewWhen(o.Issuer == "", "issuer must be provided")
	catcher.NewWhen(o.KeysetURL == "", "keyset URL must be provided")

	return catcher.Resolve()
}

// Validate ensures that the UserMiddlewareConfiguration is correct
// and internally consistent.
func (umc *UserMiddlewareConfiguration) Validate() error {
	catcher := grip.NewBasicCatcher()

	if !umc.SkipCookie {
		catcher.NewWhen(umc.CookieName == "", "must specify cookie name when cookie authentication is enabled")
		catcher.NewWhen(umc.CookieTTL < time.Second, "cookie timeout must be greater than or equal to a second")

		if umc.CookiePath == "" {
			umc.CookiePath = "/"
		} else if !strings.HasPrefix(umc.CookiePath, "/") {
			catcher.New("cookie path must begin with '/'")
		}
	}

	if !umc.SkipHeaderCheck {
		catcher.NewWhen(umc.HeaderUserName == "", "must specify a header user name when header auth is enabled")
		catcher.NewWhen(umc.HeaderKeyName == "", "must specify a header key name when header auth is enabled")
	}

	for _, c := range umc.OIDCConfigs {
		catcher.AddWhen(c != nil, c.validate())
	}

	return catcher.Resolve()
}

// AttachCookie sets a cookie with the specified cookie to the
// request, according to the configuration of the user manager.
func (umc UserMiddlewareConfiguration) AttachCookie(token string, rw http.ResponseWriter) {
	http.SetCookie(rw, &http.Cookie{
		Name:     umc.CookieName,
		Path:     umc.CookiePath,
		Value:    token,
		HttpOnly: true,
		Expires:  time.Now().Add(umc.CookieTTL),
		Domain:   umc.CookieDomain,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearCookie removes the cookie defied in the user manager.
func (umc UserMiddlewareConfiguration) ClearCookie(rw http.ResponseWriter) {
	http.SetCookie(rw, &http.Cookie{
		Name:     umc.CookieName,
		Path:     umc.CookiePath,
		Domain:   umc.CookieDomain,
		Value:    "",
		MaxAge:   -1,
		SameSite: http.SameSiteLaxMode,
	})
}

func setUserForRequest(r *http.Request, u User) *http.Request {
	userID := u.Username()
	AddLoggingAnnotation(r, "user", userID)
	ctx := r.Context()
	ctx = utility.ContextWithAppendedAttributes(ctx, []attribute.KeyValue{
		attribute.String(userIDAttribute, userID),
	})
	ctx = AttachUser(ctx, u)
	return r.WithContext(ctx)
}

// AttachUser adds a user to a context. This function is public to
// support teasing workflows.
func AttachUser(ctx context.Context, u User) context.Context {
	return context.WithValue(ctx, userKey, u)
}

// GetUser returns the user attached to the request. The User object
// is nil when
func GetUser(ctx context.Context) User {
	u := ctx.Value(userKey)
	if u == nil {
		return nil
	}

	usr, ok := u.(User)
	if !ok {
		return nil
	}

	return usr
}

type userMiddleware struct {
	conf    UserMiddlewareConfiguration
	manager UserManager
}

// UserMiddleware produces a middleware that parses requests and uses
// the UserManager attached to the request to find and attach a user
// to the request.
func UserMiddleware(ctx context.Context, um UserManager, conf UserMiddlewareConfiguration) Middleware {
	middleware := &userMiddleware{
		conf:    conf,
		manager: um,
	}

	// Compute the cached verifiers for the OIDC configs.
	for _, cfg := range conf.OIDCConfigs {
		if cfg == nil {
			continue
		}
		cfg.verifier = oidc.NewVerifier(
			cfg.Issuer,
			oidc.NewRemoteKeySet(ctx, cfg.KeysetURL),
			&oidc.Config{SkipClientIDCheck: true},
		)
	}

	return middleware
}

var ErrNeedsReauthentication = errors.New("user session has expired so they must be reauthenticated")

func (u *userMiddleware) ServeHTTP(rw http.ResponseWriter, r *http.Request, next http.HandlerFunc) { //nolint: gocyclo
	var err error
	var usr User
	ctx := r.Context()
	reqID := GetRequestID(ctx)
	logger := GetLogger(ctx)

	if !u.conf.SkipCookie {
		var token string

		// Grab token auth from cookies
		for _, cookie := range r.Cookies() {
			if cookie.Name == u.conf.CookieName {
				if token, err = url.QueryUnescape(cookie.Value); err == nil {
					// set the user, preferring the cookie, maybe change
					if len(token) > 0 {
						usr, err = u.manager.GetUserByToken(ctx, token)
						needsReauth := errors.Cause(err) == ErrNeedsReauthentication
						// Logged below at error level instead, so don't
						// also log it here as a routine lookup problem.
						transientDBAuth := isTransientDBAuthError(err)

						logger.DebugWhen(ctx, err != nil && !needsReauth && !transientDBAuth, message.WrapError(err, message.Fields{
							"request": reqID,
							"message": "problem getting user by token",
						}))
						if err == nil {
							usr, err = u.manager.GetOrCreateUser(r.Context(), usr)
							// Get the user's full details from the DB or create them if they don't exists
							if err != nil {
								transientDBAuth = isTransientDBAuthError(err)
								logger.DebugWhen(ctx, !transientDBAuth, message.WrapError(err, message.Fields{
									"message": "error looking up user",
									"request": reqID,
								}))
							}
						}

						if transientDBAuth {
							logger.Error(ctx, message.WrapError(err, message.Fields{
								"message":   "transient database auth failure while looking up user",
								"operation": "cookie check",
								"request":   reqID,
							}))
							WriteTextResponse(ctx, rw, http.StatusServiceUnavailable, transientDBAuthErrorMessage)
							return
						}

						if usr != nil && !needsReauth {
							r = setUserForRequest(r, usr)
							break
						}
					}
				}
			}
		}
	}

	blockStaticKey := false

	if !u.conf.SkipHeaderCheck {
		var (
			authDataAPIKey string
			authDataName   string
		)

		// Grab API auth details from header
		if len(r.Header[u.conf.HeaderKeyName]) > 0 {
			authDataAPIKey = r.Header[u.conf.HeaderKeyName][0]
		}
		if len(r.Header[u.conf.HeaderUserName]) > 0 {
			authDataName = r.Header[u.conf.HeaderUserName][0]
		}

		if len(authDataName) > 0 && len(authDataAPIKey) > 0 {
			usr, err = u.manager.GetUserByID(r.Context(), authDataName)
			// Logged below at error level instead, so don't also log it
			// here as a routine lookup problem.
			transientDBAuth := isTransientDBAuthError(err)
			logger.DebugWhen(ctx, !transientDBAuth, message.WrapError(err, message.Fields{
				"message":   "problem getting user by id",
				"operation": "header check",
				"name":      authDataName,
				"request":   reqID,
			}))

			// Don't fail closed as unauthorized here, or the client stops
			// retrying a request that would otherwise succeed.
			if transientDBAuth {
				logger.Error(ctx, message.WrapError(err, message.Fields{
					"message":   "transient database auth failure while looking up user",
					"operation": "header check",
					"name":      authDataName,
					"request":   reqID,
				}))
				WriteTextResponse(ctx, rw, http.StatusServiceUnavailable, transientDBAuthErrorMessage)
				return
			}

			// only loggable if the err is non-nil
			if err == nil && usr != nil {
				if u.conf.StaticKeysDisabledForHumanUsers && !usr.IsAPIOnly() {
					blockStaticKey = true
				} else {
					if usr.GetAPIKey() != authDataAPIKey {
						WriteTextResponse(ctx, rw, http.StatusUnauthorized, "invalid API key")
						return
					}
					r = setUserForRequest(r, usr)
				}
			}
		}
	}

	for _, config := range u.conf.OIDCConfigs {
		jwt := r.Header.Get(config.HeaderName)
		if len(jwt) == 0 {
			continue
		}
		receivedIssuer, err := parseUnverifiedIssuer(jwt)
		logger.DebugWhen(ctx, err != nil, message.WrapError(err, message.Fields{
			"message":         "error parsing unverified issuer",
			"operation":       "oidc header check",
			"received_issuer": receivedIssuer,
			"config_issuer":   config.Issuer,
			"header_name":     config.HeaderName,
			"keyset_url":      config.KeysetURL,
			"request":         reqID,
		}))
		// Check the issuer first before verifying the JWT to avoid unnecessary verification.
		if err != nil || receivedIssuer == "" || config.Issuer != receivedIssuer {
			continue
		}
		usr, err := u.getUserForOIDCHeader(ctx, jwt, config)
		logger.DebugWhen(ctx, err != nil, message.WrapError(err, message.Fields{
			"message":     "getting user for OIDC header",
			"operation":   "oidc header check",
			"issuer":      config.Issuer,
			"header_name": config.HeaderName,
			"keyset_url":  config.KeysetURL,
			"request":     reqID,
		}))
		if err == nil && usr != nil {
			r = setUserForRequest(r, usr)
			break
		}
	}

	if blockStaticKey && GetUser(r.Context()) == nil {
		WriteTextResponse(ctx, rw, http.StatusUnauthorized, "static API keys are disabled for human users")
		return
	}

	next(rw, r)
}

const unauthorizedSpifeServiceUser = "istio-ingressgateway-public-service-account"
const spiffeRoute = "spiffe://cluster.local/ns/routing"
const spiffeIDPrefix = "spiffe://"

func parseUnverifiedIssuer(raw string) (string, error) {
	raw = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "Bearer "))
	if raw == "" {
		return "", errors.New("empty JWT")
	}
	token, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
	if err != nil {
		return "", errors.Wrap(err, "parsing JWT")
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return "", errors.New("invalid JWT claims")
	}
	iss, _ := claims["iss"].(string)
	return iss, nil
}

func (u *userMiddleware) getUserForOIDCHeader(ctx context.Context, jwt string, config *OIDCConfig) (User, error) {
	token, err := config.verifier.Verify(ctx, jwt)
	if err != nil {
		return nil, errors.Wrap(err, "verifying jwt")
	}

	var claims oidcClaims
	if err := token.Claims(&claims); err != nil {
		return nil, errors.Wrap(err, "parsing token claims")
	}
	// if the subject starts with the spiffe route, then
	// ignore it if it's the unauthorized user.
	if strings.HasPrefix(claims.Subject, spiffeRoute) {
		if strings.HasSuffix(claims.Subject, unauthorizedSpifeServiceUser) {
			return nil, nil
		}
	}

	if config.UserFromSPIFFEID != nil && strings.HasPrefix(claims.Subject, spiffeIDPrefix) {
		usr, err := config.UserFromSPIFFEID(ctx, claims.Subject)
		if err != nil {
			return nil, errors.Wrapf(err, "getting user for SPIFFE ID '%s'", claims.Subject)
		}
		return usr, nil
	}

	identity := identifyOIDCUser(config, claims)
	usr, err := u.manager.GetOrCreateUser(ctx, NewBasicUser(BasicUserOptions{
		id:     identity.id,
		name:   identity.displayName,
		email:  identity.email,
		oktaID: identity.oktaID,
	}))
	if err != nil {
		return nil, errors.Wrapf(err, "getting or creating user '%s'", identity.displayName)
	}

	return usr, nil
}

// oidcIdentity identifies the user for a verified JWT.
type oidcIdentity struct {
	// oktaID is the user's Okta user ID, if the token has one.
	oktaID string
	// id is the user's ID, if it is known.
	id          string
	displayName string
	email       string
}

// identifyOIDCUser determines what identifies the user in a verified JWT. CorpSecure is migrating
// the subject from the user's username to their Okta user ID:
//   - Before migrating, the subject is the username.
//   - While migrating, the subject is the username and the subid claim is the Okta user ID.
//   - After migrating, the subject is the Okta user ID, and the username is derived from the email
//     claim if possible.
//
// Some tokens send the user's email address as the subject; for those tokens, the user is
// identified only by their email address.
func identifyOIDCUser(config *OIDCConfig, claims oidcClaims) oidcIdentity {
	identity := oidcIdentity{
		oktaID: claims.SubID,
		id:     claims.Subject,
		email:  claims.Email,
	}
	if oktaUserIDRegexp.MatchString(claims.Subject) {
		if identity.oktaID == "" {
			identity.oktaID = claims.Subject
		}
		identity.id = usernameFromEmail(config, claims.Email)
	} else if strings.Contains(claims.Subject, "@") {
		identity.email = claims.Subject
		identity.id = ""
		if identity.oktaID != "" {
			identity.id = usernameFromEmail(config, claims.Subject)
		}
	}

	identity.displayName = identity.id
	if identity.id != "" && config.DisplayNameFromID != nil {
		identity.displayName = config.DisplayNameFromID(identity.id)
	}
	return identity
}

func usernameFromEmail(config *OIDCConfig, email string) string {
	if config.UsernameFromEmail == nil || email == "" {
		return ""
	}
	return config.UsernameFromEmail(email)
}
