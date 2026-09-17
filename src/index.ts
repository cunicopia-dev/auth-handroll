/**
 * handroll — a hand-rolled OAuth 2.1 authorization server and identity layer
 * for a single-user app.
 *
 * Three seams and nothing else crosses the boundary:
 *
 *   Store    every row the auth system reads or writes. `auth-handroll/postgres`
 *            ships one implementation; nothing in the core imports a driver.
 *   config   one plain object, injected once through `createAuth()`.
 *   gates    `requireBearer(event, { scopes })` and `requireSession(event)`.
 *
 * The page renderers live in `auth-handroll/ui`, the h3 handlers in `auth-handroll/h3`,
 * and the end-to-end acceptance test in `auth-handroll/conformance`.
 */

export { createAuth } from './core.js'
export type { Auth, CreateAuthOptions } from './core.js'

export {
  AuthConfigError,
  DEFAULT_COOKIES,
  DEFAULT_CONFIG_HINT,
  DEFAULT_LIFETIMES,
  DEFAULT_LOCKOUT,
  DEFAULT_REDIRECT_ORIGINS,
  DEFAULT_SCOPES,
  OIDC_SCOPE,
  OIDC_SCOPES,
  allScopes,
  buildGoogleConfig,
  parseAllowedEmails,
  parseOrigins,
  resolveConfig,
  scopeDescription,
  scopeDescriptions,
  scopeNames,
} from './config.js'
export type {
  AuthConfig,
  AuthConfigOptions,
  ConfigHint,
  CookieNames,
  GoogleConfig,
  GoogleOptions,
  Lifetimes,
  Lockout,
  ScopeDef,
} from './config.js'

export type { AuthRuntime } from './runtime.js'

export type {
  AuthEvent,
  AuthUser,
  ClientKind,
  ClientRecord,
  CodeRecord,
  FederatedIdentity,
  NewToken,
  SessionRecord,
  SigningKeyRecord,
  Store,
  TokenRecord,
  TotpRecord,
} from './store/index.js'

// ── pure helpers ──────────────────────────────────────────────────────

export {
  ACCESS_PREFIX,
  CODE_PREFIX,
  REFRESH_PREFIX,
  SESSION_PREFIX,
  familyIdForCode,
  hashToken,
  mintSecret,
  safeEqual,
  verifyPkceS256,
} from './tokens.js'

export {
  clientIp,
  cors,
  handledPreflight,
  html,
  isHttps,
  noStore,
  readFormOrJson,
  safeReturnTo,
  trustsProxy,
  userAgent,
} from './http.js'

export {
  SALT,
  decryptSecret,
  deriveKey,
  encryptSecret,
  openJson,
  sealJson,
  signCsrf,
} from './identity/crypto.js'

export { hashPassword, verifyPassword } from './identity/password.js'

export {
  DEFAULT_TOTP_ISSUER,
  TOTP_DIGITS,
  TOTP_PERIOD,
  TOTP_WINDOW,
  makeTotp,
  newTotpSecret,
  stepFor,
  verifyTotpCode,
} from './identity/totp.js'

export {
  checkLoginCsrf,
  checkSessionCsrf,
  createUserSession,
  destroySession,
  issueLoginCsrf,
  readSession,
  sessionCsrf,
} from './identity/sessions.js'
export type { ActiveSession } from './identity/sessions.js'

export { attemptLogin } from './identity/login.js'
export type { LoginInput, LoginResult } from './identity/login.js'

export {
  CLOCK_SKEW_MS,
  FLOW_TTL_MS,
  GOOGLE_FLOW_COOKIE,
  GOOGLE_SCOPE,
  START_RATE_LIMIT,
  authorizeUrl,
  emailAllowed,
  exchangeCode,
  fetchDiscovery,
  fetchJwks,
  googleEndpoints,
  googleProviders,
  googleRedirectUri,
  linkTarget,
  newFlowState,
  openFlow,
  pkceChallenge,
  resetGoogleCache,
  sealFlow,
  verifyIdToken,
} from './identity/google.js'
export type { FlowState, GoogleClaims, GoogleEndpoints, Jwks, VerifyResult } from './identity/google.js'

export {
  CIMD_MAX_BYTES,
  CIMD_TIMEOUT_MS,
  CIMD_TTL_MS,
  cimdUrlAcceptable,
  fetchClientMetadata,
  looksLikeCimd,
  validateClientMetadata,
} from './oauth/cimd.js'
export type { CimdResult, ClientMetadata } from './oauth/cimd.js'

export {
  allowedClientHosts,
  isLoopbackHost,
  parseOriginRule,
  parseOriginRules,
  redirectUriAllowed,
} from './oauth/redirects.js'

export { formatScope, parseScope, scopesCover } from './oauth/scopes.js'
export type { ScopeParse } from './oauth/scopes.js'

export {
  CLAIMS_SUPPORTED,
  authorizationServerMetadata,
  openidProviderMetadata,
  protectedResourceMetadata,
} from './oauth/metadata.js'

// ── OpenID Connect ────────────────────────────────────────────────────

export {
  AUTH_METHOD_BASIC,
  AUTH_METHOD_NONE,
  AUTH_METHOD_POST,
  CLIENT_AUTH_METHODS,
  CONFIDENTIAL_METHODS,
  checkClientAuth,
  hashClientSecret,
  isConfidentialMethod,
  mintClientSecret,
  parseBasicAuth,
  readClientAuth,
} from './oauth/clientauth.js'
export type { AuthenticatableClient, ClientAuthAttempt, ClientAuthResult } from './oauth/clientauth.js'

export {
  PROMPT_VALUES,
  evaluatePrompt,
  maxAgeExceeded,
  parseMaxAge,
  parsePrompt,
  returnToWithoutForcedLogin,
} from './oauth/prompt.js'
export type { PromptAction, PromptParse, PromptSituation, PromptValue } from './oauth/prompt.js'

export {
  ID_TOKEN_TTL_MS,
  atHash,
  buildIdTokenClaims,
  buildProfileClaims,
  unixTime,
} from './oidc/claims.js'
export type { IdTokenInput, ProfileClaims } from './oidc/claims.js'

export {
  KEY_SEAL_PURPOSE,
  RETIRED_PUBLISH_MS,
  SIGNING_ALG,
  currentSigningKey,
  generateSigningKey,
  jwksDocument,
  kidFor,
  publicJwkOf,
  publishable,
  resetKeyCache,
  rotateSigningKey,
} from './oidc/keys.js'
export type { GeneratedKey } from './oidc/keys.js'

export { issueIdToken, profileFor, signIdToken, verifyOurIdToken } from './oidc/idtoken.js'
export type { IdTokenCheck, IssueIdTokenOptions } from './oidc/idtoken.js'

export {
  parsePostLogoutRedirectUris,
  postLogoutRedirect,
  postLogoutUriAllowed,
} from './oidc/logout.js'
export type { PostLogoutParse } from './oidc/logout.js'

export { userInfoFor } from './oidc/userinfo.js'
export type { UserInfoResult } from './oidc/userinfo.js'

export { mintDcrClientId, redirectUriMatches, resolveClient } from './oauth/clients.js'
export type { ResolveResult, ResolvedClient } from './oauth/clients.js'

export { REGISTRATIONS_PER_HOUR, handleRegister } from './oauth/register.js'
export type { RegisterResult } from './oauth/register.js'

export {
  authorizeFields,
  errorRedirect,
  hasConsent,
  issueCode,
  readAuthorizeParams,
  validateAuthorize,
} from './oauth/authorize.js'
export type { AuthorizeParams, ValidatedAuthorize } from './oauth/authorize.js'

export { handleRevoke, handleTokenRequest } from './oauth/token.js'
export type { RevokeResult, TokenFailure, TokenResult, TokenSuccess } from './oauth/token.js'

export { getSession, requireBearer, requireSession } from './resource/index.js'
export type { AuthContext, RequireBearerOptions } from './resource/index.js'

export { DEFAULT_SCOPE_COPY, createUi, defaultUi, escapeHtml } from './ui/index.js'
export type {
  ConsentPageOptions,
  LoginPageOptions,
  LoginProvider,
  SignedOutPageOptions,
  Ui,
  UiPalette,
  UiTheme,
} from './ui/index.js'

export { createHandlers } from './h3/index.js'
export type { AuthHandlers } from './h3/index.js'

export { createServer, resourcePathOf, routeTable } from './server.js'
export type { HandrollServer, RouteEntry, ServerOptions } from './server.js'
