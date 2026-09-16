/**
 * handroll — a hand-rolled OAuth 2.1 authorization server and identity layer
 * for a single-user app.
 *
 * Three seams and nothing else crosses the boundary:
 *
 *   Store    every row the auth system reads or writes. `handroll/postgres`
 *            ships one implementation; nothing in the core imports a driver.
 *   config   one plain object, injected once through `createAuth()`.
 *   gates    `requireBearer(event, { scopes })` and `requireSession(event)`.
 *
 * The page renderers live in `handroll/ui`, the h3 handlers in `handroll/h3`,
 * and the end-to-end acceptance test in `handroll/conformance`.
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

export { authorizationServerMetadata, protectedResourceMetadata } from './oauth/metadata.js'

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
export type { TokenResult, TokenSuccess } from './oauth/token.js'

export { getSession, requireBearer, requireSession } from './resource/index.js'
export type { AuthContext, RequireBearerOptions } from './resource/index.js'

export { createUi, defaultUi, escapeHtml } from './ui/index.js'
export type {
  ConsentPageOptions,
  LoginPageOptions,
  LoginProvider,
  Ui,
  UiPalette,
  UiTheme,
} from './ui/index.js'

export { createHandlers } from './h3/index.js'
export type { AuthHandlers } from './h3/index.js'
