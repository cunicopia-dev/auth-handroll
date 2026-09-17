/**
 * Discovery documents.
 *
 * RFC 8414 for the authorization server, RFC 9728 for the protected resource.
 * MCP clients read the resource document first (they get pointed at it by a
 * 401), follow authorization_servers to the AS document, and take every
 * endpoint from there — so these two objects are the entire integration
 * contract. Nothing else tells ChatGPT where /oauth/token lives.
 */
import { scopeNames } from '../config.js'
import type { AuthConfig } from '../config.js'
import { CLIENT_AUTH_METHODS } from './clientauth.js'

/** Every claim any id_token or UserInfo response from here can carry. */
export const CLAIMS_SUPPORTED = [
  'sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'at_hash', 'sid',
  'email', 'email_verified', 'name', 'preferred_username', 'updated_at',
]

/** The endpoints both discovery documents have to agree about. */
function endpoints(cfg: AuthConfig): Record<string, string> {
  return {
    authorization_endpoint: `${cfg.issuer}/oauth/authorize`,
    token_endpoint: `${cfg.issuer}/oauth/token`,
    userinfo_endpoint: `${cfg.issuer}/oauth/userinfo`,
    jwks_uri: `${cfg.issuer}/oauth/jwks.json`,
    registration_endpoint: `${cfg.issuer}/oauth/register`,
    revocation_endpoint: `${cfg.issuer}/oauth/revoke`,
    end_session_endpoint: `${cfg.issuer}/oauth/end_session`,
  }
}

export function authorizationServerMetadata(cfg: AuthConfig): Record<string, any> {
  const doc: Record<string, any> = {
    issuer: cfg.issuer,
    ...endpoints(cfg),
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    // Public by default, confidential on request. The OIDC document below says
    // exactly the same thing: two discovery documents that disagree is a class
    // of bug nobody finds until a client picks the wrong one.
    token_endpoint_auth_methods_supported: [...CLIENT_AUTH_METHODS],
    revocation_endpoint_auth_methods_supported: [...CLIENT_AUTH_METHODS],
    scopes_supported: scopeNames(cfg),
    // RFC 9207: we echo `iss` on the redirect so a client can tell which AS
    // answered, which is the mix-up defence for a client talking to several.
    authorization_response_iss_parameter_supported: true,
    client_id_metadata_document_supported: true,
  }
  if (cfg.serviceDocumentation) doc.service_documentation = cfg.serviceDocumentation
  return doc
}

/**
 * OpenID Provider Metadata (OIDC Discovery 1.0 §3), served at
 * /.well-known/openid-configuration.
 *
 * It is the RFC 8414 document plus the things an OIDC relying party refuses to
 * proceed without: where the keys are, what the id_token is signed with, what
 * subject type it gets, and which claims it may see. Everything it says about
 * an endpoint it shares with the OAuth document above, by construction.
 *
 * The two `_supported: false` lines are load-bearing, not filler: an RP that
 * knows we do not take `request` or `claims` parameters will not try, and a
 * library that tries anyway gets a refusal it can explain.
 */
export function openidProviderMetadata(cfg: AuthConfig): Record<string, any> {
  const doc: Record<string, any> = {
    issuer: cfg.issuer,
    ...endpoints(cfg),
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['ES256'],
    scopes_supported: scopeNames(cfg),
    claims_supported: [...CLAIMS_SUPPORTED],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: [...CLIENT_AUTH_METHODS],
    authorization_response_iss_parameter_supported: true,
    client_id_metadata_document_supported: true,
    claims_parameter_supported: false,
    request_parameter_supported: false,
    request_uri_parameter_supported: false,
    prompt_values_supported: ['none', 'login', 'consent'],
  }
  if (cfg.policyUri) doc.op_policy_uri = cfg.policyUri
  if (cfg.tosUri) doc.op_tos_uri = cfg.tosUri
  if (cfg.serviceDocumentation) doc.service_documentation = cfg.serviceDocumentation
  return doc
}

export function protectedResourceMetadata(cfg: AuthConfig): Record<string, any> {
  const doc: Record<string, any> = {
    resource: cfg.resource,
    authorization_servers: [cfg.issuer],
    scopes_supported: scopeNames(cfg),
    bearer_methods_supported: ['header'],
  }
  if (cfg.resourceName) doc.resource_name = cfg.resourceName
  if (cfg.policyUri) doc.resource_policy_uri = cfg.policyUri
  if (cfg.tosUri) doc.resource_tos_uri = cfg.tosUri
  return doc
}
