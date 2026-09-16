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

export function authorizationServerMetadata(cfg: AuthConfig): Record<string, any> {
  const doc: Record<string, any> = {
    issuer: cfg.issuer,
    authorization_endpoint: `${cfg.issuer}/oauth/authorize`,
    token_endpoint: `${cfg.issuer}/oauth/token`,
    registration_endpoint: `${cfg.issuer}/oauth/register`,
    revocation_endpoint: `${cfg.issuer}/oauth/revoke`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none'],
    revocation_endpoint_auth_methods_supported: ['none'],
    scopes_supported: scopeNames(cfg),
    // RFC 9207: we echo `iss` on the redirect so a client can tell which AS
    // answered, which is the mix-up defence for a client talking to several.
    authorization_response_iss_parameter_supported: true,
    client_id_metadata_document_supported: true,
  }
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
