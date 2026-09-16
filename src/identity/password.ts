/**
 * Password hashing. argon2id at the library defaults, which are the
 * OWASP-recommended parameters for @node-rs/argon2.
 */
import { Algorithm, hash, verify } from '@node-rs/argon2'

export async function hashPassword(password: string): Promise<string> {
  return hash(password, { algorithm: Algorithm.Argon2id })
}

export async function verifyPassword(storedHash: string, password: string): Promise<boolean> {
  try {
    return await verify(storedHash, password)
  }
  catch {
    // Malformed hash in the row — treat as a failed login, not a 500.
    return false
  }
}
