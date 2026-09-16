/**
 * What every handler needs and nothing more: the resolved config, the store,
 * and the page renderer. `createAuth()` builds one of these and threads it
 * through explicitly, which is what replaced the module-level singletons the
 * original C4 code used.
 */
import type { AuthConfig } from './config.js'
import type { Store } from './store/index.js'
import type { Ui } from './ui/index.js'

export interface AuthRuntime {
  config: AuthConfig
  store: Store
  ui: Ui
}
