/**
 * The four pages the authorization server renders: login, consent, a terminal
 * error page for the cases where redirecting would mean handing an
 * attacker-supplied URL the outcome, and the "signed out" page an RP-initiated
 * logout lands on when it has nowhere registered to send the browser.
 *
 * Server-rendered strings, inline CSS, no framework and no network fonts.
 * They have to work in whatever embedded webview ChatGPT or Claude opens, and
 * a login page is the last place to want a client-side framework. The only
 * JavaScript is two progressive touches (reveal the password, tidy the TOTP
 * field); every page works with scripting off. Every interpolated value goes
 * through escapeHtml().
 *
 * The look is a split with an editorial band on the left and a narrow form
 * column on the right, hairlines instead of shadows, flat 4px radii, and small
 * uppercase field labels. Below 900px the band drops and the form column
 * becomes the whole page. Everything nameable — the mark, the product line,
 * the band copy, the palette, the scope sentences, the footer links — comes
 * from the theme passed to createUi().
 */

export function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

export interface UiPalette {
  bg: string
  raised: string
  surface: string
  inset: string
  line: string
  line2: string
  text: string
  textStrong: string
  muted: string
  label: string
  accent: string
  accentHover: string
  accentInk: string
  accentRing: string
  red: string
  redBg: string
  redLine: string
  /** The soft pool of colour behind the editorial band. A full CSS gradient. */
  bandGlow: string
  sans: string
  mono: string
}

export const DEFAULT_PALETTE: UiPalette = {
  bg: '#0E0E11',
  raised: '#151518',
  surface: '#1C1C20',
  inset: '#08080B',
  line: '#1F1F24',
  line2: '#2C2C32',
  text: '#DCDCE0',
  textStrong: '#F2F2F5',
  muted: '#8A8A94',
  label: '#9A9AA4',
  accent: '#4ECDC4',
  accentHover: '#63D7CF',
  accentInk: '#07211F',
  accentRing: 'rgba(78, 205, 196, .22)',
  red: '#F2716E',
  redBg: 'rgba(239, 83, 80, .10)',
  redLine: 'rgba(239, 83, 80, .34)',
  bandGlow: 'radial-gradient(circle, rgba(78,205,196,.16) 0%, rgba(78,205,196,.05) 45%, transparent 68%)',
  sans: '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, system-ui, sans-serif',
  mono: 'ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, "Liberation Mono", monospace',
}

/** The editorial band: small kicker, display line, one sentence. */
export interface Band {
  kicker: string
  /** Decorative brand copy, so it is not a heading. */
  title: string
  lede: string
}

export interface UiTheme {
  /** Goes in the square mark. Two or three characters read best. */
  brand: string
  /** Small uppercase line next to the mark, e.g. "Control Center". */
  product: string
  /** The band's footer line, e.g. the company or house name. */
  tagline: string
  palette?: Partial<UiPalette>
  links?: { privacy?: string, terms?: string }
  /** Scope name → the sentence a human is being asked to agree to. */
  scopeCopy?: Record<string, string>
  /** Band copy per page. Anything omitted falls back to a generic line. */
  copy?: {
    signIn?: Partial<Band>
    authorize?: Partial<Band>
    error?: Partial<Band>
    signedOut?: Partial<Band>
  }
}

export interface LoginProvider {
  /** Stable id, e.g. 'google'. Used for styling hooks. */
  id: string
  /** Button label, e.g. 'Google'. Rendered as "Continue with Google". */
  name: string
  /** Where the button links. The route starts the provider's OAuth flow and must preserve return_to. */
  href: string
}

export interface LoginPageOptions {
  /** Where the form posts. Always /oauth/login. */
  action?: string
  returnTo?: string
  csrf: string
  error?: string
  /** Prefills the username field. From a re-render, or from OIDC `login_hint`. */
  username?: string
  /** Shown when the login is standing in front of an authorize request. */
  clientName?: string
  /** Federated sign-in buttons ("Continue with Google"), rendered above the password form. */
  providers?: LoginProvider[]
}

export interface ConsentPageOptions {
  clientName: string
  clientId: string
  scopes: string[]
  username: string
  csrf: string
  /** Every authorize parameter, echoed back so the POST can re-validate. */
  fields: Record<string, string | null | undefined>
  /** Machine-facing scope descriptions, used when the theme has no sentence for a scope. */
  scopeFallback?: Record<string, string>
}

export interface SignedOutPageOptions {
  /** The client that asked for the logout, when one identified itself. */
  clientName?: string
  /** Where the human can sign back in. Default /oauth/login. */
  signInHref?: string
}

export interface ConfirmSignOutPageOptions {
  clientName?: string
  /** Echoed as hidden fields into the confirming POST. Values are escaped. */
  fields: Record<string, string>
  /** Where the form posts. Default /oauth/end_session. */
  action?: string
}

export interface Ui {
  /** RP-initiated logout that arrived as a plain GET with no verified id_token_hint: ask first. */
  confirmSignOutPage(opts: ConfirmSignOutPageOptions): string
  loginPage(opts: LoginPageOptions): string
  consentPage(opts: ConsentPageOptions): string
  errorPage(title: string, message: string, detail?: string): string
  /** End of an RP-initiated logout with no registered place to send the browser. */
  signedOutPage(opts?: SignedOutPageOptions): string
  theme: ResolvedTheme
}

export interface ResolvedTheme {
  brand: string
  product: string
  tagline: string
  palette: UiPalette
  links: { privacy: string, terms: string }
  scopeCopy: Record<string, string>
  copy: { signIn: Band, authorize: Band, error: Band, signedOut: Band }
}

/**
 * The sentences a human reads for the three OIDC scopes. They are here rather
 * than only on the scope definitions so that every app gets plain English for
 * `openid` without having to write it — "openid" on a consent screen means
 * nothing to the person being asked. A theme's `scopeCopy` still wins.
 */
export const DEFAULT_SCOPE_COPY: Record<string, string> = {
  openid: 'Confirm who you are (a stable user id)',
  email: 'See your email address',
  profile: 'See your name and username',
}

const EYE = '<svg class="i-eye" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.4 12S6.2 5.8 12 5.8 21.6 12 21.6 12 17.8 18.2 12 18.2 2.4 12 2.4 12Z"/><circle cx="12" cy="12" r="3.1"/></svg>'
const EYE_OFF = '<svg class="i-eye-off" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2.4 12S6.2 5.8 12 5.8c1.5 0 2.9.4 4.1 1M21.6 12s-1.4 2.3-3.8 4M4 4l16 16"/><path d="M9.9 9.9a3.1 3.1 0 0 0 4.3 4.3"/></svg>'
const TICK = '<svg class="tick" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="10" cy="10" r="8"/><path d="m6.6 10.2 2.3 2.3 4.5-4.8"/></svg>'

/** Google's own mark, drawn inline — no network request, no local asset. */
const GOOGLE_G = '<svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#FFC107" d="M43.6 20.1H42V20H24v8h11.3C33.7 32.7 29.3 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.2 7.9 3l5.7-5.7C34 6.1 29.3 4 24 4 13 4 4 13 4 24s9 20 20 20 20-9 20-20c0-1.3-.1-2.6-.4-3.9z"/><path fill="#FF3D00" d="m6.3 14.7 6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.8 1.2 7.9 3l5.7-5.7C34 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/><path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2A11.9 11.9 0 0 1 24 36c-5.2 0-9.6-3.3-11.3-7.9l-6.5 5C9.5 39.6 16.2 44 24 44z"/><path fill="#1976D2" d="M43.6 20.1H42V20H24v8h11.3c-.8 2.2-2.2 4.1-4.1 5.6l6.2 5.2C37 39.2 44 34 44 24c0-1.3-.1-2.6-.4-3.9z"/></svg>'

function css(p: UiPalette): string {
  return `
  :root {
    color-scheme: dark;
    --bg: ${p.bg};
    --raised: ${p.raised};
    --surface: ${p.surface};
    --inset: ${p.inset};
    --line: ${p.line};
    --line-2: ${p.line2};
    --text: ${p.text};
    --muted: ${p.muted};
    --label: ${p.label};
    --accent: ${p.accent};
    --accent-ink: ${p.accentInk};
    --accent-ring: ${p.accentRing};
    --red: ${p.red};
    --red-bg: ${p.redBg};
    --red-line: ${p.redLine};
    --sans: ${p.sans};
    --mono: ${p.mono};
  }
  *, *::before, *::after { box-sizing: border-box; }
  html { -webkit-text-size-adjust: 100%; text-size-adjust: 100%; }
  body {
    margin: 0; background: var(--bg); color: var(--text);
    font: 15px/1.55 var(--sans);
    -webkit-font-smoothing: antialiased; -moz-osx-font-smoothing: grayscale;
  }
  a { color: inherit; }
  button:focus-visible, a:focus-visible, summary:focus-visible {
    outline: 2px solid var(--accent); outline-offset: 2px; border-radius: 3px;
  }

  /* ---- shell -------------------------------------------------------- */
  .shell { display: flex; min-height: 100vh; min-height: 100dvh; }
  .band {
    display: none; width: 52%; max-width: 720px; position: relative; overflow: hidden;
    background: var(--raised); border-right: 1px solid var(--line);
    padding: 48px calc(48px + env(safe-area-inset-left, 0px)) 40px 48px;
    flex-direction: column; justify-content: space-between;
  }
  /* Ambient texture, held well back: a control-room grid with one warm
     pool of accent behind it. Cheap, no images, no motion. */
  .band::before {
    content: ""; position: absolute; inset: -1px;
    background-image:
      linear-gradient(rgba(255,255,255,.030) 1px, transparent 1px),
      linear-gradient(90deg, rgba(255,255,255,.030) 1px, transparent 1px);
    background-size: 46px 46px;
    -webkit-mask-image: radial-gradient(150% 130% at 0% 0%, #000 0%, rgba(0,0,0,.35) 55%, transparent 100%);
    mask-image: radial-gradient(150% 130% at 0% 0%, #000 0%, rgba(0,0,0,.35) 55%, transparent 100%);
  }
  .band::after {
    content: ""; position: absolute; width: 760px; height: 760px; left: -230px; bottom: -340px;
    background: ${p.bandGlow};
    pointer-events: none;
  }
  .band > * { position: relative; z-index: 1; }
  .band-copy { max-width: 420px; }
  .kicker {
    font-size: 10px; letter-spacing: .16em; text-transform: uppercase;
    color: var(--label); font-weight: 600;
  }
  .lede-title {
    margin: 14px 0 0; font-size: clamp(30px, 3.2vw, 42px); line-height: 1.1;
    letter-spacing: -.024em; font-weight: 600; color: ${p.textStrong};
  }
  .lede { margin: 18px 0 0; color: var(--muted); font-size: 15px; max-width: 360px; }
  .band-foot {
    padding-top: 18px; border-top: 1px solid var(--line);
    font-size: 10px; letter-spacing: .16em; text-transform: uppercase; color: var(--label);
  }

  .column {
    flex: 1; display: flex; flex-direction: column; justify-content: center; align-items: center;
    padding: 40px calc(24px + env(safe-area-inset-right, 0px)) calc(28px + env(safe-area-inset-bottom, 0px)) 24px;
  }
  main { width: 100%; max-width: 396px; }

  /* ---- brand -------------------------------------------------------- */
  .brand { display: flex; align-items: center; gap: 10px; }
  .mark {
    width: 30px; height: 30px; flex: none; border-radius: 5px;
    border: 1px solid var(--line-2); background: var(--surface);
    display: flex; align-items: center; justify-content: center;
    font: 700 12px/1 var(--mono); letter-spacing: .04em; color: var(--accent);
  }
  .brand span {
    font-size: 10px; letter-spacing: .16em; text-transform: uppercase;
    color: var(--label); font-weight: 600;
  }
  .column .brand { justify-content: center; margin-bottom: 26px; }

  /* ---- header ------------------------------------------------------- */
  .head { padding-bottom: 14px; border-bottom: 1px solid var(--line); margin-bottom: 20px; }
  h1 { font-size: 23px; line-height: 1.2; letter-spacing: -.02em; font-weight: 600; margin: 0; }
  .sub { margin: 6px 0 0; font-size: 13px; color: var(--muted); }
  .sub b, .head b { color: var(--text); font-weight: 600; }

  /* ---- alert -------------------------------------------------------- */
  .alert {
    border: 1px solid var(--red-line); background: var(--red-bg); color: var(--red);
    border-radius: 4px; padding: 11px 13px; font-size: 13.5px; margin-bottom: 18px;
  }

  /* ---- providers ---------------------------------------------------- */
  .provider {
    display: flex; align-items: center; justify-content: center; gap: 10px;
    width: 100%; min-height: 46px; padding: 11px 16px; margin-bottom: 10px;
    border: 1px solid var(--line-2); border-radius: 4px; background: var(--surface);
    color: var(--text); font: 500 14px/1.2 var(--sans); text-decoration: none;
  }
  .provider:hover { border-color: #3C3C44; background: #232329; }
  .provider svg, .provider .glyph { width: 18px; height: 18px; flex: none; }
  .provider .glyph {
    border-radius: 50%; background: var(--line-2); color: var(--text);
    display: flex; align-items: center; justify-content: center; font: 700 10px/1 var(--sans);
  }
  .divider { display: flex; align-items: center; gap: 12px; margin: 18px 0; }
  .divider::before, .divider::after { content: ""; height: 1px; flex: 1; background: var(--line); }
  .divider span {
    font-size: 10px; letter-spacing: .16em; text-transform: uppercase; color: var(--label);
  }

  /* ---- form --------------------------------------------------------- */
  .field { margin-bottom: 14px; }
  label {
    display: block; font-size: 10px; letter-spacing: .13em; text-transform: uppercase;
    color: var(--label); font-weight: 600; margin-bottom: 6px;
  }
  .control { position: relative; }
  input[type=text], input[type=password] {
    width: 100%; min-height: 46px; padding: 12px 14px; border-radius: 4px;
    border: 1px solid var(--line-2); background: var(--inset); color: var(--text);
    /* 16px so iOS does not zoom the page on focus. */
    font: 16px/1.3 var(--sans); -webkit-appearance: none; appearance: none;
  }
  input::placeholder { color: #55555E; }
  input:focus { outline: none; border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-ring); }
  input:-webkit-autofill { -webkit-text-fill-color: var(--text); -webkit-box-shadow: 0 0 0 40px #101015 inset; }
  .control input { padding-right: 46px; }
  .reveal {
    position: absolute; top: 50%; right: 4px; transform: translateY(-50%);
    width: 38px; height: 38px; display: flex; align-items: center; justify-content: center;
    background: none; border: 0; padding: 0; color: var(--muted); cursor: pointer;
  }
  /* The button ships hidden and JavaScript un-hides it; without this the
     class's display:flex would beat the UA rule for [hidden] and a no-script
     page would show a dead button. */
  .reveal[hidden] { display: none; }
  .reveal:hover { color: var(--text); }
  .reveal svg { width: 19px; height: 19px; }
  .reveal[aria-pressed=true] .i-eye, .reveal .i-eye-off { display: none; }
  .reveal[aria-pressed=true] .i-eye-off { display: block; }
  .code {
    font: 500 21px/1.3 var(--mono) !important; text-align: center;
    letter-spacing: .5em; text-indent: .5em; padding-left: 14px; padding-right: 14px !important;
  }
  .hint { margin: 6px 0 0; font-size: 12px; color: var(--muted); }

  .row { display: flex; gap: 10px; margin-top: 20px; }
  .act {
    flex: 1; min-height: 46px; padding: 12px 16px; border-radius: 4px; cursor: pointer;
    border: 1px solid var(--line-2); background: var(--surface); color: var(--text);
    font: 500 15px/1.2 var(--sans);
    display: flex; align-items: center; justify-content: center; text-decoration: none;
  }
  .act:hover { border-color: #3C3C44; background: #232329; }
  .primary {
    background: var(--accent); border-color: var(--accent); color: var(--accent-ink); font-weight: 600;
  }
  .primary:hover { background: ${p.accentHover}; border-color: ${p.accentHover}; }

  /* ---- consent ------------------------------------------------------ */
  .scopes { list-style: none; padding: 0; margin: 4px 0 0; }
  .scopes li {
    display: flex; gap: 11px; padding: 13px 14px; margin-bottom: 8px;
    border: 1px solid var(--line); border-radius: 4px; background: var(--raised);
  }
  .scopes .tick { flex: none; width: 16px; height: 16px; margin-top: 2px; color: var(--accent); }
  .scopes .what { font-size: 14px; color: var(--text); }
  .scopes code {
    display: block; margin-top: 4px; font: 11px/1.4 var(--mono);
    letter-spacing: .04em; color: var(--muted);
  }
  .meta {
    margin-top: 18px; padding-top: 14px; border-top: 1px solid var(--line);
    font: 11px/1.6 var(--mono); color: var(--muted); word-break: break-all;
  }
  .meta b {
    display: block; font: 600 10px/1.6 var(--sans); letter-spacing: .13em;
    text-transform: uppercase; color: var(--label);
  }

  /* ---- footer ------------------------------------------------------- */
  .foot {
    display: flex; align-items: center; justify-content: center; gap: 12px;
    margin-top: 26px; font-size: 12px; color: var(--muted);
  }
  .foot a { color: var(--muted); text-decoration: none; }
  .foot a:hover { color: var(--text); text-decoration: underline; text-underline-offset: 2px; }
  .foot i { width: 1px; height: 10px; background: var(--line-2); display: block; }

  @media (min-width: 900px) {
    .band { display: flex; }
    .column { padding: 48px; align-items: center; }
    .column .brand { display: none; }
    main { max-width: 400px; }
  }
  @media (prefers-reduced-motion: no-preference) {
    .provider, .act, .foot a, .reveal { transition: background-color .15s, border-color .15s, color .15s; }
  }
`
}

function resolveTheme(theme: UiTheme): ResolvedTheme {
  const brand = theme.brand || 'App'
  const product = theme.product || 'Console'
  return {
    brand,
    product,
    tagline: theme.tagline ?? '',
    palette: { ...DEFAULT_PALETTE, ...(theme.palette ?? {}) },
    links: { privacy: theme.links?.privacy ?? '', terms: theme.links?.terms ?? '' },
    scopeCopy: { ...DEFAULT_SCOPE_COPY, ...(theme.scopeCopy ?? {}) },
    copy: {
      signIn: {
        kicker: 'Sign in',
        title: 'Welcome back.',
        lede: `Sign in to ${product}.`,
        ...(theme.copy?.signIn ?? {}),
      },
      authorize: {
        kicker: 'Authorize',
        title: 'Check before you allow.',
        lede: 'These permissions apply until you revoke them. Deny is always safe — nothing is granted.',
        ...(theme.copy?.authorize ?? {}),
      },
      error: {
        kicker: 'Authorization',
        title: 'That request stopped here.',
        lede: 'Nothing was authorized and nothing was sent back to the app. Close this window and start again.',
        ...(theme.copy?.error ?? {}),
      },
      signedOut: {
        kicker: 'Signed out',
        title: 'That session is over.',
        lede: 'The session was ended here as well as in the app that asked. Sign in again whenever you need to.',
        ...(theme.copy?.signedOut ?? {}),
      },
    },
  }
}

function providerGlyph(p: LoginProvider): string {
  if (p.id === 'google') return GOOGLE_G
  const initial = escapeHtml((p.name || p.id).trim().charAt(0).toUpperCase())
  return `<span class="glyph" aria-hidden="true">${initial}</span>`
}

/**
 * Build the page renderers for one theme. Call it once at start-up and hand
 * the result to createAuth({ ui }).
 */
export function createUi(theme: UiTheme): Ui {
  const t = resolveTheme(theme)
  const STYLE = css(t.palette)

  const brandMark = () =>
    `<div class="brand"><div class="mark" aria-hidden="true">${escapeHtml(t.brand)}</div><span>${escapeHtml(t.product)}</span></div>`

  const footer = () => {
    const bits: string[] = []
    if (t.links.privacy) bits.push(`<a href="${escapeHtml(t.links.privacy)}" target="_blank" rel="noopener noreferrer">Privacy</a>`)
    if (t.links.terms) bits.push(`<a href="${escapeHtml(t.links.terms)}" target="_blank" rel="noopener noreferrer">Terms</a>`)
    if (!bits.length) return ''
    return `<div class="foot">
      ${bits.join('\n      <i aria-hidden="true"></i>\n      ')}
    </div>`
  }

  const page = (title: string, band: Band, body: string): string => `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="dark">
<meta name="robots" content="noindex, nofollow">
<title>${escapeHtml(title)}</title>
<style>${STYLE}</style>
</head><body>
<div class="shell">
  <aside class="band">
    ${brandMark()}
    <div class="band-copy">
      <div class="kicker">${escapeHtml(band.kicker)}</div>
      <p class="lede-title">${escapeHtml(band.title)}</p>
      <p class="lede">${escapeHtml(band.lede)}</p>
    </div>
    <div class="band-foot">${escapeHtml(t.tagline)}</div>
  </aside>
  <div class="column">
    ${brandMark()}
    <main>${body}
    ${footer()}</main>
  </div>
</div>
</body></html>`

  function loginPage(opts: LoginPageOptions): string {
    const action = opts.action ?? '/oauth/login'
    const providers = opts.providers ?? []
    const sub = opts.clientName
      ? `Continue to <b>${escapeHtml(opts.clientName)}</b>.`
      : 'Password and authenticator code.'
    const providerBlock = providers.length
      ? providers.map(p => `<a class="provider provider-${escapeHtml(p.id)}" href="${escapeHtml(p.href)}">${providerGlyph(p)}<span>Continue with ${escapeHtml(p.name)}</span></a>`).join('\n    ')
        + '\n    <div class="divider"><span>or</span></div>'
      : ''

    return page(`Sign in — ${t.brand}`, t.copy.signIn, `
    <div class="head">
      <h1>Sign in</h1>
      <p class="sub">${sub}</p>
    </div>
    ${opts.error ? `<div class="alert" role="alert">${escapeHtml(opts.error)}</div>` : ''}
    ${providerBlock}
    <form method="post" action="${escapeHtml(action)}" autocomplete="on">
      <input type="hidden" name="csrf" value="${escapeHtml(opts.csrf)}">
      ${opts.returnTo ? `<input type="hidden" name="return_to" value="${escapeHtml(opts.returnTo)}">` : ''}
      <div class="field">
        <label for="username">Username</label>
        <input id="username" name="username" type="text" autocapitalize="none" autocorrect="off"
               spellcheck="false" autocomplete="username" value="${escapeHtml(opts.username ?? '')}" required>
      </div>
      <div class="field">
        <label for="password">Password</label>
        <div class="control">
          <input id="password" name="password" type="password" autocomplete="current-password" required>
          <button type="button" id="reveal" class="reveal" hidden aria-pressed="false" aria-label="Show password"
                  aria-controls="password">${EYE}${EYE_OFF}</button>
        </div>
      </div>
      <div class="field">
        <label for="code">Authenticator code</label>
        <input id="code" name="code" class="code" type="text" inputmode="numeric" pattern="[0-9]*"
               autocomplete="one-time-code" maxlength="6" spellcheck="false" required
               aria-describedby="code-hint">
        <p class="hint" id="code-hint">Six digits from your authenticator app.</p>
      </div>
      <div class="row"><button id="submit" class="act primary" type="submit">Sign in</button></div>
    </form>
<script>
(function () {
  var pw = document.getElementById('password')
  var eye = document.getElementById('reveal')
  if (pw && eye) {
    eye.hidden = false
    eye.addEventListener('click', function () {
      var show = pw.type === 'password'
      pw.type = show ? 'text' : 'password'
      eye.setAttribute('aria-pressed', show ? 'true' : 'false')
      eye.setAttribute('aria-label', show ? 'Hide password' : 'Show password')
      pw.focus()
    })
  }
  var code = document.getElementById('code')
  var go = document.getElementById('submit')
  if (code) {
    code.addEventListener('input', function () {
      var digits = code.value.replace(/[^0-9]/g, '').slice(0, 6)
      if (digits !== code.value) code.value = digits
      if (digits.length === 6 && go) go.focus()
    })
  }
})()
</script>`)
  }

  function consentPage(opts: ConsentPageOptions): string {
    const permissionText = (scope: string) =>
      t.scopeCopy[scope] ?? opts.scopeFallback?.[scope] ?? scope
    const scopeItems = opts.scopes.map(s => `
        <li>${TICK}<div><div class="what">${escapeHtml(permissionText(s))}</div><code>${escapeHtml(s)}</code></div></li>`).join('')
    const hidden = Object.entries(opts.fields)
      .filter(([, v]) => v !== null && v !== undefined && v !== '')
      .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`)
      .join('\n      ')

    return page(`Authorize — ${t.brand}`, t.copy.authorize, `
    <div class="head">
      <h1>Authorize ${escapeHtml(opts.clientName)}</h1>
      <p class="sub"><b>${escapeHtml(opts.clientName)}</b> is asking for access to your ${escapeHtml(t.brand)} account as
         <b>${escapeHtml(opts.username)}</b>.</p>
    </div>
    <ul class="scopes">${scopeItems}
    </ul>
    <form method="post" action="/oauth/consent">
      <input type="hidden" name="csrf" value="${escapeHtml(opts.csrf)}">
      ${hidden}
      <div class="row">
        <button class="act" type="submit" name="decision" value="deny">Deny</button>
        <button class="act primary" type="submit" name="decision" value="approve">Allow</button>
      </div>
    </form>
    <div class="meta"><b>Client ID</b>${escapeHtml(opts.clientId)}</div>`)
  }

  function errorPage(title: string, message: string, detail?: string): string {
    return page(`${title} — ${t.brand}`, t.copy.error, `
    <div class="head">
      <h1>${escapeHtml(title)}</h1>
      <p class="sub">The request was refused before anything was granted.</p>
    </div>
    <div class="alert" role="alert">${escapeHtml(message)}</div>
    ${detail ? `<div class="meta"><b>Detail</b>${escapeHtml(detail)}</div>` : ''}`)
  }

  function signedOutPage(opts: SignedOutPageOptions = {}): string {
    const href = opts.signInHref ?? '/oauth/login'
    const sub = opts.clientName
      ? `<b>${escapeHtml(opts.clientName)}</b> signed you out of ${escapeHtml(t.brand)}.`
      : `You are signed out of ${escapeHtml(t.brand)}.`
    return page(`Signed out — ${t.brand}`, t.copy.signedOut, `
    <div class="head">
      <h1>Signed out</h1>
      <p class="sub">${sub}</p>
    </div>
    <p class="hint">Your session here has been ended. Anything already issued to a
       connected app keeps working until it expires or you revoke it.</p>
    <div class="row"><a class="act primary" href="${escapeHtml(href)}">Sign in again</a></div>`)
  }

  function confirmSignOutPage(opts: ConfirmSignOutPageOptions): string {
    const action = opts.action ?? '/oauth/end_session'
    const who = opts.clientName ? `<b>${escapeHtml(opts.clientName)}</b>` : 'An app'
    const hidden = Object.entries(opts.fields)
      .filter(([, v]) => v)
      .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`)
      .join('')
    return page(`Sign out? — ${t.brand}`, t.copy.signedOut, `
    <div class="head">
      <h1>Sign out?</h1>
      <p class="sub">${who} is asking to end your ${escapeHtml(t.brand)} session.</p>
    </div>
    <p class="hint">This signs you out here. Anything already issued to a connected app keeps working until it expires or you revoke it.</p>
    <form method="post" action="${escapeHtml(action)}">
      ${hidden}
      <div class="row">
        <a class="act" href="/">Stay signed in</a>
        <button class="act primary" type="submit">Sign out</button>
      </div>
    </form>`)
  }

  return { loginPage, consentPage, errorPage, signedOutPage, confirmSignOutPage, theme: t }
}

/** What you get if you never call createUi(). */
export function defaultUi(): Ui {
  return createUi({ brand: 'HR', product: 'Console', tagline: 'handroll' })
}
