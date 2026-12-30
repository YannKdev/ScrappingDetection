// Server-side scoring logic.
// Combines JS signals (from POST body) with TLS signals (from Go proxy headers / Redis).
// evaluateGet() handles GET requests where only HTTP headers are available (no JS payload).

import type { FingerprintPayload, Signal, AnalysisResult } from './types'
import type { ChallengeStatus } from './challenge'
import type { JsState } from './redis'

// ── Helpers ───────────────────────────────────────────────────────────────────

const VIRTUAL_RENDERERS = ['swiftshader', 'llvmpipe', 'mesa', 'softpipe', 'vmware', 'virtualbox', 'd3d9']

function isVirtualRenderer(renderer: string): boolean {
  const r = renderer.toLowerCase()
  return VIRTUAL_RENDERERS.some(v => r.includes(v))
}

// GPU names that only exist on macOS or Linux
function isNonWindowsRenderer(renderer: string): boolean {
  return !renderer.startsWith('ANGLE') && /OpenGL Engine|Metal|Mesa/i.test(renderer)
}

function uaOS(ua: string): 'windows' | 'mac' | 'linux' | 'android' | 'ios' | 'unknown' {
  const u = ua.toLowerCase()
  if (u.includes('windows'))                          return 'windows'
  if (u.includes('macintosh') || u.includes('mac os')) return 'mac'
  if (u.includes('android'))                          return 'android'
  if (u.includes('iphone') || u.includes('ipad'))    return 'ios'
  if (u.includes('linux'))                            return 'linux'
  return 'unknown'
}

function platformOS(platform: string): 'windows' | 'mac' | 'linux' | 'unknown' {
  const p = platform.toLowerCase()
  if (p.startsWith('win'))                                       return 'windows'
  if (p.startsWith('mac'))                                       return 'mac'
  if (p.includes('linux') || p.includes('arm') || p.includes('pike')) return 'linux'
  return 'unknown'
}

// Returns true if the User-Agent string looks like a real browser.
function isLikelyBrowserUA(ua: string): boolean {
  const u = ua.toLowerCase()
  return u.includes('mozilla/5.0') && (
    u.includes('chrome/') || u.includes('firefox/') ||
    u.includes('safari/')  || u.includes('edg/')
  )
}

// ── HTTP header presence fingerprint ─────────────────────────────────────────
// Compares the browser-hint headers actually present (from X-Header-Profile)
// against what the declared User-Agent should send.
// Returns a penalty 0-30 and a human-readable detail string.

interface HeaderPenalty { penalty: number; details: string }

function computeHeaderProfilePenalty(
  profileHeader: string,
  ua: string,
  secChUaRaw: string,
  secChUaPlatform: string,
  secChUaMobile: string,
): HeaderPenalty {
  const profile = profileHeader.split(',').filter(Boolean)
  const u = ua.toLowerCase()

  const isChrome  = /chrome\/\d/.test(u) && !/edg\//.test(u) && !/opr\//.test(u) && !/chromium/.test(u)
  const isEdge    = /edg\/\d/.test(u)
  const isFirefox = /firefox\/\d/.test(u)
  const isSafari  = /safari\/\d/.test(u) && !isChrome && !isEdge && !/firefox/.test(u)
  const isChromium = isChrome || isEdge
  const isBrowser  = isChromium || isFirefox || isSafari

  const hasSecChUa       = profile.includes('sec-ch-ua')
  const hasSecChUaMobile = profile.includes('sec-ch-ua-mobile')
  const hasSecChUaPlatf  = profile.includes('sec-ch-ua-platform')
  const hasUIR           = profile.includes('upgrade-insecure-requests')
  const secFetch         = ['sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest']
  const missedFetch      = secFetch.filter(h => !profile.includes(h))

  let penalty = 0
  const issues: string[] = []

  if (isChromium) {
    // ── sec-ch-ua presence ──────────────────────────────────────────────────
    if (!hasSecChUa) {
      penalty += 20
      issues.push('sec-ch-ua absent (Chromium always sends it)')
    } else {
      // Version consistency: Chrome/131 → Sec-Ch-Ua should contain v="131"
      if (secChUaRaw) {
        const uaVersion = (u.match(/(?:chrome|edg)\/(\d+)/) ?? [])[1]
        if (uaVersion && !secChUaRaw.includes(`v="${uaVersion}"`)) {
          penalty += 15
          issues.push(`sec-ch-ua version ≠ UA (UA:${uaVersion})`)
        }
      }

      // ── Trio completeness ──────────────────────────────────────────────────
      // Chromium sends all 3 sec-ch-ua-* headers together, always.
      if (!hasSecChUaMobile || !hasSecChUaPlatf) {
        penalty += 10
        issues.push('sec-ch-ua-mobile/platform missing (incomplete CH trio)')
      } else {
        // ── sec-ch-ua-platform vs OS in User-Agent ─────────────────────────
        // e.g. Chrome with UA "Windows NT" should have platform="Windows",
        //      not "Linux" or "macOS".
        if (secChUaPlatform) {
          const platLower = secChUaPlatform.replace(/"/g, '').toLowerCase()
          const os = uaOS(ua)
          const coherent =
            (os === 'windows' && platLower.includes('windows')) ||
            (os === 'mac'     && platLower.includes('mac'))     ||
            (os === 'linux'   && (platLower.includes('linux') || platLower.includes('chrome'))) ||
            (os === 'android' && platLower.includes('android')) ||
            os === 'ios' || os === 'unknown'
          if (!coherent) {
            penalty += 15
            issues.push(`sec-ch-ua-platform="${platLower}" ≠ OS UA (${os})`)
          }
        }

        // ── sec-ch-ua-mobile vs device type in User-Agent ─────────────────
        // ?0 = desktop, ?1 = mobile/tablet
        if (secChUaMobile) {
          const isMobileUA  = /android|mobile|iphone|ipad/.test(u)
          const chMobileOn  = secChUaMobile.trim() === '?1'
          if (chMobileOn !== isMobileUA) {
            penalty += 10
            issues.push(`sec-ch-ua-mobile=${secChUaMobile} ≠ UA (${isMobileUA ? 'mobile' : 'desktop'})`)
          }
        }
      }
    }

    if (missedFetch.length > 0) {
      penalty += missedFetch.length * 5
      issues.push(`sec-fetch missing: ${missedFetch.join(', ')}`)
    }

  } else if (isFirefox) {
    // Firefox never sends sec-ch-ua (no Client Hints support on navigation)
    if (hasSecChUa) {
      penalty += 15
      issues.push('sec-ch-ua present (Firefox never sends it)')
    }
    if (missedFetch.length > 0) {
      penalty += missedFetch.length * 5
      issues.push(`sec-fetch missing: ${missedFetch.join(', ')}`)
    }

  } else if (isSafari) {
    // Safari does not implement Client Hints
    if (hasSecChUa) {
      penalty += 20
      issues.push('sec-ch-ua present (Safari does not send it)')
    }

  } else if (!isBrowser && ua !== '') {
    if (hasSecChUa || missedFetch.length < 3) {
      // Non-browser UA carrying browser-only headers → bot trying to blend in
      penalty += 10
      issues.push('Browser headers on non-browser UA')
    } else {
      // Non-browser UA with zero browser metadata → bare API/script client
      penalty += 10
      issues.push('No browser headers (tool/script request)')
    }
  }

  // ── upgrade-insecure-requests ─────────────────────────────────────────────
  // UIR is sent on HTML navigations (Sec-Fetch-Mode: navigate) but NOT on
  // fetch()/XHR requests (e.g. Server Actions, API calls), where Sec-Fetch-Mode
  // is "cors" or "same-origin". Penalise only when all Sec-Fetch headers are
  // also absent — that combination is a genuine bot signal (bare HTTP client
  // with no browser-level metadata at all).
  if (isBrowser && !hasUIR && missedFetch.length === secFetch.length) {
    penalty += 5
    issues.push('upgrade-insecure-requests absent (browsers send it on navigation)')
  }

  return {
    penalty: Math.min(penalty, 30),
    details: issues.length > 0 ? issues.join(' · ') : 'Consistent',
  }
}

// JA4 DB App cross-check (3 cases):
// 1. JA4 DB → script/tool, UA → browser       : bot masking as browser
// 2. JA4 DB → browser,       UA → non-browser  : browser fingerprint replayed by script
// 3. JA4 DB → specific browser (Chrome/Firefox/Safari), UA → different browser : identity spoofing
function ja4AppVsUA(ja4App: string, ua: string): boolean {
  if (!ja4App) return false
  const app = ja4App.toLowerCase()
  const u   = ua.toLowerCase()

  const appIsScript  = /python|golang|curl|wget|java|node|ruby|postman|insomnia/.test(app)
  const appIsChrome  = /\bchrome\b|\bchromium\b/.test(app) && !/firefox|safari/.test(app)
  const appIsFirefox = /\bfirefox\b/.test(app) && !/chrome|chromium/.test(app)
  // Cipher set shared by Chromium and recent Firefox: rules out any other browser
  const appIsShared  = /\bfirefox\b/.test(app) && /chrome|chromium/.test(app)
  const appIsSafari  = /\bsafari\b/.test(app) && !/chrome|chromium/.test(app)
  const appIsBrowser = appIsChrome || appIsFirefox || appIsShared || appIsSafari

  const uaIsBrowser   = ua !== '' && isLikelyBrowserUA(ua)
  // uaIsChromium: matches all Chromium-based browsers (Chrome, Edge, Brave, Opera — all carry Chrome/NNN)
  const uaIsChromium  = /chrome\/\d/.test(u)
  const uaIsFirefox   = /firefox\/\d/.test(u)
  const uaIsSafari    = /safari\/\d/.test(u) && !uaIsChromium && !/firefox/.test(u)

  if (appIsScript  && uaIsBrowser)                      return true  // case 1
  if (appIsBrowser && !uaIsBrowser && ua !== '')        return true  // case 2
  if (appIsChrome  && uaIsBrowser  && !uaIsChromium)   return true  // case 3 : Chromium JA4 ≠ browser UA
  if (appIsFirefox && uaIsBrowser  && !uaIsFirefox) return true  // case 3 : Firefox JA4 ≠ browser UA
  if (appIsSafari  && uaIsBrowser  && !uaIsSafari)  return true  // case 3 : Safari JA4 ≠ browser UA
  if (appIsShared  && uaIsBrowser  && !uaIsChromium && !uaIsFirefox) return true  // case 3 : shared JA4 ≠ browser UA
  return false
}

// ── TLS coherence signals (ClientHello raw data vs UA version) ────────────────
// Rules based on TLS structure properties that must match the declared browser.

interface TLSRaw {
  cipher_suites:        number[]
  supported_groups:     number[]
  signature_algorithms: number[]
  extensions:           number[]
}

function parseTLSFingerprint(raw: string): TLSRaw | null {
  if (!raw) return null
  try {
    const p = JSON.parse(raw)
    return {
      cipher_suites:        Array.isArray(p.cipher_suites)        ? p.cipher_suites        : [],
      supported_groups:     Array.isArray(p.supported_groups)     ? p.supported_groups     : [],
      signature_algorithms: Array.isArray(p.signature_algorithms) ? p.signature_algorithms : [],
      extensions:           Array.isArray(p.extensions)           ? p.extensions           : [],
    }
  } catch { return null }
}

// GREASE values (RFC 8701): both bytes equal, low nibble = 0xA (0x0A0A, 0x1A1A, …)
const isGREASE  = (n: number) => (n & 0xff) === (n >> 8) && (n & 0x0f) === 0x0a
const hasGREASE = (list: number[]) => list.some(isGREASE)

function tlsCoherenceSignals(tlsRaw: TLSRaw | null, ua: string): Signal[] {
  const na = tlsRaw === null  // Go proxy absent — all N/A
  const cs  = tlsRaw?.cipher_suites        ?? []
  const grp = tlsRaw?.supported_groups     ?? []

  const uaIsFirefox = /firefox\/\d/i.test(ua)

  return [
    {
      id: 'tls_grease_vs_firefox',
      label: 'GREASE TLS — UA Firefox',
      layer: 'tls_coherence',
      value: na ? 'N/A' : hasGREASE([...cs, ...grp]) ? 'GREASE detected' : 'No GREASE',
      suspicious: !na && hasGREASE([...cs, ...grp]) && uaIsFirefox,
      notApplicable: na || !uaIsFirefox,
      weight: 70,
      explanation: 'Firefox does not implement GREASE (RFC 8701). Chrome/Chromium inserts random GREASE values in cipher suites and groups to prevent TLS ossification.\n\nPresence of GREASE with a Firefox UA is a logical impossibility — it is a Chromium stack declaring itself as Firefox.',
    },
  ]
}

// ── HTTP/2 SETTINGS fingerprint ───────────────────────────────────────────────
// Format from Go proxy: "1:65536;3:1000;4:6291456|15663105"
// Before |: SETTINGS frame entries  (id:value pairs separated by ;)
// After  |: WINDOW_UPDATE initial increment

interface H2Settings {
  headerTableSize:   number | null  // id 1
  enablePush:        number | null  // id 2
  maxConcurrentStr:  number | null  // id 3
  initialWindowSize: number | null  // id 4
  maxFrameSize:      number | null  // id 5
  windowUpdate:      number | null  // value after |
}

function parseH2Fingerprint(fp: string): H2Settings | null {
  if (!fp) return null
  const pipeIdx    = fp.indexOf('|')
  const settingsPart = pipeIdx >= 0 ? fp.slice(0, pipeIdx) : fp
  const windowPart   = pipeIdx >= 0 ? fp.slice(pipeIdx + 1) : ''
  const s: H2Settings = {
    headerTableSize: null, enablePush: null, maxConcurrentStr: null,
    initialWindowSize: null, maxFrameSize: null,
    windowUpdate: windowPart !== '' ? parseInt(windowPart, 10) : null,
  }
  for (const pair of settingsPart.split(';')) {
    const colon = pair.indexOf(':')
    if (colon < 0) continue
    const id  = parseInt(pair.slice(0, colon), 10)
    const val = parseInt(pair.slice(colon + 1), 10)
    if (isNaN(id) || isNaN(val)) continue
    switch (id) {
      case 1: s.headerTableSize   = val; break
      case 2: s.enablePush        = val; break
      case 3: s.maxConcurrentStr  = val; break
      case 4: s.initialWindowSize = val; break
      case 5: s.maxFrameSize      = val; break
    }
  }
  return s
}

// Identifies the browser behind HTTP/2 SETTINGS using the two most distinctive
// values: INITIAL_WINDOW_SIZE (id 4) and WINDOW_UPDATE.
//   Chrome  : IWS=6 291 456 · WU=15 663 105
//   Firefox : IWS=131 072   · WU=12 517 377
//   Safari  : IWS=4 194 304 · WU=10 485 760
function detectH2Browser(s: H2Settings): 'chrome' | 'firefox' | 'safari' | 'unknown' {
  const iws = s.initialWindowSize
  const wu  = s.windowUpdate
  if (iws === 6291456 || wu === 15663105) return 'chrome'
  if (iws === 131072  || wu === 12517377) return 'firefox'
  if (iws === 4194304 || wu === 10485760) return 'safari'
  return 'unknown'
}

// Returns true when the HTTP/2 browser identity contradicts the declared UA.
function h2BrowserVsUA(h2Browser: string, ua: string): boolean {
  if (h2Browser === 'unknown') return false
  const uaIsChromium = /chrome\/\d/i.test(ua)
  const uaIsFirefox  = /firefox\/\d/i.test(ua)
  const uaIsSafari   = /safari\/\d/i.test(ua) && !uaIsChromium && !uaIsFirefox
  if (h2Browser === 'chrome'  && !uaIsChromium) return true
  if (h2Browser === 'firefox' && !uaIsFirefox)  return true
  if (h2Browser === 'safari'  && !uaIsSafari)   return true
  return false
}

// ── POST flow (full JS payload) ───────────────────────────────────────────────

interface TLSContext {
  ja4:              string
  http2:            string
  redisScore:       number
  httpUserAgent:    string   // User-Agent header received by the server
  ja4App:           string   // X-JA4-App: best available prediction (L1 > L2 > L3)
  ja4AppL1:         string   // X-JA4-App-L1: Level 1 exact DB match
  ja4AppL2:         string   // X-JA4-App-L2: Level 2 Part-B cipher family
  ja4AppL3:         string   // X-JA4-App-L3: Level 3 Part-A structural heuristic
  headerProfile:    string   // X-Header-Profile: comma-separated present browser-hint headers
  secChUaRaw:       string   // X-Sec-Ch-Ua-Raw: raw Sec-Ch-Ua value for version check
  secChUaPlatform:  string   // X-Sec-Ch-Ua-Platform: raw platform value, e.g. "Windows"
  secChUaMobile:    string   // X-Sec-Ch-Ua-Mobile: raw mobile flag, e.g. ?0 or ?1
  tlsFingerprint:   string   // X-TLS-Fingerprint: raw JSON from Go proxy (groups, ciphers, exts…)
  challenge:        ChallengeStatus | null  // result of the JavaScript challenge, null = not configured
}

export function evaluate(
  payload: FingerprintPayload,
  tls: TLSContext,
  sessionId: string,
  clientIp: string,
): AnalysisResult {

  const nav = payload.navigatorInfo

  const httpUA     = tls.httpUserAgent || nav.userAgent
  const uaOSHint   = uaOS(httpUA)
  const platOSHint = platformOS(nav.platform)
  const uaMismatch =
    uaOSHint !== 'unknown' &&
    platOSHint !== 'unknown' &&
    uaOSHint !== platOSHint &&
    !(uaOSHint === 'android' && platOSHint === 'linux')

  const headerPen  = computeHeaderProfilePenalty(tls.headerProfile, httpUA, tls.secChUaRaw, tls.secChUaPlatform, tls.secChUaMobile)
  const h2Settings  = tls.http2 ? parseH2Fingerprint(tls.http2) : null
  const h2BrowserId = h2Settings ? detectH2Browser(h2Settings) : 'unknown'
  const h2Mismatch  = h2Settings ? h2BrowserVsUA(h2BrowserId, httpUA) : false

  // Fields can be missing in a payload saved by an older version of the page
  const hl: Partial<FingerprintPayload['headless']> = payload.headless
  const scr           = payload.screenInfo
  const headlessName  = /headless/i.test([httpUA, nav.userAgent, tls.secChUaRaw, hl.uaBrands ?? ''].join(' '))
  const winChromium   = uaOSHint === 'windows' && /Chrome\/\d/.test(httpUA)
  const impossibleGpu = winChromium && isNonWindowsRenderer(payload.webglRenderer)

  const signals: Signal[] = [

    // ── JS layer ───────────────────────────────────────────────────────────

    {
      id: 'webdriver',
      label: 'WebDriver API',
      layer: 'automation',
      value: nav.webdriver ? 'Detected' : 'Not detected',
      suspicious: nav.webdriver,
      weight: 60,
      explanation: 'navigator.webdriver is a standard W3C WebDriver property. Browsers set it to true when controlled by Selenium, Playwright, or Puppeteer.\n\nMost sophisticated bots hide it via CDP (Object.defineProperty), but residual traces persist — notably $cdc_* properties on document.',
    },
    {
      id: 'js_challenge',
      label: 'JavaScript challenge',
      layer: 'automation',
      value: tls.challenge ?? 'Not configured',
      suspicious: tls.challenge !== null && tls.challenge !== 'passed',
      notApplicable: tls.challenge === null,
      weight: 60,
      explanation: 'The server sends a signed token and the browser must solve a small SHA-256 calculation, which takes a fraction of a second.\n\nEach token works once and expires after 5 minutes. A script that sends fake data without running the page fails this test.',
    },
    {
      id: 'automation_vars',
      label: 'Automation variables',
      layer: 'automation',
      value: nav.automationVars.length > 0 ? nav.automationVars.join(', ') : 'None',
      suspicious: nav.automationVars.length > 0,
      weight: 50,
      explanation: 'ChromeDriver injects properties on document whose names contain a random identifier specific to each version (e.g. $cdc_asdjflasutopfhvcZLmcfl_Array).\n\nPlaywright injects __playwright, Puppeteer __nightmare. These properties are rarely cleaned up by bots since they are less well known than navigator.webdriver.',
    },
    {
      id: 'untrusted_click',
      label: 'Synthetic click',
      layer: 'automation',
      value: payload.untrustedClick > 0  ? 'Detected'
           : payload.untrustedClick === 0 ? 'Real (isTrusted)'
           : 'Not observed',
      suspicious: payload.untrustedClick > 0,
      notApplicable: payload.untrustedClick < 0,
      weight: 60,
      explanation: 'Every real user event carries event.isTrusted = true (set by the browser itself).\n\nA click generated by script (element.click(), driver.execute_script, CDP Input.dispatchMouseEvent) has isTrusted = false — even if navigator.webdriver was hidden.\n\nBypassable only via Selenium ActionChains or OS-level simulation (PyAutoGUI, xdotool).',
    },
    {
      id: 'webgl_renderer',
      label: 'WebGL renderer',
      layer: 'fingerprint',
      value: payload.webglRenderer || 'N/A',
      suspicious: isVirtualRenderer(payload.webglRenderer),
      weight: 25,
      explanation: 'WEBGL_debug_renderer_info exposes the real GPU name and its drivers.\n\nSoftware renderers (SwiftShader, llvmpipe, Mesa softpipe, VMware SVGA) indicate the absence of hardware GPU: headless server, virtual machine, Docker container.\n\nBypassable: chrome --use-gl=desktop enables the real GPU even in headless mode.',
    },
    {
      id: 'ua_platform',
      label: 'User-Agent / platform consistency',
      layer: 'device',
      value: uaMismatch ? `UA=${uaOSHint} / platform=${platOSHint}` : 'Consistent',
      suspicious: uaMismatch,
      weight: 20,
      explanation: 'navigator.platform exposes the OS detected by the JS engine (Win32, MacIntel, Linux x86_64...).\n\nIf the HTTP User-Agent claims Windows NT but platform returns Linux, there is spoofing: the bot modified the User-Agent without aligning navigator.platform.\n\nBots often forget this consistency as platform is less well known than the UA.',
    },
    {
      id: 'touch_vs_ua',
      label: 'Touch points vs mobile UA',
      layer: 'device',
      value: `${nav.touchPoints} pt(s)`,
      suspicious: (uaOSHint === 'android' || uaOSHint === 'ios') && nav.touchPoints === 0,
      notApplicable: uaOSHint !== 'android' && uaOSHint !== 'ios',
      weight: 25,
      explanation: 'navigator.maxTouchPoints returns the number of simultaneous touch contact points supported.\n\nA real mobile device (Android/iOS) always returns ≥ 1 (typically 5 or 10). A value of 0 on a mobile UA means the browser is running on a desktop without a touch screen and the UA was faked.\n\nNot applicable on desktop UA: non-touch machines legitimately have 0 points.',
    },

    // ── Behavior layer ─────────────────────────────────────────────────────

    {
      id: 'mouse_moves',
      label: 'Mouse movement',
      layer: 'behavior',
      value: payload.mouse.moveCount < 0   ? 'Not measured'
           : payload.mouse.moveCount === 0  ? 'No movement'
           : `${payload.mouse.moveCount} events`,
      suspicious: payload.mouse.moveCount === 0,
      notApplicable: payload.mouse.moveCount < 0,
      weight: 20,
      explanation: 'Number of mousemove events recorded since page load.\n\nA bot executing actions without simulating movement will have 0 events. A human naturally generates dozens.\n\nNot measured during the initial challenge — click \'Update behavior\' after moving the mouse.',
    },
    {
      id: 'mouse_trajectory',
      label: 'Mouse trajectory',
      layer: 'behavior',
      value: payload.mouse.straightLineRatio < 0
        ? 'Not measured'
        : `${(payload.mouse.straightLineRatio * 100).toFixed(0)}% linear`,
      suspicious: payload.mouse.straightLineRatio > 0.98 && payload.mouse.moveCount > 10,
      notApplicable: payload.mouse.moveCount < 0,
      weight: 15,
      explanation: 'Ratio of direct distance to total arc of mouse movement. A human traces natural curves (ratio 0.6–0.9). A bot moving the mouse in a straight line approaches 1.0.\n\nSignificant only with more than 10 events. Bypassable with synthetic Bézier curves.',
    },
    {
      id: 'click_delay',
      label: 'Time to click',
      layer: 'behavior',
      value: payload.timeToClickMs === 0 ? 'Not measured' : `${payload.timeToClickMs} ms`,
      suspicious: payload.timeToClickMs > 0 && payload.timeToClickMs < 100,
      notApplicable: payload.timeToClickMs === 0,
      weight: 15,
      explanation: 'Time between page load and clicking \'Update behavior\'.\n\nA human typically takes 300 ms–3 s to read and click. Less than 100 ms is physiologically impossible — it is a script.\n\nNot measured during the initial challenge.',
    },
    {
      id: 'header_profile',
      label: 'Browser header profile',
      layer: 'behavior',
      value: headerPen.details,
      suspicious: headerPen.penalty > 0,
      weight: headerPen.penalty,
      explanation: 'Chromium systematically sends the sec-ch-ua + sec-ch-ua-mobile + sec-ch-ua-platform trio (Client Hints). Firefox never sends sec-ch-ua as it does not support Client Hints on navigation.\n\nAn inconsistency (sec-ch-ua absent on Chrome, incompatible version between sec-ch-ua and User-Agent, platform ≠ OS in UA) reveals HTTP header forgery.',
    },

    // ── TLS layer ──────────────────────────────────────────────────────────

    {
      id: 'ja4',
      label: 'JA4 Fingerprint',
      layer: 'tls',
      value: tls.ja4 || 'Not available (no proxy)',
      suspicious: false,
      notApplicable: !tls.ja4,
      weight: 0,
      explanation: 'TLS fingerprint captured in the ClientHello before the handshake by the Go proxy.\n\nFormat: t{version}{sni}{ciphers:02}{exts:02}{alpn}_{hash_ciphers}_{hash_exts}\nEx: t13d1516h2_8daaf6152771_xxx = TLS 1.3, SNI domain, 15 ciphers, 16 extensions, HTTP/2.\n\nEach TLS stack (Chrome, Firefox, Python-requests, curl) has a distinct and stable fingerprint.',
    },
    {
      id: 'ja4_known_script',
      label: 'JA4: script library',
      layer: 'tls',
      value: tls.ja4App || 'Unknown',
      suspicious: tls.ja4App !== '' && /python|golang|curl|wget|java|node|ruby/.test(tls.ja4App.toLowerCase()),
      weight: 35,
      explanation: 'The JA4 database identifies HTTP libraries from their TLS fingerprint: python-requests, Go net/http, curl, wget, Java HttpClient, Node.js, Ruby Net::HTTP.\n\nEach library has different cipher suites and TLS extensions from a browser. A JA4 identified as a script/tool with a browser UA is a strong bot signal.',
    },
    {
      id: 'ja4_db_ua_mismatch',
      label: 'JA4 DB vs User-Agent',
      layer: 'tls',
      value: tls.ja4App ? `DB: ${tls.ja4App}` : 'Not in database',
      suspicious: ja4AppVsUA(tls.ja4App, httpUA),
      weight: 40,
      explanation: 'The JA4 database identifies software from its TLS fingerprint. If this identification does not match the declared User-Agent (JA4 = Python but UA = Chrome, JA4 = Chrome but UA = Firefox), there is forgery.\n\nThis is one of the hardest signals to bypass: changing the UA does not modify the underlying TLS stack.',
    },
    {
      id: 'h2_settings_vs_ua',
      label: 'HTTP/2 SETTINGS vs UA',
      layer: 'tls',
      value: !h2Settings
        ? 'N/A'
        : h2BrowserId === 'unknown'
          ? `IWS=${h2Settings.initialWindowSize ?? '?'} WU=${h2Settings.windowUpdate ?? '?'}`
          : `${h2BrowserId} (IWS=${h2Settings.initialWindowSize})`,
      suspicious: h2Mismatch,
      notApplicable: !tls.http2,
      weight: 35,
      explanation: 'HTTP/2 SETTINGS (initial handshake frame) are as distinctive as the TLS JA4.\n\nReference values:\n• Chrome  : INITIAL_WINDOW_SIZE=6 291 456 · WINDOW_UPDATE=15 663 105\n• Firefox : INITIAL_WINDOW_SIZE=131 072   · WINDOW_UPDATE=12 517 377\n• Safari  : INITIAL_WINDOW_SIZE=4 194 304 · WINDOW_UPDATE=10 485 760\n\nA mismatch (e.g. Firefox SETTINGS + Chrome UA) reveals a tool that changed the User-Agent without patching the HTTP/2 layer — the network stack behavior betrays the true identity.',
    },

    // ── Headless layer ─────────────────────────────────────────────────────

    {
      id: 'headless_name',
      label: 'Headless browser name',
      layer: 'headless',
      value: headlessName ? 'Detected' : 'Not detected',
      suspicious: headlessName,
      weight: 60,
      explanation: 'Headless Chrome announces itself as "HeadlessChrome" in the User-Agent or in the Client Hints, unless the tool changes it.',
    },
    {
      id: 'empty_versions',
      label: 'Browser version list',
      layer: 'headless',
      value: hl.emptyVersions == null ? 'API absent' : hl.emptyVersions ? 'Empty' : 'Present',
      suspicious: hl.emptyVersions === true,
      notApplicable: hl.emptyVersions == null,
      weight: 50,
      explanation: 'Chromium gives its full version through navigator.userAgentData. The list is empty when the browser was started with a custom User-Agent, a common way to hide the word "Headless".',
    },
    {
      id: 'impossible_gpu',
      label: 'GPU name vs system',
      layer: 'fingerprint',
      value: impossibleGpu ? `Impossible on Windows: ${payload.webglRenderer}` : 'Consistent',
      suspicious: impossibleGpu,
      notApplicable: !winChromium,
      weight: 50,
      explanation: 'On Windows, Chromium names the GPU through ANGLE (Direct3D). A macOS or Linux name such as "Intel Iris OpenGL Engine" is a fake value written by a stealth tool.',
    },
    {
      id: 'iframe_tampered',
      label: 'Iframe integrity',
      layer: 'headless',
      value: hl.iframeTampered == null ? 'Not measured' : hl.iframeTampered ? 'Modified' : 'Intact',
      suspicious: hl.iframeTampered === true,
      notApplicable: hl.iframeTampered == null,
      weight: 45,
      explanation: 'A new iframe gives access to clean browser functions. Stealth tools replace its contentWindow property to hide their changes.',
    },
    {
      id: 'headless_screen',
      label: 'Default headless screen',
      layer: 'headless',
      value: `${scr.width}x${scr.height}`,
      suspicious: [scr.width, scr.availWidth].every(w => w === 800) && [scr.height, scr.availHeight].every(h => h === 600),
      weight: 30,
      explanation: 'Headless Chrome uses an 800x600 screen by default, with no taskbar. Current computers have larger screens.',
    },
    {
      id: 'no_scrollbar',
      label: 'Scrollbar width',
      layer: 'headless',
      value: (hl.scrollbarWidth ?? -1) < 0 ? 'Not measured' : `${hl.scrollbarWidth} px`,
      suspicious: winChromium && hl.scrollbarWidth === 0,
      notApplicable: !winChromium || (hl.scrollbarWidth ?? -1) < 0,
      weight: 20,
      explanation: 'On Windows, scrollbars take up space in the page (about 15 px). Headless Chrome hides them, so their width is 0.',
    },
    {
      id: 'canvas_noise',
      label: 'Canvas read-back',
      layer: 'fingerprint',
      value: hl.canvasNoise == null ? 'Not measured' : hl.canvasNoise ? 'Altered' : 'Exact',
      suspicious: hl.canvasNoise === true,
      notApplicable: hl.canvasNoise == null,
      // Very low weight: Brave and Firefox privacy settings also alter the canvas
      weight: 5,
      explanation: 'A plain square is drawn, then read back. Different colors mean that a tool adds noise to change the fingerprint. Some privacy browsers do this too, so the weight is low.',
    },
    {
      id: 'headless_speech',
      label: 'Speech synthesis voices',
      layer: 'headless',
      value: payload.headless.speechVoices < 0 ? 'API absent'
           : payload.headless.speechVoices === 0 ? 'No voices'
           : `${payload.headless.speechVoices} voice(s)`,
      suspicious: payload.headless.speechVoices <= 0 && uaOSHint !== 'android' && uaOSHint !== 'ios',
      notApplicable: uaOSHint === 'android' || uaOSHint === 'ios',
      // Firefox may load its voices late or hide them (privacy settings)
      weight: /firefox\/\d/i.test(httpUA) ? 5 : 30,
      explanation: 'speechSynthesis.getVoices() returns the TTS voices installed on the OS.\n\nA headless browser without an audio subsystem returns 0 voices. Real Chrome on Windows typically has 20–40 (David, Zira, Hazel...). This API cannot be faked without a properly configured OS audio stack.\n\nOn a real PC browser, speechSynthesis is always defined — its absence (API absent) is itself a strong headless indicator.\n\nNot applicable on mobile (Android/iOS): mobile browsers often return 0 voices without being headless.',
    },
    {
      id: 'headless_native_patch',
      label: 'Patched native functions',
      layer: 'headless',
      value: payload.headless.patchedFunctions.length === 0 ? 'Intact'
           : payload.headless.patchedFunctions.join(', '),
      suspicious: payload.headless.patchedFunctions.length > 0,
      weight: 45,
      explanation: 'Detects injections from pyppeteer_stealth / puppeteer-extra-plugin-stealth via two families of checks:\n\n1. Native toString (3 methods): direct Function.prototype.toString, recursive self-check, and cross-realm via iframe. Detects patched getters (webdriver, userAgent, permissions.query).\n\n2. Structural integrity (prototype/instanceof): navigator.plugins must be a real PluginArray, each entry a real Plugin instance, mimeTypes consistent with plugins. window.chrome.csi/loadTimes must exist. Stealth injects fake arrays/objects that fail these type checks.',
    },
    {
      id: 'headless_stack_trace',
      label: 'Stack trace artifacts',
      layer: 'headless',
      value: payload.headless.stackTraceArtifacts.length === 0 ? 'No artifacts'
           : payload.headless.stackTraceArtifacts.join(', '),
      suspicious: payload.headless.stackTraceArtifacts.length > 0,
      weight: 60,
      explanation: 'When automation tools (Puppeteer, Playwright, Selenium) inject scripts via CDP (page.evaluate / evaluateOnNewDocument), V8 compiles these scripts with distinctive source URLs: pptr://, __puppeteer_evaluation_script__, playwright://, etc.\n\nScraping extensions (Tampermonkey, Greasemonkey, Violentmonkey) appear via chrome-extension:// or moz-extension:// when one of their scripts is in the call chain (patched getter, intercepted fetch, injected event handler).\n\nA "captureStackTrace-patched" artifact indicates the tool replaced Error.captureStackTrace (native V8 API) to purge its own frames from stacks — active evasion behavior.',
    },

    // ── TLS coherence layer ───────────────────────────────────────────────────
    ...tlsCoherenceSignals(parseTLSFingerprint(tls.tlsFingerprint), httpUA),
  ]

  const jsScore = signals.reduce((acc, s) => acc + (s.suspicious ? s.weight : 0), 0)
  const score   = Math.round(jsScore + Math.min(30, tls.redisScore))

  const verdict: AnalysisResult['verdict'] =
    score >= 60 ? 'bot' : score >= 25 ? 'suspect' : 'human'

  return {
    sessionId,
    score,
    verdict,
    signals,
    ja4:              tls.ja4,
    http2Fingerprint: tls.http2,
    clientIp,
    timestamp:        Date.now(),
    userAgent:        httpUA,
    ja4App:           tls.ja4App,
    ja4AppL1:         tls.ja4AppL1,
    ja4AppL2:         tls.ja4AppL2,
    ja4AppL3:         tls.ja4AppL3,
  }
}

// ── GET-only analysis ────────────────────────────────────────────────────────
// Signals available without JS: HTTP headers + TLS (via Go proxy) + Redis session.

// Tier-3 UA blacklist: known scripting / testing tools.
// Combined with the whitelist check (isLikelyBrowserUA) this gives 3 tiers:
//   1. Known browser structure                  → ok
//   2. Unknown UA, not a browser               → suspicious  (+20)
//   3. Known bot/tool UA OR absent             → very suspicious (+50)
const BOT_UA_PATTERNS = [
  'python-requests', 'python-urllib', 'python-httpx',
  'curl', 'wget', 'httpie',
  'scrapy', 'playwright', 'puppeteer', 'selenium',
  'go-http-client', 'java/', 'apache-httpclient',
  'okhttp', 'node-fetch', 'axios', 'got/',
  'libwww-perl', 'lwp-useragent',
  'postmanruntime', 'insomnia',
]

function isBotUA(ua: string): boolean {
  const u = ua.toLowerCase()
  return BOT_UA_PATTERNS.some(p => u.includes(p))
}

export interface HeadersContext {
  ja4:             string
  http2:           string
  redisScore:      number
  userAgent:       string
  acceptLanguage:  string
  acceptEncoding:  string
  ja4App:          string   // X-JA4-App: best available prediction (L1 > L2 > L3)
  ja4AppL1:        string   // X-JA4-App-L1: Level 1 exact DB match
  ja4AppL2:        string   // X-JA4-App-L2: Level 2 Part-B cipher family
  ja4AppL3:        string   // X-JA4-App-L3: Level 3 Part-A structural heuristic
  headerProfile:   string   // X-Header-Profile: comma-separated present browser-hint headers
  secChUaRaw:      string   // X-Sec-Ch-Ua-Raw: raw Sec-Ch-Ua value for version check
  secChUaPlatform: string   // X-Sec-Ch-Ua-Platform: raw platform value, e.g. "Windows"
  secChUaMobile:   string   // X-Sec-Ch-Ua-Mobile: raw mobile flag, e.g. ?0 or ?1
  tlsFingerprint:  string   // X-TLS-Fingerprint: raw JSON from Go proxy
  jsState:         JsState  // JavaScript challenge: passed, pending (under 5 s) or failed
}

export function evaluateGet(
  ctx: HeadersContext,
  sessionId: string,
  clientIp: string,
): AnalysisResult {
  const ua        = ctx.userAgent
  const headerPen = computeHeaderProfilePenalty(ctx.headerProfile, ua, ctx.secChUaRaw, ctx.secChUaPlatform, ctx.secChUaMobile)
  const h2Settings  = ctx.http2 ? parseH2Fingerprint(ctx.http2) : null
  const h2BrowserId = h2Settings ? detectH2Browser(h2Settings) : 'unknown'
  const h2Mismatch  = h2Settings ? h2BrowserVsUA(h2BrowserId, ua) : false

  const headlessName = /headless/i.test(`${ua} ${ctx.secChUaRaw}`)

  const signals: Signal[] = [

    // ── TLS layer ────────────────────────────────────────────────────────────

    {
      id: 'ja4',
      label: 'JA4 Fingerprint',
      layer: 'tls',
      value: ctx.ja4 || 'Not available (no proxy)',
      suspicious: false,
      notApplicable: !ctx.ja4,
      weight: 0,
      explanation: 'TLS fingerprint captured in the ClientHello before the handshake by the Go proxy.\n\nFormat: t{version}{sni}{ciphers:02}{exts:02}{alpn}_{hash_ciphers}_{hash_exts}\nEx: t13d1516h2_8daaf6152771_xxx = TLS 1.3, SNI domain, 15 ciphers, 16 extensions, HTTP/2.\n\nEach TLS stack (Chrome, Firefox, Python-requests, curl) has a distinct and stable fingerprint.',
    },
    {
      id: 'ja4_known_script',
      label: 'JA4: script library',
      layer: 'tls',
      value: ctx.ja4App || 'Unknown',
      suspicious: ctx.ja4App !== '' && /python|golang|curl|wget|java|node|ruby/.test(ctx.ja4App.toLowerCase()),
      weight: 35,
      explanation: 'The JA4 database identifies HTTP libraries from their TLS fingerprint: python-requests, Go net/http, curl, wget, Java HttpClient, Node.js, Ruby Net::HTTP.\n\nEach library has different cipher suites and TLS extensions from a browser. A JA4 identified as a script/tool with a browser UA is a strong bot signal.',
    },
    {
      id: 'ja4_db_ua_mismatch',
      label: 'JA4 DB vs User-Agent',
      layer: 'tls',
      value: ctx.ja4App ? `DB: ${ctx.ja4App}` : 'Not in database',
      suspicious: ja4AppVsUA(ctx.ja4App, ua),
      weight: 40,
      explanation: 'The JA4 database identifies software from its TLS fingerprint. If this identification does not match the declared User-Agent (JA4 = Python but UA = Chrome, JA4 = Chrome but UA = Firefox), there is forgery.\n\nThis is one of the hardest signals to bypass: changing the UA does not modify the underlying TLS stack.',
    },
    {
      id: 'h2_settings_vs_ua',
      label: 'HTTP/2 SETTINGS vs UA',
      layer: 'tls',
      value: !h2Settings
        ? 'N/A'
        : h2BrowserId === 'unknown'
          ? `IWS=${h2Settings.initialWindowSize ?? '?'} WU=${h2Settings.windowUpdate ?? '?'}`
          : `${h2BrowserId} (IWS=${h2Settings.initialWindowSize})`,
      suspicious: h2Mismatch,
      notApplicable: !ctx.http2,
      weight: 35,
      explanation: 'HTTP/2 SETTINGS (initial handshake frame) are as distinctive as the TLS JA4.\n\nReference values:\n• Chrome  : INITIAL_WINDOW_SIZE=6 291 456 · WINDOW_UPDATE=15 663 105\n• Firefox : INITIAL_WINDOW_SIZE=131 072   · WINDOW_UPDATE=12 517 377\n• Safari  : INITIAL_WINDOW_SIZE=4 194 304 · WINDOW_UPDATE=10 485 760\n\nA mismatch (e.g. Firefox SETTINGS + Chrome UA) reveals a tool that changed the User-Agent without patching the HTTP/2 layer — the network stack behavior betrays the true identity.',
    },

    // ── JS layer (headers only) ───────────────────────────────────────────────

    {
      // Tier 3 — UA absent or known tool/bot (very suspicious)
      id: 'ua_known_bot',
      label: 'Known tool/bot User-Agent',
      layer: 'automation',
      value: ua || '(absent)',
      suspicious: ua === '' || isBotUA(ua),
      weight: 50,
      explanation: 'User-Agent absent or identified as a known scraping/testing tool.\n\nList: python-requests, curl, wget, Scrapy, Playwright, Puppeteer, Selenium, Go-http-client, Java, Apache HttpClient, OkHttp, node-fetch, axios, Postman, Insomnia...\n\nWeight 50: strong signal when combined with consistent JA4.',
    },
    {
      // Tier 2 — UA present but unknown: neither recognized browser nor listed tool (suspicious)
      id: 'ua_not_browser',
      label: 'Unrecognized User-Agent',
      layer: 'automation',
      value: ua || '(absent)',
      suspicious: ua !== '' && !isBotUA(ua) && !isLikelyBrowserUA(ua),
      weight: 40,
      explanation: 'User-Agent present but matches neither a known browser (Mozilla/5.0 + Chrome/Firefox/Safari/Edge structure) nor a tool in the blacklist.\n\nTypical of a custom HTTP client or a bot that modified its UA without adopting a consistent browser profile.',
    },

    {
      id: 'headless_name',
      label: 'Headless browser name',
      layer: 'automation',
      value: headlessName ? 'Detected' : 'Not detected',
      suspicious: headlessName,
      weight: 60,
      explanation: 'Headless Chrome announces itself as "HeadlessChrome" in the User-Agent or in the Client Hints, unless the tool changes it.',
    },
    {
      id: 'js_challenge',
      label: 'JavaScript challenge',
      layer: 'automation',
      value: ctx.jsState,
      suspicious: ctx.jsState !== 'passed',
      weight: ctx.jsState === 'failed' ? 50 : 25,
      explanation: 'The server sends a signed token and the browser must solve a small SHA-256 calculation, which takes a fraction of a second.\n\nEach token works once and expires after 5 minutes. It is "pending" for 5 seconds after the first visit, then "failed". Opening the home page solves it, even later.',
    },

    // ── Behavior layer (headers only) ────────────────────────────────────────

    {
      id: 'accept_language',
      label: 'Accept-Language',
      layer: 'behavior',
      value: ctx.acceptLanguage || '(absent)',
      suspicious: ctx.acceptLanguage === '',
      weight: 10,
      explanation: 'Accept-Language indicates the client\'s preferred languages (e.g. en-US,en;q=0.9).\n\nAll browsers send it systematically. Absent = script request without a full browser profile.',
    },
    {
      id: 'accept_encoding',
      label: 'Accept-Encoding',
      layer: 'behavior',
      value: ctx.acceptEncoding || '(absent)',
      suspicious: ctx.acceptEncoding === '',
      weight: 5,
      explanation: 'Accept-Encoding lists supported compression algorithms (gzip, deflate, br).\n\nAll modern HTTP clients send it to reduce bandwidth. Absent = basic or misconfigured HTTP client.',
    },
    {
      id: 'header_profile',
      label: 'Browser header profile',
      layer: 'behavior',
      value: headerPen.details,
      suspicious: headerPen.penalty > 0,
      weight: headerPen.penalty,
      explanation: 'Chromium systematically sends the sec-ch-ua + sec-ch-ua-mobile + sec-ch-ua-platform trio (Client Hints). Firefox never sends sec-ch-ua.\n\nAn inconsistency (sec-ch-ua absent on Chrome, incompatible version, platform ≠ OS in UA) reveals HTTP header forgery.',
    },

    // ── TLS coherence layer ───────────────────────────────────────────────────
    ...tlsCoherenceSignals(parseTLSFingerprint(ctx.tlsFingerprint), ua),
  ]

  const headersScore = signals.reduce((acc, s) => acc + (s.suspicious ? s.weight : 0), 0)
  const score        = Math.round(headersScore + Math.min(30, ctx.redisScore))

  const verdict: AnalysisResult['verdict'] =
    score >= 60 ? 'bot'
    : ctx.jsState !== 'passed' ? ctx.jsState
    : score >= 25 ? 'suspect' : 'human'

  return {
    sessionId,
    score,
    verdict,
    signals,
    ja4:              ctx.ja4,
    http2Fingerprint: ctx.http2,
    clientIp,
    timestamp:        Date.now(),
    userAgent:        ua,
    ja4App:           ctx.ja4App,
    ja4AppL1:         ctx.ja4AppL1,
    ja4AppL2:         ctx.ja4AppL2,
    ja4AppL3:         ctx.ja4AppL3,
  }
}
