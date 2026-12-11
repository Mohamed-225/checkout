# Checkout

The Cloudflare Worker first checks the visitor country against `ALLOWED_COUNTRIES`. Allowed visitors then receive HTTP 200 with a white loading screen. The browser starts the three server-side API lookups and loads the self-hosted FPScanner bundle concurrently. A separate request sends the collected signals to the Worker, which validates the signal schema and recomputes the five FPScanner automation rules used in the access decision. Only after both checks pass does the Worker invoke the existing checkout handler and return its original HTML with HTTP 200. The browser installs that HTML and its existing script runs unchanged.

The redirect uses a 2.5-second delay (`2500`) with a matching progress animation; the manual link, AES-GCM decryption, fallback URL and robots response are unchanged. No checkout HTML, decrypted payment URL, manual payment link, payment iframe or payment resource is sent before approval.

The Worker entry point uses an ES module default export with a `fetch(request)` handler, so it supports Cloudflare's Versions Upload API as well as normal deployments. It does not register a Service Worker `fetch` event listener.

## Configuration

Fill these server-only constants at the top of `index.js` before deployment:

```js
const ALLOWED_COUNTRIES = ['GB', 'FR', 'MA', 'US'];

const CLEANTALK_API_KEY = '';
const IPGEOLOCATION_API_KEY = '';
const UDGER_API_KEY = '';
```

Edit `ALLOWED_COUNTRIES` using uppercase two-letter country codes: `GB` (United Kingdom), `FR` (France), `MA` (Morocco), and `US` (United States) are allowed initially. Every other country, including missing or unknown locations, goes directly to the existing homepage with HTTP 303 before any loading page, FPScanner bundle, or provider call. The check runs again for every security endpoint. An empty list denies everyone. The existing `/robots.txt` response is preserved.

Country comes from [Cloudflare’s `request.cf.country` metadata](https://developers.cloudflare.com/workers/runtime-apis/request/#incomingrequestcfproperties), populated by Cloudflare for the incoming visitor request; no extra HTTP lookup or Cloudflare API key is needed. Client headers, query parameters, and submitted country values cannot override it. Local requests must supply simulated `cf.country` metadata to exercise the allowed path.

Use a CleanTalk Blacklist API key with `spam_check`, an IPGeolocation subscription exposing all eleven security flags, and an Udger Cloud Parser v4 access key. The keys are used only by the Worker and are never embedded in the browser bundle or HTML. Keep filled-in keys out of public commits. No new Cloudflare bindings or database are required. Keep this Worker on HTTPS behind Cloudflare, which supplies the visitor IP through `CF-Connecting-IP`.

Missing keys, provider errors, non-2xx responses, malformed/missing required results, invalid browser signals and timeouts deny access. Server API requests time out after 12 seconds; the loading screen times out after 25 seconds. The Worker redirects early denials to the checkout link notice with HTTP 303. Failures during verification lead to the verification notice, and the loading screen navigates there as soon as a check fails. Both pages link to checkout support. The verification notice also links to the Lovbook homepage.

## Provider contracts

| Provider | Endpoint | Pass condition |
| --- | --- | --- |
| CleanTalk | `https://api.cleantalk.org/?method_name=spam_check` | No `1` in `appears`, `in_security` or `in_antispam`; reject malformed flag values and error records. A documented minimal `{ "appears": 0 }` is accepted. If `appears` is absent, both other flags must explicitly be zero. |
| IPGeolocation | `https://api.ipgeolocation.io/v3/security` | Each of the eleven requested `security.is_*` flags is the boolean `false`. |
| Udger | `https://api.udger.com/v4/parse` | `user_agent.ua_class_code` equals `browser` or `mobile_browser`, and `ip_address.ip_classification_code` equals `unrecognized`, with exact case. |

IPGeolocation and Udger must also return the IP that was requested. Only the request's User-Agent and `Sec-CH-UA*` headers are sent to Udger; cookies, authorization headers and checkout identifiers are excluded.

Udger was tested through its official live v4 PHP example before implementation, on 2026-09-24 UTC. The page displayed a request to `/v4/parse` and the actual response. Tests used the public IP `1.1.1.1`:

| Submitted User-Agent | Returned `ua_class_code` | Returned `ip_classification_code` |
| --- | --- | --- |
| Windows Chrome 140 | `browser` | `unrecognized` |
| iPhone Safari 18 | `mobile_browser` | `unrecognized` |

The display labels were `Browser`, `Mobile browser`, and `Unrecognized`; they are not the codes used in comparisons. This verifies Udger's live response contract, not the user's subscription credentials. Live authenticated CleanTalk and IPGeolocation tests still require the user's keys.

References: [Udger live v4 example](https://udger.com/api_try/apiv4.php), [Udger v4 reference](https://udger.com/support/documentation/?doc=84), [CleanTalk spam_check](https://cleantalk.org/help/api-spam-check), [IPGeolocation IP Security](https://ipgeolocation.io/documentation/ip-security-api.html).

## FPScanner

The vendored client and server rules are built from [FPScanner](https://github.com/antoinevastel/fpscanner) revision `4255cfd8a23fef5ea714147518d8c6ae1e5426d3` (package version 1.0.8). The browser sends raw signals over HTTPS with `encrypt: false`; no client-side API secret or XOR encryption is relied on for authorization. The complete 21-rule client library is unchanged. Only `hasWebdriver`, `hasSeleniumProperty`, `hasPlaywright`, `hasWebdriverIframe`, and `hasWebdriverWorker` participate in the fingerprint decision. Each of these five requires a client `detected === false` and a false server recomputation. The other 16 results are informational and do not participate in the decision. The summary flag and severity never override a decision-rule failure.

| Requested check | FPScanner rule |
| --- | --- |
| Headless screen resolution | `headlessChromeScreenResolution` |
| navigator.webdriver | `hasWebdriver` |
| webdriver writable | `hasWebdriverWritable` |
| Selenium property | `hasSeleniumProperty` |
| CDP markers | `hasCDP` |
| Playwright markers | `hasPlaywright` |
| Impossible device memory | `hasImpossibleDeviceMemory` |
| High CPU count | `hasHighCPUCount` |
| Missing chrome object | `hasMissingChromeObject` |
| Webdriver in iframe | `hasWebdriverIframe` |
| Webdriver in worker | `hasWebdriverWorker` |
| WebGL mismatch in worker | `hasMismatchWebGLInWorker` |
| Platform mismatch in iframe | `hasMismatchPlatformIframe` |
| Platform mismatch in worker | `hasMismatchPlatformWorker` |
| Swiftshader renderer | `hasSwiftshaderRenderer` |
| UTC timezone | `hasUTCTimezone` |
| Language mismatch | `hasMismatchLanguages` |
| Inconsistent ETSL | `hasInconsistentEtsl` |
| Bot user agent | `hasBotUserAgent` |
| GPU mismatch | `hasGPUMismatch` |
| Platform mismatch | `hasPlatformMismatch` |

Collection failures (`ERROR`, `INIT`, `SKIPPED`) in decision-rule inputs are rejected; unavailable monitoring-only inputs do not affect server fingerprint acceptance. Legitimately unsupported features represented by FPScanner's `NA` sentinel retain the library's semantics, such as device memory outside Chromium and `webdriver` being absent from WorkerNavigator. Missing properties are not accepted in place of explicit unsupported values.

Two collector fixes are applied reproducibly during bundling: the upstream worker collector omitted `webdriver` despite having a detection rule, so it now collects it explicitly; a null WebGPU adapter now yields `NA` instead of leaving uninitialized `INIT` values. Detection rules are unmodified. The MIT license is retained in `vendor/FPScanner-LICENSE.txt`; generated code contains no added comments. No CDN or package fetch is needed at runtime.

## Validation and rebuilding

Run `npm test` with Node.js 22.12+ or 24. Tests cover all 21 detector signals and the five-rule decision policy, required schema failures, parallel execution, invalid/expired/tampered proofs, request binding, provider failures, loading-page behavior, and preservation of the original redirect code except the delay and progress animation.

Vendored files are committed and ready for Wrangler to bundle. To rebuild them, run `npm ci` followed by `npm run build:fpscanner`; this fetches the exact upstream revision and uses pinned esbuild. Validate the Worker bundle with `npx wrangler deploy --dry-run`.

The test suite uses synthetic browser signals and mocked provider responses. It does not claim live API credential validation or certification across all real browsers.

## Security scope

HMAC-SHA-256 proofs are bound to a short-lived challenge, the visitor IP, User-Agent and exact original payment URL. API and scanner proofs are separate and cannot substitute for one another. Their signing key is derived from the three server-only API keys, independently of the pre-existing payment-link encryption key. Cross-origin POSTs and oversized bodies are rejected, and responses are not cached.

Proofs expire after 60 seconds; this stateless implementation does not provide single-use replay tracking within that window. Browser signals remain client-controlled: server recomputation rejects contradictory or missing submissions, but cannot make a malicious browser's invented signals trustworthy. This gate protects access through this Worker; it cannot revoke a Stripe URL already known to someone. Automation indicators are not proof of fraud and may also be triggered by legitimate automated tools; legitimate payment-provider verification must not be obstructed.
