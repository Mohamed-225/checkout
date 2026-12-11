import { detectionRules } from '../vendor/fpscanner-rules.js';

export const SECURITY_FLAGS = [
  'is_tor', 'is_proxy', 'is_residential_proxy', 'is_vpn', 'is_relay',
  'is_anonymous', 'is_known_attacker', 'is_bot', 'is_spam',
  'is_cloud_provider', 'is_corporate_gateway'
];

export function cleanTalkPasses(response, ip) {
  if (!response || response.error_no || response.error_message) return false;
  const record = response.data?.[ip];
  if (!record || typeof record !== 'object' || record.error) return false;
  const fields = ['appears', 'in_security', 'in_antispam'];
  const present = fields.filter(key => Object.hasOwn(record, key));
  if (present.some(key => record[key] !== 0 && record[key] !== '0')) return false;
  return present.includes('appears') || (present.includes('in_security') && present.includes('in_antispam'));
}

export function ipSecurityPasses(response, ip) {
  return response?.ip === ip && SECURITY_FLAGS.every(key => response.security?.[key] === false);
}

export function udgerPasses(response, ip) {
  return !response?.error && response?.ip_address?.ip === ip &&
    ['browser', 'mobile_browser'].includes(response?.user_agent?.ua_class_code) &&
    response?.ip_address?.ip_classification_code === 'unrecognized';
}

// The complete FPScanner library remains unchanged. Only these five
// automation indicators participate in the fingerprint access decision.
export const DECISION_RULES = Object.freeze([
  'hasWebdriver',
  'hasSeleniumProperty',
  'hasPlaywright',
  'hasWebdriverIframe',
  'hasWebdriverWorker'
]);

const availableString = value => typeof value === 'string' && value.length > 0 &&
  !['NA', 'ERROR', 'INIT', 'SKIPPED'].includes(value);
const boolSignal = value => typeof value === 'boolean';

export function fingerprintPasses(fingerprint, userAgent) {
  try {
    const s = fingerprint.signals;
    const a = s.automation;
    if (!['webdriver', 'selenium', 'playwright'].every(key => boolSignal(a[key]))) return false;
    if (s.browser.userAgent !== userAgent || !availableString(s.browser.userAgent)) return false;
    if (!boolSignal(s.contexts.iframe.webdriver)) return false;
    if (!boolSignal(s.contexts.webWorker.webdriver) && s.contexts.webWorker.webdriver !== 'NA') return false;

    const selected = detectionRules.filter(([key]) => DECISION_RULES.includes(key));
    return detectionRules.length === 21 && selected.length === DECISION_RULES.length &&
      selected.every(([key, test]) => fingerprint.fastBotDetectionDetails?.[key]?.detected === false &&
        test(fingerprint) === false);
  } catch {
    return false;
  }
}
