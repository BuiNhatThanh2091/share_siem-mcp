export const DEFAULT_QRADAR_ORIGIN = 'https://qradar-aeon.your-domain.example.com';
export const DEFAULT_ELASTIC_SPACE_URL = 'https://bms.your-domain.example.com/s/bms';

// Only pre-dispatch transport failures where the extension truly cannot be used at all.
// Never include login/permission/tab/HTTP/worker-timeout/uncertain errors here.
export const EXTENSION_UNUSABLE_ERRORS = new Set([
  'EDGE_EXTENSION_PAIRING_REQUIRED',
  'EDGE_EXTENSION_NOT_CONNECTED',
  'EDGE_EXTENSION_BRIDGE_PORT_UNAVAILABLE',
  'EDGE_EXTENSION_OWNER_UNVERIFIED'
]);

const EXTENSION_ONLY_TOOLS = new Set([
  'qradar_close_offense',
  'thehive_merge_alerts',
  'soc_hsp_case'
]);

const ELASTIC_DEFAULT_SPACE_TOOLS = new Set([
  'siem_elastic',
  'elastic_discover',
  'elastic_kql',
  'elastic_esql',
  'elastic_search_dsl',
  'elastic_indices'
]);

const QRADAR_DEFAULT_ORIGIN_TOOLS = new Set([
  'siem_qradar',
  'qradar_aql',
  'siem_qradar_recent_events'
]);

export function isExtensionUnusableError(error) {
  const code = typeof error === 'string' ? error : String(error?.message ?? '');
  return EXTENSION_UNUSABLE_ERRORS.has(code);
}

export function shouldSkipExtensionProbe(name, input = {}, env = process.env) {
  if (name === 'siem_mode_a' && input.step !== 'begin') return true;
  if (name === 'xsiam_mode_a' && input.step !== 'begin') return true;
  if (name === 'thehive_investigate' && input.step !== 'begin') return true;
  if (name === 'siem_trace' && ['xsiam', 'crowdstrike'].includes(input.platform)) return true;
  if (name === 'siem_qradar' && env.QRADAR_SEC && !input.qradarOrigin) return true;
  if (name === 'siem_elastic' && env.ELASTIC_API_KEY && !input.spaceUrl) return true;
  return false;
}

export function supportsAutoCdpFallback(name, input = {}) {
  if (EXTENSION_ONLY_TOOLS.has(name)) return false;
  if (name === 'siem_qradar') return input.operation !== 'close_probe' && !input.qradarOrigin;
  if (name === 'qradar_aql' || name === 'siem_qradar_recent_events') return !input.qradarOrigin;
  if (name === 'siem_trace' || name === 'siem_mode_a') return input.platform !== 'qradar' || !input.qradarOrigin;
  if (name === 'thehive_search') return !input.scope || input.scope === 'cases';
  if (name === 'soc_hsp_backlog') return !input.scope || input.scope === 'board';
  return true;
}

export function applyAutoExtensionDefaults(name, input = {}) {
  if (QRADAR_DEFAULT_ORIGIN_TOOLS.has(name) && !input.qradarOrigin) {
    return {...input, browserSource: 'edge_extension', qradarOrigin: DEFAULT_QRADAR_ORIGIN};
  }
  if (name === 'siem_trace') {
    if (input.platform === 'qradar' && !input.qradarOrigin) {
      return {...input, browserSource: 'edge_extension', qradarOrigin: DEFAULT_QRADAR_ORIGIN};
    }
    if (input.platform === 'elastic' && !input.spaceUrl) {
      return {...input, browserSource: 'edge_extension', spaceUrl: DEFAULT_ELASTIC_SPACE_URL};
    }
  }
  if (ELASTIC_DEFAULT_SPACE_TOOLS.has(name) && !input.spaceUrl) {
    return {...input, browserSource: 'edge_extension', spaceUrl: DEFAULT_ELASTIC_SPACE_URL};
  }
  return {...input, browserSource: 'edge_extension'};
}

export function createBrowserSourceResolver({
  probe,
  isRecentlyActive = () => false,
  hasToken = () => true,
  now = () => Date.now(),
  negativeTtlMs = 15000
}) {
  let unavailableAt = 0;
  let unavailableReason = null;
  let inFlight = null;

  function markUnavailable(reason) {
    unavailableAt = now();
    unavailableReason = String(reason || 'EDGE_EXTENSION_NOT_CONNECTED');
  }

  function clearUnavailable() {
    unavailableAt = 0;
    unavailableReason = null;
  }

  async function resolve({forceProbe = false} = {}) {
    if (!hasToken()) {
      markUnavailable('EDGE_EXTENSION_PAIRING_REQUIRED');
      return {
        browserSource: 'cdp',
        fallbackFrom: 'edge_extension',
        fallbackReason: 'EDGE_EXTENSION_PAIRING_REQUIRED'
      };
    }
    if (!forceProbe && unavailableAt > 0 && now() - unavailableAt < negativeTtlMs) {
      return {
        browserSource: 'cdp',
        fallbackFrom: 'edge_extension',
        fallbackReason: unavailableReason
      };
    }
    if (!forceProbe && isRecentlyActive()) {
      clearUnavailable();
      return {browserSource: 'edge_extension'};
    }
    if (!inFlight) {
      inFlight = Promise.resolve()
        .then(() => probe())
        .then(() => {
          clearUnavailable();
          return {browserSource: 'edge_extension'};
        })
        .catch(error => {
          if (isExtensionUnusableError(error)) {
            const reason = String(error?.message || 'EDGE_EXTENSION_NOT_CONNECTED');
            markUnavailable(reason);
            return {
              browserSource: 'cdp',
              fallbackFrom: 'edge_extension',
              fallbackReason: reason
            };
          }
          // Extension responded with a non-transport error (e.g. login/permission/tab).
          // It is usable enough to handle the call and report its real error.
          clearUnavailable();
          return {browserSource: 'edge_extension'};
        })
        .finally(() => {
          inFlight = null;
        });
    }
    return inFlight;
  }

  return {resolve, markUnavailable, clearUnavailable};
}

export function attachFallbackMeta(result, fallbackInfo) {
  if (!fallbackInfo || !result || typeof result !== 'object' || Array.isArray(result)) return result;
  return {
    ...result,
    browserSourceFallback: {
      from: fallbackInfo.fallbackFrom ?? 'edge_extension',
      to: 'cdp',
      reason: fallbackInfo.fallbackReason
    }
  };
}
