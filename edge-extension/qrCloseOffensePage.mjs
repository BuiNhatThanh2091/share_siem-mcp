export async function qrCloseOffensePage({origin, mode, offenseId, closeReasonId, closeNote = ''}) {
  try {
    if (location.origin !== origin) return {error: 'QR_ORIGIN_CHANGED'};

    const parseSummary = (html, id) => {
      const doc = new DOMParser().parseFromString(html, 'text/html');
      doc.querySelectorAll('script,style,noscript').forEach(el => el.remove());
      const text = doc.body.textContent.replace(/\s+/g, ' ').trim();
      const attrLabels = Array.from(doc.querySelectorAll('[title],[alt],[aria-label]'))
        .flatMap(el => ['title', 'alt', 'aria-label'].map(a => el.getAttribute(a) || ''))
        .map(v => v.trim())
        .filter(v => v && v.length < 100 && /^(?:offense\s+)?(?:closed|open|hidden|dismissed|follow\s*up|protected)/i.test(v));
      const confirmed = new RegExp('Offense\\s+' + id + '\\b', 'i').test(text);
      const between = (label, nextLabel) => {
        const re = new RegExp(label + '\\s+(.+?)\\s+' + nextLabel, 'i');
        return text.match(re)?.[1]?.trim() || null;
      };
      const statusCell = Array.from(doc.querySelectorAll('td,th')).find(el => /^status$/i.test(el.textContent.trim()))?.nextElementSibling;
      const statusCellHints = statusCell
        ? [
            statusCell.textContent.trim(),
            ...Array.from(statusCell.querySelectorAll('[title],[alt],[aria-label]')).flatMap(el => [el.getAttribute('title'), el.getAttribute('alt'), el.getAttribute('aria-label')]),
          ].filter(Boolean).join(' ')
        : '';
      const rawNoteHtml = /Test silent close|closeNote|closed\s+by|Closing Reason/i.test(text);
      const statusField = text.match(/Magnitude\s+Status\s+(Closed|Open|Hidden|Protected|Follow\s*Up)?\s*Relevance/i)?.[1]?.trim() || '';
      const isClosed =
        /^closed$/i.test(statusField) ||
        /\bclosed\b/i.test(statusCellHints) ||
        /Status\s+Closed\b/i.test(text) ||
        /This offense is closed/i.test(text) ||
        /\boffense\s+closed\b/i.test(text) ||
        /closed\s+offense/i.test(attrLabels.join(' ')) ||
        /\bclosed\b/i.test(attrLabels.join(' ')) ||
        /\bClosing Reason\b/i.test(text) ||
        /has been closed/i.test(html);
      return {
        id,
        confirmed,
        isClosed,
        statusText: statusField || (statusCellHints ? statusCellHints.slice(0, 60) : (isClosed ? 'Closed' : 'Open')),
        statusHints: [...new Set([statusCellHints, ...attrLabels].filter(Boolean))].slice(0, 8),
        hasCloseNoteOrReason: rawNoteHtml,
        domain: between('Domain', 'Description'),
        description: between('Description', 'Offense Type'),
        eventCount: between('Event/Flow count', 'Source IP\\(s\\)'),
        start: between('Start', 'Duration'),
        assignedTo: between('Assigned to', 'Offense Source Summary'),
      };
    };

    const getCsrf = () => {
      const m = document.cookie.match(/(?:^|;\s*)QRadarCSRF=([^;]*)/);
      return m?.[1] ? decodeURIComponent(m[1]) : '';
    };

    const fetchSummary = async id => {
      const u = new URL('/console/do/sem/offensesummary', origin);
      u.search = new URLSearchParams({appName: 'Sem', pageId: 'OffenseSummary', summaryId: String(id)});
      const r = await fetch(u, {method: 'GET', mode: 'same-origin', redirect: 'error', signal: AbortSignal.timeout(25000)});
      if (!r.ok) throw Error('QR_SUMMARY_HTTP_' + r.status);
      return parseSummary(await r.text(), id);
    };

    if (mode === 'reasons') {
      const csrf = getCsrf();
      const results = [];
      let rpcError = null;
      const endpoints = [
        '/console/JSON-RPC/QRadar.getLookupsByCategory',
        '/console/jsonrpc/QRadar.getLookupsByCategory',
      ];
      for (const path of endpoints) {
        try {
          const headers = {'Content-Type': 'application/json', Accept: 'application/json'};
          if (csrf) headers.QRadarCSRF = csrf;
          const r = await fetch(new URL(path, origin), {
            method: 'POST',
            mode: 'same-origin',
            redirect: 'manual',
            headers,
            body: JSON.stringify({
              id: 1,
              method: 'QRadar.getLookupsByCategory',
              params: [{pageId: 'OffenseList', appName: 'Sem', category: 'OffenseCloseReason', includeHidden: false, includeObsolete: false}],
            }),
            signal: AbortSignal.timeout(15000),
          });
          if (!r.ok) {
            rpcError = 'HTTP_' + r.status;
            continue;
          }
          const json = await r.json().catch(() => null);
          const list = json?.result ?? json;
          if (Array.isArray(list) && list.length) {
            for (const item of list) {
              results.push({
                id: Number(item.id),
                key: item.key ?? null,
                text: item.text ?? null,
                isCustomized: Boolean(item.isCustomized),
              });
            }
            rpcError = null;
            break;
          }
        } catch (e) {
          rpcError = e.message;
        }
      }

      let nlsLabels = {};
      try {
        const sRes = await fetch(new URL('/console/nls/offensegenericlist.js', origin), {
          method: 'GET', mode: 'same-origin', redirect: 'error', signal: AbortSignal.timeout(15000),
        });
        if (sRes.ok) {
          const code = await sRes.text();
          for (const m of code.matchAll(/"(offense\.closing\.reason\.[^"]+)"\s*:\s*"([^"]+)"/gi)) {
            nlsLabels[m[1]] = m[2];
          }
        }
      } catch { /* non-fatal */ }

      return {
        source: 'QRadar Web OffenseCloseReason',
        csrfReady: Boolean(csrf),
        reasons: results.map(item => ({
          ...item,
          label: item.text || (item.key ? (nlsLabels[item.key] || item.key) : null),
        })),
        nlsLabels,
        rpcError: results.length ? null : rpcError,
      };
    }

    if (!Number.isSafeInteger(offenseId) || offenseId < 1) return {error: 'OFFENSE_ID_REQUIRED'};
    const before = await fetchSummary(offenseId);
    if (!before.confirmed) return {error: 'OFFENSE_NOT_CONFIRMED', offenseId};
    if (mode === 'preview') {
      return {
        mode: 'preview',
        offense: before,
        closeable: !before.isClosed,
        csrfReady: Boolean(getCsrf()),
      };
    }

    if (mode === 'add_note') {
      const note = String(closeNote ?? '').trim().slice(0, 2000);
      if (!note) return {error: 'CLOSE_NOTE_REQUIRED'};
      const csrf = getCsrf();
      if (!csrf) return {error: 'QRADAR_CSRF_MISSING'};
      const noteFormRes = await fetch(
        new URL(`/console/do/sem/properties?appName=Sem&dispatch=editNotes&attribute=notes&daoName=offense&id=${encodeURIComponent(offenseId)}`, origin),
        {method: 'GET', mode: 'same-origin', redirect: 'error', signal: AbortSignal.timeout(20000)}
      );
      if (!noteFormRes.ok) return {error: 'QR_NOTE_FORM_HTTP_' + noteFormRes.status};
      const noteDoc = new DOMParser().parseFromString(await noteFormRes.text(), 'text/html');
      const version = noteDoc.querySelector('input[name="version"]')?.getAttribute('value') || '2';
      const form = new URLSearchParams({
        QRadarCSRF: csrf,
        id: String(offenseId),
        dispatch: 'saveNotes',
        version,
        attribute: 'notes',
        daoName: 'offense',
        nextForward: 'closeWindow',
        value: note,
      });
      const resp = await fetch(new URL('/console/do/sem/properties', origin), {
        method: 'POST',
        mode: 'same-origin',
        redirect: 'manual',
        headers: {'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'},
        body: form,
        signal: AbortSignal.timeout(25000),
      });
      const httpOk = resp.ok || resp.type === 'opaqueredirect' || (resp.status >= 300 && resp.status < 400);
      await new Promise(r => setTimeout(r, 600));
      const afterNotesRes = await fetch(
        new URL(`/console/do/struts2/core/summarylist?appName=Sem&noBTrail=true&pageId=NotesList&summaryId=${encodeURIComponent(offenseId)}`, origin),
        {method: 'GET', mode: 'same-origin', redirect: 'error', signal: AbortSignal.timeout(20000)}
      );
      const afterText = afterNotesRes.ok ? (new DOMParser().parseFromString(await afterNotesRes.text(), 'text/html').body.textContent || '') : '';
      return {
        mode: 'add_note',
        offenseId,
        httpStatus: resp.status,
        httpOk,
        note,
        verified: afterText.includes(note),
      };
    }
    if (mode !== 'close') return {error: 'QR_CLOSE_MODE_INVALID'};
    if (before.isClosed) {
      return {mode: 'close', offenseId, skipped: true, reason: 'ALREADY_CLOSED', before, verified: true};
    }
    if (!Number.isSafeInteger(closeReasonId) || closeReasonId < 1) {
      return {error: 'CLOSE_REASON_ID_REQUIRED'};
    }
    const csrf = getCsrf();
    if (!csrf) return {error: 'QRADAR_CSRF_MISSING'};

    const form = new URLSearchParams({
      appName: 'Sem',
      dispatch: 'updateProperties',
      removeTrail: 'true',
      nextForward: 'closeWindowNoRefresh',
      attribute: 'dismiss',
      daoName: 'offense',
      value: '2',
      nextPageId: 'OffenseList',
      id: String(offenseId),
      pageNumber: '1',
      QRadarCSRF: csrf,
      closeReasonId: String(closeReasonId),
      closeNote: String(closeNote).slice(0, 2000),
    });
    const postUrl = new URL('/console/do/sem/properties', origin);
    const resp = await fetch(postUrl, {
      method: 'POST',
      mode: 'same-origin',
      redirect: 'manual',
      headers: {'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'},
      body: form,
      signal: AbortSignal.timeout(25000),
    });
    const bodyText = resp.type === 'opaqueredirect' ? '' : await resp.text().catch(() => '');
    const httpOk = resp.ok || resp.type === 'opaqueredirect' || (resp.status >= 300 && resp.status < 400);
    const csrfRejected = /csrf|invalid token|not authorized|permission denied/i.test(bodyText);

    await new Promise(r => setTimeout(r, 800));
    const after = await fetchSummary(offenseId);
    return {
      mode: 'close',
      offenseId,
      httpStatus: resp.status,
      redirected: resp.type === 'opaqueredirect',
      csrfRejected,
      httpOk,
      closeReasonId,
      verified: Boolean(after.isClosed),
      before,
      after,
    };
  } catch (error) {
    return {error: error.message};
  }
}
