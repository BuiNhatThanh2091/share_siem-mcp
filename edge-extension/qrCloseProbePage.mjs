export async function qrCloseProbePage({origin, id}) {
  try {
    if (location.origin !== origin) return {error: 'ORIGIN_CHANGED'};
    const fetchText = async path => {
      const u = new URL(path, origin);
      if (u.origin !== origin) throw Error('ORIGIN_CHANGED');
      const r = await fetch(u, {method: 'GET', mode: 'same-origin', redirect: 'error', signal: AbortSignal.timeout(20000)});
      if (!r.ok) throw Error('HTTP_' + r.status);
      return r.text();
    };

    const noteHtml = await fetchText(`/console/do/sem/properties?appName=Sem&dispatch=editNotes&attribute=notes&daoName=offense&id=${encodeURIComponent(id)}`);
    const doc = new DOMParser().parseFromString(noteHtml, 'text/html');
    const forms = Array.from(doc.querySelectorAll('form')).map(f => ({
      name: f.getAttribute('name'),
      action: f.getAttribute('action'),
      method: f.getAttribute('method'),
      inputs: Array.from(f.querySelectorAll('input,textarea,select')).map(el => ({
        tag: el.tagName.toLowerCase(),
        name: el.getAttribute('name'),
        type: el.getAttribute('type'),
        value: /csrf|token/i.test(el.getAttribute('name') || '') ? '<REDACTED>' : (el.value || el.getAttribute('value') || '').slice(0, 200),
      })),
    }));

    const notesListHtml = await fetchText(`/console/do/struts2/core/summarylist?appName=Sem&noBTrail=true&pageId=NotesList&summaryId=${encodeURIComponent(id)}`);
    const nDoc = new DOMParser().parseFromString(notesListHtml, 'text/html');
    nDoc.querySelectorAll('script,style').forEach(el => el.remove());
    const notesText = nDoc.body.textContent.replace(/\s+/g, ' ').trim().slice(0, 1500);
    const deleteLinks = Array.from(nDoc.querySelectorAll('a,button')).map(el => ({
      text: el.textContent.trim().slice(0, 50),
      href: el.getAttribute('href')?.slice(0, 180),
      onclick: el.getAttribute('onclick')?.slice(0, 180),
    })).filter(x => /delete|edit|remove|note/i.test(`${x.text} ${x.href} ${x.onclick}`));

    return {id, forms, notesText, deleteLinks: deleteLinks.slice(0, 20)};
  } catch (error) {
    return {error: error.message};
  }
}
