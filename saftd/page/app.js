'use strict';
// saftd's local page: audits SAF-T (PT) 1.04_01 XML files on this computer only.
// Raw file bytes are sent base64-encoded so Windows-1252 / ISO-8859-1 ERP exports never lose bytes.
// Every string inserted into the DOM goes in as plain text, never as markup.

const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => {
  const e = document.createElement(tag);
  if (text != null) e.textContent = text;
  if (cls) e.className = cls;
  return e;
};

const BASES = {
  C: 'C · Contabilidade',
  E: 'E · Faturação emitida por terceiros',
  F: 'F · Faturação',
  I: 'I · Integrado (contabilidade e faturação)',
  P: 'P · Faturação parcial',
  R: 'R · Recibos',
  S: 'S · Autofaturação',
  T: 'T · Documentos de transporte',
};

const MAX_XML_BYTES = 16 * 1024 * 1024;
let ended = false;
let lastFile = null; // {name, xmlBase64}
let pubKeyBase64 = '';

function quoted(path) {
  if (/^[\w/.:-]+$/.test(path) || /^([A-Za-z]:\\|\\\\)[\w\\/.:-]+$/.test(path)) return path;
  if (/^[A-Za-z]:\\/.test(path) || path.startsWith('\\\\')) return '"' + path + '"';
  return "'" + path.replace(/'/g, "'\\''") + "'";
}

function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 8192;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

async function appPost(path, payload) {
  return fetch(path, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Saftd-App': '1',
    },
    cache: 'no-store',
    body: JSON.stringify(payload),
  });
}

async function loadState() {
  if (ended) return;
  try {
    const r = await fetch('/app/state', {cache: 'no-store'});
    if (!r.ok) throw new Error(String(r.status));
    const st = await r.json();
    $('version').textContent = 'saftd ' + st.saftd;
    $('desktop').textContent = JSON.stringify({mcpServers: {saft: {command: st.program, args: ['mcp']}}}, null, 2);
    $('code').textContent = 'claude mcp add saft -- ' + quoted(st.program) + ' mcp';
    $('codex').textContent = 'codex mcp add saft -- ' + quoted(st.program) + ' mcp';
    $('offline').hidden = true;
  } catch (e) {
    $('offline').hidden = false;
  }
}

function setStatus(text, kind) {
  const box = $('status');
  if (!text) {
    box.hidden = true;
    return;
  }
  box.textContent = text;
  box.className = 'notice' + (kind ? ' ' + kind : '');
  box.hidden = false;
}

function addMetric(dl, label, value) {
  const wrap = el('div', null, 'metric');
  wrap.append(el('dt', label), el('dd', String(value)));
  dl.append(wrap);
}

function renderReport(fileName, data) {
  $('filename').textContent = fileName;
  const badge = $('badge');
  const totalErrs = (data.problems ? data.problems.length : 0) +
    (data.reconciliationIssues ? data.reconciliationIssues.length : 0) +
    (data.hashes && data.hashes.problems ? data.hashes.problems.length : 0);
  if (data.valid) {
    badge.textContent = data.hashes ? 'Válido (estrutura e assinaturas)' : 'Válido (sem verificação de assinaturas)';
    badge.className = 'badge ok';
  } else {
    badge.textContent = totalErrs === 1 ? '1 problema encontrado' : totalErrs + ' problemas encontrados';
    badge.className = 'badge bad';
  }

  const s = data.summary || {};
  const dl = $('metrics');
  dl.replaceChildren();
  addMetric(dl, 'Empresa', s.companyName || '—');
  addMetric(dl, 'NIF', s.taxRegistrationNumber || '—');
  addMetric(dl, 'Tipo SAF-T', BASES[s.taxAccountingBasis] || s.taxAccountingBasis || '—');
  addMetric(dl, 'Ano fiscal', s.fiscalYear || '—');
  addMetric(dl, 'Período', (s.startDate || '—') + ' a ' + (s.endDate || '—'));
  addMetric(dl, 'Clientes / Fornecedores', (s.customers || 0) + ' / ' + (s.suppliers || 0));
  addMetric(dl, 'Produtos / Contas SNC', (s.products || 0) + ' / ' + (s.accounts || 0));
  if (s.movementOfGoods) addMetric(dl, 'Documentos de transporte', s.movementOfGoods);

  // Hash chain card
  const hCard = $('hashes-card');
  if (data.hashes) {
    const h = data.hashes;
    const hBadge = $('hash-badge');
    hBadge.textContent = h.valid ? 'Cadeia de assinaturas válida' : 'Falha na cadeia de assinaturas';
    hBadge.className = 'badge ' + (h.valid ? 'ok' : 'bad');
    const hdl = $('hash-metrics');
    hdl.replaceChildren();
    addMetric(hdl, 'Documentos verificados', h.checked);
    addMetric(hdl, 'Documentos ignorados (Hash=0)', h.skipped);
    addMetric(hdl, 'Problemas de assinatura', (h.problems || []).length);
    const hWrap = $('hash-problems-wrap');
    const hBody = $('hash-problems-body');
    hBody.replaceChildren();
    if (h.problems && h.problems.length > 0) {
      for (const p of h.problems) {
        const tr = el('tr');
        tr.append(el('td', p.field || '—', 'mono'), el('td', p.message));
        hBody.append(tr);
      }
      hWrap.hidden = false;
    } else {
      hWrap.hidden = true;
    }
    hCard.hidden = false;
  } else {
    hCard.hidden = true;
  }

  // Commercial sections
  const secCard = $('sections-card');
  const secBody = $('sections-body');
  secBody.replaceChildren();
  const sections = [
    ['Faturas de venda (4.1)', s.salesInvoices],
    ['Documentos de conferência (4.3)', s.workingDocuments],
    ['Recibos (4.4)', s.payments],
  ].filter(([, rep]) => rep != null);
  if (sections.length > 0) {
    for (const [label, rep] of sections) {
      const tr = el('tr');
      tr.append(
        el('td', label),
        el('td', String(rep.declaredEntries)),
        el('td', String(rep.actualEntries)),
        el('td', rep.totalNet + ' €', 'mono'),
        el('td', rep.totalTax + ' €', 'mono'),
        el('td', rep.totalGross + ' €', 'mono'),
        el('td', rep.computedDebit + ' / ' + rep.computedCredit + ' €', 'mono'),
      );
      secBody.append(tr);
    }
    secCard.hidden = false;
  } else {
    secCard.hidden = true;
  }

  // VAT breakdown
  const vatCard = $('vat-card');
  const vatBody = $('vat-body');
  vatBody.replaceChildren();
  if (s.vatBreakdown && s.vatBreakdown.length > 0) {
    for (const row of s.vatBreakdown) {
      const tr = el('tr');
      tr.append(
        el('td', row.region, 'mono'),
        el('td', row.taxType, 'mono'),
        el('td', row.taxCode, 'mono'),
        el('td', row.rate, 'mono'),
        el('td', row.debitBase + ' €', 'mono'),
        el('td', row.creditBase + ' €', 'mono'),
        el('td', row.netBase + ' €', 'mono'),
      );
      vatBody.append(tr);
    }
    vatCard.hidden = false;
  } else {
    vatCard.hidden = true;
  }

  // Validation problems
  const pCard = $('problems-card');
  const pBody = $('problems-body');
  pBody.replaceChildren();
  if (data.problems && data.problems.length > 0) {
    $('problems-title').textContent = data.problems.length === 1
      ? '1 problema de validação'
      : data.problems.length + ' problemas de validação';
    for (const p of data.problems) {
      const tr = el('tr');
      tr.append(el('td', p.field || '—', 'mono'), el('td', p.message));
      pBody.append(tr);
    }
    pCard.hidden = false;
  } else {
    pCard.hidden = true;
  }

  // Reconciliation issues
  const rCard = $('recon-card');
  const rBody = $('recon-body');
  rBody.replaceChildren();
  if (data.reconciliationIssues && data.reconciliationIssues.length > 0) {
    $('recon-title').textContent = data.reconciliationIssues.length === 1
      ? '1 divergência de reconciliação'
      : data.reconciliationIssues.length + ' divergências de reconciliação';
    for (const p of data.reconciliationIssues) {
      const tr = el('tr');
      tr.append(el('td', p.field || '—', 'mono'), el('td', p.message));
      rBody.append(tr);
    }
    rCard.hidden = false;
  } else {
    rCard.hidden = true;
  }

  $('result').hidden = false;
}

async function runInspect() {
  if (!lastFile) return;
  const payload = {xmlBase64: lastFile.xmlBase64};
  const pub = $('pubkey').value.trim();
  const anchorsText = $('anchors').value.trim();
  const allowUncert = $('allow-uncertified').checked;

  if (pubKeyBase64) payload.publicKeyBase64 = pubKeyBase64;
  else if (pub) payload.publicKeyPEM = pub;
  if (anchorsText) {
    try {
      const parsed = JSON.parse(anchorsText);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('object');
      }
      payload.initialHashes = parsed;
    } catch (e) {
      setStatus('As âncoras iniciais devem ser um objeto JSON válido, por exemplo {"FT A2026": "hash"}.', 'bad');
      return;
    }
  }
  if (allowUncert) payload.allowUncertified = true;

  setStatus('A auditar ' + lastFile.name + '…', '');
  try {
    const r = await appPost('/app/saft/inspect', payload);
    const j = await r.json().catch(() => ({}));
    if (!r.ok) {
      $('result').hidden = true;
      setStatus(j.detail || 'Não foi possível auditar o ficheiro SAF-T (erro ' + r.status + ').', 'bad');
      return;
    }
    setStatus('', '');
    renderReport(lastFile.name, j);
    $('recheck').hidden = false;
    $('offline').hidden = true;
  } catch (e) {
    $('result').hidden = true;
    setStatus('O saftd não respondeu.', 'bad');
    $('offline').hidden = false;
  }
}

async function handleFile(file) {
  if (!file) return;
  if (file.size > MAX_XML_BYTES) {
    $('result').hidden = true;
    setStatus('O ficheiro ultrapassa o limite de 16 MiB da página. Para ficheiros maiores, use «saftd check --max-bytes 268435456 ficheiro.xml».', 'bad');
    return;
  }
  setStatus('A ler ' + file.name + '…', '');
  try {
    const buf = await file.arrayBuffer();
    lastFile = {name: file.name, xmlBase64: bytesToBase64(new Uint8Array(buf))};
    await runInspect();
  } catch (e) {
    setStatus('Não foi possível ler o ficheiro selecionado.', 'bad');
  }
}

const dropzone = $('dropzone');
const fileInput = $('file');

$('pick').addEventListener('click', (ev) => {
  ev.stopPropagation();
  fileInput.click();
});
dropzone.addEventListener('click', () => fileInput.click());
dropzone.addEventListener('dragover', (ev) => {
  ev.preventDefault();
  dropzone.classList.add('drag');
});
dropzone.addEventListener('dragleave', () => dropzone.classList.remove('drag'));
dropzone.addEventListener('drop', (ev) => {
  ev.preventDefault();
  dropzone.classList.remove('drag');
  if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0]) {
    handleFile(ev.dataTransfer.files[0]);
  }
});
fileInput.addEventListener('change', () => {
  if (fileInput.files && fileInput.files[0]) {
    handleFile(fileInput.files[0]);
    fileInput.value = '';
  }
});

const keyInput = $('pubkey-file');
$('pick-key').addEventListener('click', () => keyInput.click());
$('clear-key').addEventListener('click', () => {
  pubKeyBase64 = '';
  $('pubkey').value = '';
  $('pubkey-name').textContent = '';
  $('anchors').value = '';
  $('allow-uncertified').checked = false;
});
keyInput.addEventListener('change', async () => {
  const f = keyInput.files && keyInput.files[0];
  if (f) {
    const buf = new Uint8Array(await f.arrayBuffer());
    const text = new TextDecoder('utf-8', {fatal: false}).decode(buf);
    if (text.includes('-----BEGIN ')) {
      pubKeyBase64 = '';
      $('pubkey').value = text;
      $('pubkey-name').textContent = f.name + ' (PEM)';
    } else {
      pubKeyBase64 = bytesToBase64(buf);
      $('pubkey').value = '';
      $('pubkey-name').textContent = f.name + ' (DER binário carregado)';
    }
    keyInput.value = '';
  }
});
$('pubkey').addEventListener('input', () => {
  if ($('pubkey').value.trim()) {
    pubKeyBase64 = '';
    $('pubkey-name').textContent = '';
  }
});
$('recheck').addEventListener('click', () => runInspect());

$('quit').addEventListener('click', async () => {
  if (!confirm('Terminar o saftd? Deixa de responder a esta página e à sua IA.')) return;
  try {
    const r = await appPost('/app/quit', {});
    if (r.ok) {
      ended = true;
      $('work').hidden = true;
      $('quit').hidden = true;
      $('ended').hidden = false;
    }
  } catch (e) {
    $('offline').hidden = false;
  }
});

for (const b of document.querySelectorAll('[data-copy]')) {
  b.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText($(b.dataset.copy).textContent);
      b.textContent = 'Copiado';
      setTimeout(() => { b.textContent = 'Copiar'; }, 2000);
    } catch (e) { /* text stays selectable */ }
  });
}

loadState();
