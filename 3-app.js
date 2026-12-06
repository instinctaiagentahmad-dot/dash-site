const iterations = 600_000;
const encode = new TextEncoder();
const toBase64 = bytes => bytes.toBase64
  ? bytes.toBase64()
  : btoa(Array.from(bytes, byte => String.fromCharCode(byte)).join(''));
const fromBase64 = value => Uint8Array.from(atob(value), character => character.charCodeAt(0));
const base64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export function checkEnvelope(envelope) {
  if (!envelope || Object.keys(envelope).sort().join() !== 'ciphertext,iterations,iv,salt,version'
      || envelope.version !== 1 || envelope.iterations !== iterations) {
    throw new Error('Unsupported encrypted status format.');
  }
  for (const field of ['salt', 'iv', 'ciphertext']) {
    if (typeof envelope[field] !== 'string' || !base64.test(envelope[field])) {
      throw new Error('Invalid encrypted status.');
    }
  }
  if (fromBase64(envelope.salt).length !== 16 || fromBase64(envelope.iv).length !== 12
      || fromBase64(envelope.ciphertext).length < 17) {
    throw new Error('Invalid encrypted status.');
  }
}

async function deriveKey(passphrase, salt) {
  const material = await crypto.subtle.importKey('raw', encode.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
}

export async function encryptStatus(status, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt);
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encode.encode(JSON.stringify(status)));
  return { version: 1, iterations, salt: toBase64(salt), iv: toBase64(iv), ciphertext: toBase64(new Uint8Array(ciphertext)) };
}

export async function decryptStatus(envelope, passphrase) {
  checkEnvelope(envelope);
  const key = await deriveKey(passphrase, fromBase64(envelope.salt));
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64(envelope.iv) }, key, fromBase64(envelope.ciphertext),
  );
  return JSON.parse(new TextDecoder().decode(plaintext));
}

const statusStyle = {
  'not started': ['○', 'Not started', 'idle'],
  'working': ['◒', 'Working', 'active'],
  'waiting': ['‖', 'Waiting', 'waiting'],
  'waiting for Ahmad': ['‖', 'Waiting for Ahmad', 'waiting'],
  'done': ['✓', 'Done', 'done'],
  'pass': ['✓', 'Pass', 'done'],
  'fail': ['×', 'Fail', 'fail'],
  'not run': ['○', 'Not run', 'idle'],
  'unknown': ['?', 'Unknown', 'idle'],
};

function element(tag, value, className) {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = value;
  if (className) node.className = className;
  return node;
}

function chip(status) {
  const [shape, label, style] = Object.hasOwn(statusStyle, status) ? statusStyle[status] : statusStyle.unknown;
  const node = element('span', undefined, 'chip ' + style);
  const icon = element('span', shape);
  icon.setAttribute('aria-hidden', 'true');
  node.append(icon, document.createTextNode(label));
  return node;
}

function panel(title, className = '') {
  const section = element('section', undefined, 'panel ' + className);
  section.append(element('h2', title));
  return section;
}

function addList(section, entries, empty, makeRow) {
  if (!entries.length) {
    section.append(element('p', empty, 'muted'));
    return;
  }
  const list = element('ul', undefined, 'rows');
  for (const entry of entries) list.append(makeRow(entry));
  section.append(list);
}

function displayDate(value) {
  if (!value || value === 'unknown') return 'Unknown';
  const dateOnly = /^\d{4}-\d{2}-\d{2}$/.test(value);
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return 'Unknown';
  return dateOnly
    ? new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeZone: 'UTC' }).format(date)
    : new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(date);
}

function linkRow(item) {
  const row = element('li');
  const title = '#' + item.number + ' · ' + item.title;
  let url;
  try { url = new URL(item.url); } catch { /* Display the title without a link. */ }
  if (url?.origin === 'https://github.com' && !url.username && !url.password) {
    const link = element('a', title);
    link.href = url.href;
    link.rel = 'noreferrer';
    row.append(link);
  } else {
    row.append(element('strong', title));
  }
  row.append(element('p', displayDate(item.date), 'muted'));
  return row;
}

async function previewCard(item) {
  if (!['image/jpeg', 'image/webp'].includes(item.mime) || typeof item.data !== 'string'
      || item.data.length > 350_000 || !base64.test(item.data)) return;
  const image = element('img');
  image.alt = item.caption;
  image.src = 'data:' + item.mime + ';base64,' + item.data;
  try { await image.decode(); } catch { return; }
  if (image.naturalWidth > 480) return;
  const figure = element('figure');
  figure.append(image, element('figcaption', item.caption), element('p', displayDate(item.date), 'muted'));
  return figure;
}

async function render(status, dashboard) {
  const hero = element('header', undefined, 'hero');
  const title = element('div');
  title.append(element('p', 'Current episode', 'eyebrow'), element('h1', status.episode.title),
    element('p', status.episode.note));
  const lock = element('button', 'Lock dashboard', 'secondary');
  lock.type = 'button';
  lock.addEventListener('click', () => location.reload());
  hero.append(title, lock);

  const pipeline = panel('How the video gets made', 'pipeline');
  const steps = element('ol', undefined, 'steps');
  for (const [index, step] of status.pipeline.entries()) {
    const current = step.id === status.episode.currentStep;
    const card = element('li', undefined, current ? 'step current' : 'step');
    if (current) card.setAttribute('aria-current', 'step');
    card.append(element('p', String(index + 1).padStart(2, '0') + (current ? ' · Current step' : ''), 'eyebrow'),
      element('h3', step.label), element('p', step.description), chip(step.status));
    steps.append(card);
  }
  pipeline.append(steps);

  const gates = panel('Episode checks');
  addList(gates, status.gates, 'No checks listed yet.', item => {
    const row = element('li');
    const heading = element('div', undefined, 'row-heading');
    heading.append(element('strong', item.label), chip(item.status));
    row.append(heading, element('p', item.detail, 'muted'));
    if (item.metrics?.length) {
      const metrics = element('dl', undefined, 'metrics');
      for (const metric of item.metrics) {
        const pair = element('div');
        pair.append(element('dt', metric.label), element('dd', metric.value));
        metrics.append(pair);
      }
      row.append(metrics);
    }
    return row;
  });

  const agents = panel('Who’s doing what');
  addList(agents, status.agents, 'No updates yet.', item => {
    const row = element('li');
    row.append(element('strong', item.name), element('p', item.workingOn),
      element('p', 'Last updated: ' + displayDate(item.lastUpdated), 'muted'));
    return row;
  });

  const problems = panel('Problems found and fixed');
  problems.append(element('h3', 'Waiting for review'));
  addList(problems, status.problems.waiting, 'No items listed.', linkRow);
  problems.append(element('h3', 'Recent updates'));
  addList(problems, status.problems.merged, 'No updates listed.', linkRow);
  problems.append(element('h3', 'Checks that failed'));
  addList(problems, status.problems.failures, 'No failed checks recorded.', item => {
    const row = element('li');
    row.append(element('strong', item.problem), element('p', item.action));
    return row;
  });

  const previews = panel('Latest previews');
  const gallery = element('div', undefined, 'gallery');
  const thumbnails = await Promise.all(status.previews.map(previewCard));
  gallery.append(...thumbnails.filter(Boolean));
  previews.append(gallery);
  if (!gallery.childElementCount) previews.append(element('p', 'No previews yet.', 'muted'));

  const columns = element('div', undefined, 'columns');
  const left = element('div', undefined, 'stack');
  const right = element('div', undefined, 'stack');
  left.append(gates, previews);
  right.append(agents, problems);
  columns.append(left, right);
  dashboard.replaceChildren(hero, pipeline, columns);
  dashboard.hidden = false;
  lock.focus();
}

if (typeof document !== 'undefined') {
  const form = document.querySelector('#unlock');
  const input = document.querySelector('#passphrase');
  const message = document.querySelector('#unlock-message');
  const button = form.querySelector('button');
  form.addEventListener('submit', async event => {
    event.preventDefault();
    button.disabled = true;
    message.textContent = 'Opening dashboard…';
    let passphrase = input.value;
    input.value = '';
    try {
      const response = await fetch('./status.enc.json', { cache: 'no-store' });
      if (!response.ok) throw new Error('Encrypted status unavailable.');
      const envelope = await response.json();
      checkEnvelope(envelope);
      const status = await decryptStatus(envelope, passphrase);
      passphrase = '';
      await render(status, document.querySelector('#dashboard'));
      document.querySelector('#lock').hidden = true;
    } catch (error) {
      message.textContent = error.name === 'OperationError'
        ? 'That passphrase didn’t open the dashboard. Please try again.'
        : 'The dashboard couldn’t open. Check that the encrypted status file is available.';
      input.focus();
    } finally {
      passphrase = '';
      button.disabled = false;
    }
  });
}
