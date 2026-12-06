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

export const episodeSteps = {
  idea: 'Idea', script: 'Script (Gate A)', voice: 'Voice', storyboard: 'Storyboard and stills (Gate 1)',
  hook: 'Hook (Gate B)', build: 'Build', final: 'Final (Gate C)', publish: 'Publish',
};
export const readinessLabels = { tools: 'Tools', keys: 'Keys', credits: 'Credits', folders: 'Folders' };
export const episodeStates = ['locked', 'waiting for you', 'not started'];
export const readinessStates = ['ok', 'needs a look', 'not checked'];
export const budgetLabels = { cap: 'Cap', spent: 'Spent', nextEstimate: 'Next paid step estimate' };

const statusStyle = {
  'not started': ['○', 'Not started', 'idle'],
  'working': ['◒', 'Working', 'active'],
  'waiting': ['‖', 'Waiting', 'waiting'],
  'waiting for Ahmad': ['‖', 'Waiting for Ahmad', 'waiting'],
  'done': ['✓', 'Done', 'done'],
  'pass': ['✓', 'Pass', 'done'],
  'fail': ['×', 'Fail', 'fail'],
  'not run': ['○', 'Not run', 'idle'],
  'blocked': ['×', 'Blocked', 'fail'],
  'locked': ['✓', 'Locked', 'done'],
  'in progress': ['◒', 'In progress', 'active'],
  'idea': ['◇', 'Idea', 'idle'],
  'in production': ['◒', 'In production', 'active'],
  'scheduled': ['○', 'Scheduled', 'idle'],
  'planned': ['○', 'Planned', 'idle'],
  'waiting for you': ['‖', 'Waiting for you', 'waiting'],
  'ok': ['✓', 'OK', 'done'],
  'needs a look': ['‖', 'Needs a look', 'waiting'],
  'not checked': ['○', 'Not checked', 'idle'],
  'published': ['✓', 'Published', 'done'],
};

function element(tag, value, className) {
  const node = document.createElement(tag);
  if (value !== undefined) node.textContent = value;
  if (className) node.className = className;
  return node;
}

function chip(status) {
  const [shape, label, style] = Object.hasOwn(statusStyle, status) ? statusStyle[status] : statusStyle['not started'];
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
  if (!value) return 'Not decided yet';
  const dateOnly = /^\d{4}-\d{2}-\d{2}$/.test(value);
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return 'Not decided yet';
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

function thumbnail(item, alt) {
  if (!['image/jpeg', 'image/webp'].includes(item.mime) || typeof item.data !== 'string'
      || item.data.length > 350_000 || !base64.test(item.data)) return;
  const image = element('img');
  image.alt = alt;
  image.src = 'data:' + item.mime + ';base64,' + item.data;
  return image;
}

function previewCard(item) {
  const image = thumbnail(item, item.caption);
  if (!image) return;
  const figure = element('figure');
  figure.append(image, element('figcaption', item.caption), element('p', displayDate(item.date), 'muted'));
  return figure;
}

const laneLabels = { script: 'Script', audio: 'Audio', characters: 'Characters', stills: 'Stills', motion: 'Motion', qa: 'Quality check' };

function decisionBlock(decision) {
  const section = element('div', undefined, 'decision');
  const list = element('dl');
  for (const [label, value] of [
    ['Choice', decision?.choice],
    ['Options', decision?.options?.join(' / ')],
    ['Vote result', decision?.voteResult],
    ['Effect on the next episode', decision?.effectOnNext],
  ]) {
    const row = element('div');
    row.append(element('dt', label), element('dd', value ?? 'Not decided yet'));
    list.append(row);
  }
  section.append(element('h5', 'Decision'), list);
  return section;
}

function episodeProgress(details) {
  const section = element('section', undefined, 'episode-progress');
  const strip = element('ol', undefined, 'episode-steps');
  const waiting = element('ul', undefined, 'episode-waiting');
  for (const [id, label] of Object.entries(episodeSteps)) {
    const step = details?.steps?.[id];
    const row = element('li');
    row.append(element('strong', label), chip(step?.state ?? 'not started'));
    strip.append(row);
    if (step?.state === 'waiting for you') {
      const item = element('li');
      item.append(element('strong', 'Waiting for you · ' + label), element('p', step.review));
      waiting.append(item);
    }
  }
  section.append(element('h5', 'Episode steps'), strip);
  if (waiting.childElementCount) section.append(waiting);

  const money = new Intl.NumberFormat(undefined, { style: 'currency', currency: 'USD' });
  const budget = element('dl', undefined, 'metrics episode-budget');
  for (const [id, label] of Object.entries(budgetLabels)) {
    const value = details?.budget?.[id];
    const item = element('div');
    item.append(element('dt', label), element('dd', value == null ? 'Not set' : money.format(value)));
    budget.append(item);
  }
  section.append(element('h5', 'Budget'), budget);
  const { cap, spent } = details?.budget ?? {};
  if (cap > 0 && spent != null) {
    const meter = element('progress');
    meter.max = cap;
    meter.value = Math.min(spent, cap);
    meter.setAttribute('aria-label', 'Budget used');
    section.append(meter);
  }
  section.append(element('h5', 'Next thing needed'),
    element('p', details?.nextThing ?? 'Not set'));
  return section;
}

function videoCard(video) {
  const article = element('article', undefined, 'video-card');
  article.id = 'video-' + video.id;
  const heading = element('div', undefined, 'row-heading');
  heading.append(element('h4', video.title), chip(video.state));
  article.append(heading);
  if (video.targetDate) article.append(element('p', 'Target: ' + displayDate(video.targetDate), 'muted'));
  if (video.state === 'scheduled') {
    article.append(decisionBlock(video.decision));
    return article;
  }

  article.append(episodeProgress(video.production));

  const lanes = Object.entries(laneLabels).map(([id, label]) => [label, video.lanes[id]]);
  const done = lanes.filter(([, lane]) => lane.state === 'done').length;
  const progress = element('progress');
  progress.max = lanes.length;
  progress.value = done;
  progress.setAttribute('aria-label', video.title + ' progress');
  const summary = element('div', undefined, 'progress-summary');
  summary.append(progress, element('span', done + ' of ' + lanes.length + ' complete'));
  article.append(summary);

  const list = element('ul', undefined, 'lane-grid');
  for (const [label, lane] of lanes) {
    const item = element('li');
    const header = element('div', undefined, 'row-heading');
    header.append(element('strong', label), chip(lane.state));
    item.append(header, element('p', lane.next),
      element('p', 'Owner: ' + (lane.owner ?? 'Not decided yet'), 'muted lane-meta'),
      element('p', 'Changed: ' + (lane.updated ? displayDate(lane.updated) : 'Not recorded yet'), 'muted lane-meta'));
    list.append(item);
  }
  article.append(list, decisionBlock(video.decision));
  return article;
}

function seasonLadder(ladder) {
  const section = element('section', undefined, 'season-ladder');
  section.append(element('h4', 'Season ladder'));
  if (ladder.note) section.append(element('p', ladder.note));
  if (ladder.episodes.length < 20) section.append(element('p', 'Ladder target: 20 or more'));
  const list = element('ol', undefined, 'ladder-episodes');
  for (const episode of ladder.episodes) {
    const item = element('li');
    const header = element('div', undefined, 'row-heading');
    const title = 'Episode ' + episode.number + ' · ' + episode.topic;
    const name = element(episode.videoId ? 'a' : 'strong', title);
    if (episode.videoId) name.href = '#video-' + episode.videoId;
    header.append(name, chip(episode.status));
    const facts = element('dl');
    for (const [label, value] of [
      ['Decision', episode.decision?.join(' / ')],
      ['Vote result', episode.voteResult],
    ]) {
      const row = element('div');
      row.append(element('dt', label), element('dd', value ?? 'Not decided yet'));
      facts.append(row);
    }
    item.append(header, facts);
    list.append(item);
  }
  section.append(list);
  return section;
}

function creativeView(data) {
  const view = element('div', undefined, 'stack');
  const characters = panel('Characters');
  const cast = element('div', undefined, 'cast');
  for (const character of data.characters) {
    const card = element('article', undefined, 'character-card');
    const image = character.portrait && thumbnail(character.portrait, character.name);
    const portrait = element('div', undefined, 'portrait');
    if (image) portrait.append(image);
    else {
      portrait.textContent = character.name.trim().charAt(0).toUpperCase();
      portrait.setAttribute('aria-hidden', 'true');
    }
    const detail = element('div');
    detail.append(element('h3', character.name), element('p', character.description), chip(character.state));
    card.append(portrait, detail);
    cast.append(card);
  }
  characters.append(cast);
  if (!data.characters.length) characters.append(element('p', 'No characters listed yet.'));
  view.append(characters);

  const catalogue = panel('Channels and video types');
  for (const type of data.types) {
    const section = element('section', undefined, 'type');
    section.append(element('p', type.channel, 'eyebrow'), element('h3', type.name));
    const videos = data.videos.filter(video => video.typeId === type.id);
    for (const state of ['in production', 'scheduled']) {
      const group = videos.filter(video => video.state === state);
      if (group.length) section.append(...group.map(videoCard));
      else section.append(element('p', state === 'scheduled' ? 'No future videos scheduled.' : 'No videos in production.', 'muted'));
    }
    for (const ladder of (data.ladders ?? []).filter(ladder => ladder.typeId === type.id)) {
      section.append(seasonLadder(ladder));
    }
    catalogue.append(section);
  }
  if (!data.types.length) catalogue.append(element('p', 'No video types listed yet.'));
  view.append(catalogue);
  return view;
}

function teamView(data) {
  const status = data.team;
  const episode = data.videos.find(video => video.id === status.episode.videoId);
  const view = element('div', undefined, 'stack');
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
  pipeline.append(element('p', episode.title + ' · ' + status.episode.note, 'pipeline-note'), steps);

  const gates = panel('Episode checks');
  if (!status.gates.length) gates.append(element('p', 'No checks listed yet.'));
  for (const group of status.gates) {
    const heading = data.videos.find(video => video.id === group.videoId)?.title;
    gates.append(element('h3', heading, 'gate-episode'));
    addList(gates, group.checks, 'No checks listed yet.', item => {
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
  }


  const readiness = panel('Ready to work?');
  addList(readiness, Object.entries(readinessLabels), '', ([id, label]) => {
    const row = element('li', undefined, 'row-heading');
    row.append(element('strong', label), chip(status.readiness?.[id] ?? 'not checked'));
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
  const assets = data.videos.flatMap(video => video.previews.map(item => ({
    ...item, caption: video.title + ' · ' + item.caption,
  })));
  assets.sort((a, b) => (b.date ?? '').localeCompare(a.date ?? ''));
  const thumbnails = assets.map(previewCard);
  gallery.append(...thumbnails.filter(Boolean));
  previews.append(gallery);
  if (!gallery.childElementCount) previews.append(element('p', 'No previews yet.', 'muted'));

  const columns = element('div', undefined, 'columns');
  const left = element('div', undefined, 'stack');
  const right = element('div', undefined, 'stack');
  left.append(gates, previews);
  right.append(readiness, agents, problems);
  columns.append(left, right);
  view.append(pipeline, columns);
  return view;
}

function render(data, dashboard) {
  const hero = element('header', undefined, 'hero');
  const title = element('h1', 'Creative desk');
  const lock = element('button', 'Lock dashboard', 'secondary');
  lock.type = 'button';
  lock.addEventListener('click', () => location.reload());
  hero.append(title, lock);

  const nav = element('nav', undefined, 'view-switch');
  nav.setAttribute('aria-label', 'Dashboard views');
  const homeButton = element('button', 'Creative view', 'view-button');
  const teamButton = element('button', 'Team and checks', 'view-button');
  const home = creativeView(data);
  const team = teamView(data);
  home.id = 'creative-view';
  team.id = 'team-view';
  homeButton.setAttribute('aria-controls', home.id);
  teamButton.setAttribute('aria-controls', team.id);
  function select(showTeam) {
    home.hidden = showTeam;
    team.hidden = !showTeam;
    homeButton.setAttribute('aria-pressed', String(!showTeam));
    teamButton.setAttribute('aria-pressed', String(showTeam));
  }
  homeButton.addEventListener('click', () => select(false));
  teamButton.addEventListener('click', () => select(true));
  nav.append(homeButton, teamButton);
  select(false);
  dashboard.replaceChildren(hero, nav, home, team);
  dashboard.hidden = false;
  homeButton.focus();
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
      render(status, document.querySelector('#dashboard'));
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
