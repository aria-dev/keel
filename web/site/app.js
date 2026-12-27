'use strict';

const root = document.documentElement;
const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
const $ = (selector) => document.querySelector(selector);
const all = (selector) => [...document.querySelectorAll(selector)];

let paused = false;
const still = () => paused || reduced.matches;
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

/* Download ------------------------------------------------------------- */

const note = $('#note');
const fail = $('#fail');

async function json(path, options) {
  const response = await fetch(path, { ...options, signal: AbortSignal.timeout(10000) });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}

async function createLink(platform, button) {
  button.disabled = true;
  note.textContent = 'Preparing your link…';
  fail.textContent = '';
  try {
    const link = await json(`/api/download-link?platform=${platform}`, { method: 'POST' });
    const url = new URL(link.url, location.href);
    if (typeof link.url !== 'string' || !link.url || !['https:', 'http:'].includes(url.protocol)) {
      throw new Error('bad link');
    }
    const minutes = Math.max(1, Math.floor(link.expires_in / 60));
    note.textContent = `Your download is starting. The link expires in ${minutes} ${minutes === 1 ? 'minute' : 'minutes'}.`;
    window.location = url.href;
  } catch {
    note.textContent = '';
    fail.textContent = 'Could not create a download link. Please try again in a minute.';
  } finally {
    button.disabled = false;
  }
}

// `prefix` names the elements showing this build's details.
async function offer(platform, name, prefix) {
  const button = $(`#${platform}`);
  const unavailable = () => {
    button.textContent = `${name} build coming soon`;
    button.disabled = true;
  };
  button.addEventListener('click', () => createLink(platform, button));
  try {
    const release = await json(`/api/release?platform=${platform}`, { cache: 'no-store' });
    if (release.available !== true) return unavailable();
    $(`#${prefix}version`).textContent = release.version;
    $(`#${prefix}size`).textContent = `${(release.size / 1e6).toFixed(1)} MB`;
    $(`#${prefix}sha`).textContent = release.sha256;
    $(`#${prefix}release`).hidden = false;
    button.textContent = `Download for ${name}`;
    button.disabled = false;
  } catch {
    unavailable();
  }
}

offer('mac', 'macOS', '');
offer('windows', 'Windows', 'windows-');

/* Scroll reveals -------------------------------------------------------- */

if ('IntersectionObserver' in window) {
  root.classList.add('js');
  const seen = new IntersectionObserver((entries) => {
    entries.filter((e) => e.isIntersecting).forEach((entry, index) => {
      entry.target.style.transitionDelay = `${index * 80}ms`;
      entry.target.classList.add('in');
      // The delay is for the entrance only.
      setTimeout(() => (entry.target.style.transitionDelay = ''), 1200);
      seen.unobserve(entry.target);
    });
  }, { rootMargin: '0px 0px -8% 0px' });
  all('.reveal').forEach((element) => seen.observe(element));
}

/* Pointer effects ------------------------------------------------------- */

const tilt = $('[data-tilt]');
const stage = $('.stage');
stage.addEventListener('pointermove', (event) => {
  if (still() || event.pointerType !== 'mouse') return;
  const box = stage.getBoundingClientRect();
  const x = (event.clientX - box.left) / box.width - 0.5;
  const y = (event.clientY - box.top) / box.height - 0.5;
  tilt.style.transform = `rotateY(${x * 7}deg) rotateX(${y * -6}deg)`;
});
stage.addEventListener('pointerleave', () => (tilt.style.transform = ''));

all('.card').forEach((card) => {
  card.addEventListener('pointermove', (event) => {
    const box = card.getBoundingClientRect();
    card.style.setProperty('--x', `${event.clientX - box.left}px`);
    card.style.setProperty('--y', `${event.clientY - box.top}px`);
  });
});

/* Screenshot tour ------------------------------------------------------- */

const tabs = all('[role="tab"]');
const tour = $('.tour');
let current = 0;
let chosen = false;

function show(index) {
  current = (index + tabs.length) % tabs.length;
  tabs.forEach((tab, i) => {
    tab.setAttribute('aria-selected', String(i === current));
    tab.tabIndex = i === current ? 0 : -1;
    document.getElementById(tab.getAttribute('aria-controls')).classList.toggle('on', i === current);
  });
}

tabs.forEach((tab, index) => {
  tab.addEventListener('click', () => {
    chosen = true;
    show(index);
  });
  tab.addEventListener('keydown', (event) => {
    const next = { ArrowRight: current + 1, ArrowLeft: current - 1, Home: 0, End: tabs.length - 1 }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    chosen = true;
    show(next);
    tabs[current].focus();
  });
});

// Turns by itself until someone picks a screen; waits while being looked at closely.
setInterval(() => {
  const box = tour.getBoundingClientRect();
  const visible = box.top < window.innerHeight * 0.6 && box.bottom > window.innerHeight * 0.4;
  if (!chosen && !still() && visible && !tour.matches(':hover, :focus-within')) show(current + 1);
}, 5000);

/* Typing terminal ------------------------------------------------------- */

const screen = $('#typed');

// Each step is either typed by the "user" or printed by the "server": [class, text].
const script = [
  { print: [['dim', 'Search hosts, then press Enter to connect\n'], ['bl', '> ']] },
  { type: 'web' },
  { print: [['', '\n'], ['g', '  web-01'], ['dim', '  deploy@web-01.example.com\n\n'], ['dim', 'Connecting to deploy@web-01.example.com…\n']] },
  { prompt: true, type: 'uptime' },
  { print: [['', '\n 09:41:07 up 63 days, load average: 0.18\n']] },
  { prompt: true, type: 'systemctl is-active nginx' },
  { print: [['', '\n'], ['g', 'active\n']] },
  { prompt: true, type: 'df -h /' },
  { print: [['', '\n/dev/vda1   80G  31G  46G  '], ['y', '41%'], ['', '  /\n']] },
  { prompt: true },
];

const cursor = document.createElement('span');
cursor.className = 'cursor';

function add(style, text) {
  const span = document.createElement('span');
  span.className = style;
  span.textContent = text;
  screen.insertBefore(span, cursor);
  return span;
}

async function play(animate) {
  screen.replaceChildren(cursor);
  for (const step of script) {
    if (step.prompt) {
      add('g', 'deploy@web-01');
      add('', ':');
      add('bl', '~');
      add('', '$ ');
    }
    if (step.type) {
      const span = add('', animate ? '' : step.type);
      if (animate) {
        await sleep(450);
        for (const char of step.type) {
          if (still()) {
            span.textContent = step.type;
            break;
          }
          span.textContent += char;
          await sleep(55 + Math.random() * 70);
        }
        await sleep(300);
      }
    }
    if (step.print) {
      step.print.forEach(([style, text]) => add(style, text));
      if (animate && !still()) await sleep(500);
    }
  }
}

let playing = false;
async function loop() {
  if (playing) return;
  playing = true;
  while (!still()) {
    await play(true);
    await sleep(4000);
  }
  await play(false);
  playing = false;
}

if ('IntersectionObserver' in window) {
  const watch = new IntersectionObserver(([entry]) => {
    if (!entry.isIntersecting) return;
    watch.disconnect();
    loop();
  }, { threshold: 0.3 });
  watch.observe(screen);
} else {
  play(false);
}

/* Motion switch --------------------------------------------------------- */

const motion = $('#motion');
motion.hidden = reduced.matches;
motion.addEventListener('click', () => {
  paused = !paused;
  root.classList.toggle('still', paused);
  motion.setAttribute('aria-pressed', String(paused));
  motion.textContent = paused ? 'Play animations' : 'Pause animations';
  tilt.style.transform = '';
  all('.reveal').forEach((element) => element.classList.add('in'));
  if (!paused) loop();
});
