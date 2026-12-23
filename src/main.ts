/**
 * Passport Key — panel wiring.
 *
 * Six exhibits as tabs, and the student Challenge as the last tab. Each exhibit renders lazily on first activation and is
 * hidden AND EMPTY until then, which is the property the accessibility gate
 * asserts: an empty region is exactly what a scan reports as perfectly
 * accessible, so "empty" has to be the tell that a renderer threw rather than
 * a state nobody checks.
 *
 * Exhibit 1 renders at mount so first paint carries real content — the ICAO
 * specimen, its check-digit working and the MRZ_information string — rather
 * than a placeholder.
 */
import './style.css';
import { renderPrintedData } from './ui/printedData';
import { renderKeyDerivation } from './ui/keyDerivation';
import { renderHandshake } from './ui/handshake';
import { renderCounting } from './ui/counting';
import { renderOfflineSearch } from './ui/offlineSearch';
import { renderReplacement } from './ui/replacement';
import { mountPassportKeyChallenge } from './student-challenge';

type PanelName = 'printed' | 'keys' | 'handshake' | 'counting' | 'search' | 'pace' | 'challenge';

const renderers: Record<PanelName, (panel: HTMLElement) => void> = {
  printed: renderPrintedData,
  keys: renderKeyDerivation,
  handshake: renderHandshake,
  counting: renderCounting,
  search: renderOfflineSearch,
  pace: renderReplacement,
  // Drawn once, like every panel here, so a student's program survives a change of tab.
  challenge: (panel) => {
    const mountPoint = panel.querySelector<HTMLElement>('#challenge');
    if (!mountPoint) throw new Error('no mount point for the Challenge');
    mountPassportKeyChallenge(mountPoint);
  },
};

const rendered = new Set<PanelName>();

function panelOf(name: PanelName): HTMLElement {
  const node = document.getElementById(`panel-${name}`);
  if (!node) throw new Error(`no panel for ${name}`);
  return node;
}

function tabOf(name: PanelName): HTMLElement {
  const node = document.getElementById(`tab-${name}`);
  if (!node) throw new Error(`no tab for ${name}`);
  return node;
}

function ensureRendered(name: PanelName): void {
  if (rendered.has(name)) return;
  rendered.add(name);
  renderers[name](panelOf(name));
}

function activate(name: PanelName): void {
  for (const other of Object.keys(renderers) as PanelName[]) {
    const tab = tabOf(other);
    const panel = panelOf(other);
    const selected = other === name;
    tab.setAttribute('aria-selected', String(selected));
    // Only the selected tab is in the tab order; the rest are reached with
    // the arrow keys, which is the tablist pattern a screen reader expects.
    tab.setAttribute('tabindex', selected ? '0' : '-1');
    panel.hidden = !selected;
  }
  ensureRendered(name);
}

/** The Challenge link and two older names for it. Links to a shared program start with #share=. */
const CHALLENGE_HASHES = ['#challenge', '#student-adversary', '#attack-challenge'];
const isShared = (): boolean => location.hash.startsWith('#share=');
const withoutHash = (): string => `${location.pathname}${location.search}`;

/** Opening the Challenge by hand puts #challenge in the address, and any other tab takes it out. */
function activateByHand(name: PanelName): void {
  if (name === 'challenge') {
    if (location.hash !== '#challenge') history.replaceState(null, '', `${withoutHash()}#challenge`);
  } else if (isShared() || CHALLENGE_HASHES.includes(location.hash)) {
    history.replaceState(null, '', withoutHash());
  }
  activate(name);
}

/** Open the Challenge when the address asks for it. The older names become #challenge. */
function openChallengeFromHash(): boolean {
  if (!isShared() && !CHALLENGE_HASHES.includes(location.hash)) return false;
  if (!isShared() && location.hash !== '#challenge') history.replaceState(null, '', `${withoutHash()}#challenge`);
  activate('challenge');
  requestAnimationFrame(() => panelOf('challenge').scrollIntoView({ block: 'start' }));
  return true;
}

function names(): PanelName[] {
  return Object.keys(renderers) as PanelName[];
}

function wireTabs(): void {
  const all = names();
  for (const name of all) {
    const tab = tabOf(name);
    // A click also brings the panel's top to just under the sticky top bar (its scroll-margin-top).
    tab.addEventListener('click', () => {
      activateByHand(name);
      panelOf(name).scrollIntoView({ block: 'start' });
    });
    tab.addEventListener('keydown', (event: KeyboardEvent) => {
      const index = all.indexOf(name);
      let next: PanelName | null = null;
      if (event.key === 'ArrowRight') next = all[(index + 1) % all.length];
      else if (event.key === 'ArrowLeft') next = all[(index - 1 + all.length) % all.length];
      else if (event.key === 'Home') next = all[0];
      else if (event.key === 'End') next = all[all.length - 1];
      if (next === null) return;
      event.preventDefault();
      activateByHand(next);
      tabOf(next).focus();
    });
  }
}

wireTabs();
// The arrival state: exhibit 1 rendered, the others hidden and empty. A link to the Challenge opens that tab instead.
if (!openChallengeFromHash()) ensureRendered('printed');
window.addEventListener('hashchange', openChallengeFromHash);
