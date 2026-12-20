/**
 * check-dist: fails when the built frontend holds an external URL.
 *
 * Every file under `dist` (index.html and every asset) is read as text. Any absolute URL
 * (http, https, ws, wss, ftp) or protocol-relative URL (`//host...`) is a finding, except
 * http(s) URLs whose host is one of {@link ALLOWED_HOSTS}, the Tauri IPC and app origins, and
 * the exact string literals of {@link INERT_LITERALS}: identifiers inside Vue's runtime that are
 * never fetched (XML namespace names passed to createElementNS, and the prefix of the text of
 * Vue's production console errors). The same URL in any other form is still a finding.
 *
 * Usage: `node scripts/check-dist.mjs [dist folder]` (default: ../dist next to this script).
 * Exit code 0 when clean, 1 on any finding or when index.html is missing.
 */
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

/** The only hosts an http(s) URL in dist may name. */
export const ALLOWED_HOSTS = Object.freeze(['ipc.localhost', 'tauri.localhost']);

/**
 * Exact literals in Vue 3's runtime that look like URLs but are never requested, each with the
 * characters that must follow it (closing quote or template expression).
 */
export const INERT_LITERALS = Object.freeze([
  { value: 'http://www.w3.org/2000/svg', endings: ['"', "'", '`'] },
  { value: 'http://www.w3.org/1998/Math/MathML', endings: ['"', "'", '`'] },
  { value: 'http://www.w3.org/1999/xlink', endings: ['"', "'", '`'] },
  { value: 'https://vuejs.org/error-reference/#runtime-', endings: ['${'] },
]);

/** Schemes whose URLs reach the network. */
const ABSOLUTE_URL = /\b(https?|wss?|ftp):\/\/([^\s"'`<>()\\/?#]*)/giu;

/** `//host` after a quote, bracket, `=`, comma or space, where host looks like a host name. */
const PROTOCOL_RELATIVE_URL =
  /(?:^|["'`(=,\s])\/\/((?:[a-z0-9-]+\.)+[a-z]{2,}|localhost|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-f:]+\])(?=[:/"'`)\s?#]|$)/giu;

/**
 * The host of an authority (`user@host:port`), lower-cased.
 *
 * @param {string} authority - The text between `//` and the path.
 * @returns {string} The host.
 */
function hostOf(authority) {
  const withoutUser = authority.slice(authority.lastIndexOf('@') + 1);
  const withoutPort = withoutUser.replace(/:\d*$/u, '');

  return withoutPort.toLowerCase();
} // End of function hostOf.

/**
 * True when an absolute URL is allowed: http(s) to an allowed host.
 *
 * @param {string} scheme - The URL scheme, lower-cased.
 * @param {string} host - The URL host, lower-cased.
 * @returns {boolean} Whether the URL is allowed.
 */
function isAllowed(scheme, host) {
  const isHttp = scheme === 'http' || scheme === 'https';
  const isAllowedHost = ALLOWED_HOSTS.includes(host);

  return isHttp && isAllowedHost;
} // End of function isAllowed.

/**
 * True when the text at `index` is exactly one of {@link INERT_LITERALS}.
 *
 * @param {string} text - A file's content.
 * @param {number} index - Where a URL match starts.
 * @returns {boolean} Whether the match is an inert literal.
 */
function isInertLiteral(text, index) {
  return INERT_LITERALS.some((literal) => {
    const startsWithValue = text.startsWith(literal.value, index);
    const end = index + literal.value.length;
    const isClosed = startsWithValue && literal.endings.some((ending) => text.startsWith(ending, end));

    return isClosed;
  }); // End of callback some.
} // End of function isInertLiteral.

/**
 * Every external URL in a text.
 *
 * @param {string} text - A file's content.
 * @returns {Array<{ url: string, host: string, index: number }>} The findings, in order.
 */
export function findExternalUrls(text) {
  const findings = [];

  for (const match of text.matchAll(ABSOLUTE_URL)) {
    const scheme = (match[1] ?? '').toLowerCase();
    const host = hostOf(match[2] ?? '');
    const index = match.index ?? 0;
    const allowed = isAllowed(scheme, host) || isInertLiteral(text, index);

    if (!allowed) {
      findings.push({ url: match[0], host, index });
    } // End of instruction if.
  } // End of instruction for.

  for (const match of text.matchAll(PROTOCOL_RELATIVE_URL)) {
    const host = (match[1] ?? '').toLowerCase();
    const start = (match.index ?? 0) + match[0].indexOf('//');

    findings.push({ url: `//${match[1] ?? ''}`, host, index: start });
  } // End of instruction for.

  findings.sort((left, right) => left.index - right.index);

  return findings;
} // End of function findExternalUrls.

/**
 * Every file under a folder, as paths relative to it (forward slashes).
 *
 * @param {string} root - The folder.
 * @returns {Promise<string[]>} The relative file paths, sorted.
 */
async function listFiles(root) {
  const entries = await readdir(root, { recursive: true, withFileTypes: true });
  const files = entries
    .filter((entry) => entry.isFile())
    .map((entry) => {
      const parent = entry.parentPath ?? root;
      const relative = path.relative(root, path.join(parent, entry.name));

      return relative.split(path.sep).join('/');
    }); // End of callback map.

  return files.sort();
} // End of function listFiles.

/**
 * Checks a built frontend folder.
 *
 * @param {string | URL} distDir - The dist folder.
 * @returns {Promise<{ files: string[], hasIndex: boolean, findings: Array<{ file: string, url: string, host: string }> }>}
 *   The files read, whether index.html exists, and every finding.
 */
export async function checkDist(distDir) {
  const root = distDir instanceof URL ? fileURLToPath(distDir) : distDir;
  const files = await listFiles(root);
  const hasIndex = files.includes('index.html');
  const findings = [];

  for (const file of files) {
    const text = await readFile(path.join(root, file), 'utf8');

    for (const finding of findExternalUrls(text)) {
      findings.push({ file, url: finding.url, host: finding.host });
    } // End of instruction for.
  } // End of instruction for.

  return { files, hasIndex, findings };
} // End of function checkDist.

/**
 * Runs the check from the command line and sets the exit code.
 *
 * @param {string | undefined} argument - The dist folder given on the command line, if any.
 * @returns {Promise<void>}
 */
async function main(argument) {
  const defaultDir = fileURLToPath(new URL('../dist/', import.meta.url));
  const distDir = argument ?? defaultDir;
  const result = await checkDist(distDir);

  for (const finding of result.findings) {
    console.error(`external URL: ${finding.file}: ${finding.url}`);
  } // End of instruction for.

  if (!result.hasIndex) {
    console.error(`missing: ${path.join(distDir, 'index.html')}`);
  } // End of instruction if.

  const isClean = result.hasIndex && result.findings.length === 0;

  console.log(`check-dist: ${result.files.length} files, ${result.findings.length} external URLs`);
  process.exitCode = isClean ? 0 : 1;
} // End of function main.

const invokedPath = process.argv[1] === undefined ? '' : pathToFileURL(path.resolve(process.argv[1])).href;
const isEntryPoint = invokedPath.toLowerCase() === import.meta.url.toLowerCase();

if (isEntryPoint) {
  await main(process.argv[2]);
} // End of instruction if.
