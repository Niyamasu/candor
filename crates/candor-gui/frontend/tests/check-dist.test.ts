// @vitest-environment node
import { describe, expect, it } from 'vitest';

import { ALLOWED_HOSTS, checkDist, findExternalUrls } from '../scripts/check-dist.mjs';

/** The URLs found in a text. */
function urlsIn(text: string): string[] {
  return findExternalUrls(text).map((finding) => finding.url);
} // End of function urlsIn.

describe('findExternalUrls', () => {
  it('allows only the Tauri IPC and app hosts', () => {
    expect([...ALLOWED_HOSTS]).toEqual(['ipc.localhost', 'tauri.localhost']);
    expect(urlsIn('fetch("http://ipc.localhost/ui_text")')).toEqual([]);
    expect(urlsIn("const app = 'https://tauri.localhost/index.html';")).toEqual([]);
  });

  it('flags http, https, ws and ftp URLs to any other host', () => {
    const text = [
      '<script src="https://cdn.example.com/a.js"></script>',
      "fetch('http://example.org/x')",
      'new WebSocket(`wss://socket.example.com`)',
      "'ftp://files.example.com/f'",
    ].join('\n');

    expect(urlsIn(text)).toEqual([
      'https://cdn.example.com',
      'http://example.org',
      'wss://socket.example.com',
      'ftp://files.example.com',
    ]);
  });

  it('flags look-alike hosts, user info and ports around the allowed hosts', () => {
    expect(urlsIn('"http://ipc.localhost.evil.com/x"')).toHaveLength(1);
    expect(urlsIn('"http://ipc.localhost@evil.com/x"')).toHaveLength(1);
    expect(urlsIn('"ws://ipc.localhost/x"')).toHaveLength(1);
    expect(urlsIn('"http://IPC.LOCALHOST:80/x"')).toEqual([]);
  });

  it('flags protocol-relative URLs in HTML, CSS and JavaScript', () => {
    expect(urlsIn('<img src="//images.example.com/a.png">')).toEqual(['//images.example.com']);
    expect(urlsIn('src: url(//fonts.example.net/x.woff2);')).toEqual(['//fonts.example.net']);
    expect(urlsIn("const u = '//api.example.io/v1';")).toEqual(['//api.example.io']);
    expect(urlsIn('"//10.0.0.11/share"')).toEqual(['//10.0.0.11']);
  });

  it('does not take a comment or a path for a protocol-relative URL', () => {
    expect(urlsIn('a = 1; // just a comment')).toEqual([]);
    expect(urlsIn('"./assets/app.js" and "a//b"')).toEqual([]);
  });

  it("allows Vue's inert literals only in their exact form", () => {
    expect(urlsIn('mg=`http://www.w3.org/2000/svg`,hg="http://www.w3.org/1998/Math/MathML"')).toEqual([]);
    expect(urlsIn("p_='http://www.w3.org/1999/xlink'")).toEqual([]);
    expect(urlsIn('o=`https://vuejs.org/error-reference/#runtime-${r}`')).toEqual([]);
    expect(urlsIn('"http://www.w3.org/2000/svg/evil.js"')).toHaveLength(1);
    expect(urlsIn('"http://www.w3.org/"')).toHaveLength(1);
    expect(urlsIn('"https://vuejs.org/guide"')).toHaveLength(1);
  });
});

describe('checkDist', () => {
  it('passes a clean folder with index.html', async () => {
    const result = await checkDist(new URL('./fixtures/dist-clean/', import.meta.url));

    expect(result.hasIndex).toBe(true);
    expect(result.files).toEqual(['assets/app.js', 'index.html']);
    expect(result.findings).toEqual([]);
  });

  it('reports every external URL with its file', async () => {
    const result = await checkDist(new URL('./fixtures/dist-external/', import.meta.url));
    const found = result.findings.map((finding) => `${finding.file} ${finding.url}`);

    expect(found).toEqual(['assets/style.css //fonts.example.net', 'index.html https://cdn.example.com']);
  });

  it('notices a missing index.html', async () => {
    const result = await checkDist(new URL('./fixtures/dist-no-index/', import.meta.url));

    expect(result.hasIndex).toBe(false);
    expect(result.findings).toEqual([]);
  });
});
