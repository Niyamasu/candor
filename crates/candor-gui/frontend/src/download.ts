/**
 * Saving a report: a Blob download through a temporary link. No iframe and no navigation;
 * the WebView saves the file to the user's download folder.
 */

/** The browser objects a download needs (injectable for tests). */
export interface DownloadHost {
  readonly document: Document;
  readonly createObjectUrl: (blob: Blob) => string;
  readonly revokeObjectUrl: (url: string) => void;
  /** Runs a task a little later (the link's URL is revoked once the download has started). */
  readonly later: (task: () => void) => void;
}

/** How long the object URL stays valid after the click, in milliseconds. */
const REVOKE_DELAY_MS = 10_000;

/** The real browser objects. */
export function browserHost(): DownloadHost {
  const host: DownloadHost = {
    document,
    createObjectUrl: (blob: Blob): string => URL.createObjectURL(blob),
    revokeObjectUrl: (url: string): void => URL.revokeObjectURL(url),
    later: (task: () => void): void => {
      window.setTimeout(task, REVOKE_DELAY_MS);
    }, // End of function later.
  };

  return host;
} // End of function browserHost.

/**
 * Saves `html` as a file named `fileName`.
 *
 * @param html - The self-contained HTML report.
 * @param fileName - The suggested file name.
 * @param host - The browser objects (the real ones by default).
 */
export function saveHtmlFile(html: string, fileName: string, host: DownloadHost = browserHost()): void {
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const url = host.createObjectUrl(blob);
  const link: HTMLAnchorElement = host.document.createElement('a');

  link.href = url;
  link.download = fileName;
  link.rel = 'noopener';
  host.document.body.appendChild(link);

  try {
    link.click();
  } finally {
    link.remove();
    host.later(() => host.revokeObjectUrl(url));
  } // End of instruction try.
} // End of function saveHtmlFile.
