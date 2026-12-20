/** Types of check-dist.mjs for the TypeScript tests. */

/** The only hosts an http(s) URL in dist may name. */
export declare const ALLOWED_HOSTS: readonly string[];

/** Exact Vue runtime literals that are never requested, with the characters that must follow. */
export declare const INERT_LITERALS: ReadonlyArray<{
  readonly value: string;
  readonly endings: readonly string[];
}>;

/** One external URL found in a text. */
export interface UrlFinding {
  readonly url: string;
  readonly host: string;
  readonly index: number;
}

/** One external URL found in a dist file. */
export interface FileFinding {
  readonly file: string;
  readonly url: string;
  readonly host: string;
}

/** What {@link checkDist} found. */
export interface DistCheck {
  readonly files: string[];
  readonly hasIndex: boolean;
  readonly findings: FileFinding[];
}

/** Every external URL in a text. */
export declare function findExternalUrls(text: string): UrlFinding[];

/** Checks a built frontend folder. */
export declare function checkDist(distDir: string | URL): Promise<DistCheck>;
