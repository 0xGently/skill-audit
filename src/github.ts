import { isProbablyTextPath, MAX_FILE_BYTES, MAX_FILES } from "./walk.js";
import type { ScanFile } from "./types.js";

const ALLOWED_HOSTS = new Set([
  "api.github.com",
  "raw.githubusercontent.com",
  "github.com",
  "www.github.com",
  "codeload.github.com",
]);

const SKIP_PREFIXES = [".git/", "node_modules/", ".git\\", "node_modules\\"];

export interface GitHubTarget {
  owner: string;
  repo: string;
  kind: "repo" | "tree" | "blob";
  rest: string[];
}

export interface GitHubFetchOptions {
  fetchImpl?: typeof fetch;
  token?: string;
}

export class GitHubError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GitHubError";
  }
}

export function parseGitHubUrl(input: string): GitHubTarget | null {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return null;
  }
  if (url.protocol !== "https:") {
    return null;
  }
  const host = url.hostname.toLowerCase();
  if (host !== "github.com" && host !== "www.github.com") {
    return null;
  }
  const parts = url.pathname.split("/").filter(Boolean).map(decodeURIComponent);
  if (parts.length < 2) {
    return null;
  }
  const owner = parts[0] ?? "";
  const repo = (parts[1] ?? "").replace(/\.git$/i, "");
  if (!owner || !repo) {
    return null;
  }
  if (parts.length === 2) {
    return { owner, repo, kind: "repo", rest: [] };
  }
  const mode = parts[2];
  if (mode === "tree" || mode === "blob") {
    return { owner, repo, kind: mode, rest: parts.slice(3) };
  }
  return { owner, repo, kind: "repo", rest: [] };
}

function authHeaders(token?: string): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "skill-audit",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

async function githubFetch(
  url: string,
  options: GitHubFetchOptions,
): Promise<Response> {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:" || !ALLOWED_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new GitHubError(`Refusing to fetch non-GitHub URL: ${parsed.hostname}`);
  }
  const fetchImpl = options.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15_000);
  try {
    const response = await fetchImpl(url, {
      method: "GET",
      headers: authHeaders(options.token),
      redirect: "follow",
      signal: controller.signal,
    });
    const finalUrl = response.url || url;
    const finalHost = new URL(finalUrl).hostname.toLowerCase();
    if (!ALLOWED_HOSTS.has(finalHost)) {
      throw new GitHubError(`GitHub fetch redirected to unexpected host: ${finalHost}`);
    }
    return response;
  } catch (error) {
    if (error instanceof GitHubError) {
      throw error;
    }
    const message = error instanceof Error ? error.message : String(error);
    throw new GitHubError(`GitHub request failed: ${message}`);
  } finally {
    clearTimeout(timer);
  }
}

async function readJson(response: Response, label: string): Promise<unknown> {
  if (response.status === 404) {
    throw new GitHubError(`${label} was not found (HTTP 404).`);
  }
  if (response.status === 403) {
    throw new GitHubError(
      `${label} was forbidden (HTTP 403). Set GITHUB_TOKEN if the repository is private or rate limited.`,
    );
  }
  if (!response.ok) {
    throw new GitHubError(`${label} failed with HTTP ${response.status}.`);
  }
  return (await response.json()) as unknown;
}

async function refExists(
  owner: string,
  repo: string,
  ref: string,
  options: GitHubFetchOptions,
): Promise<boolean> {
  const url = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/commits/${encodeURIComponent(ref)}`;
  const response = await githubFetch(url, options);
  if (response.status === 404) {
    return false;
  }
  if (response.status === 403) {
    throw new GitHubError(
      "GitHub API returned HTTP 403. Set GITHUB_TOKEN if the repository is private or rate limited.",
    );
  }
  return response.ok;
}

async function defaultBranch(
  owner: string,
  repo: string,
  options: GitHubFetchOptions,
): Promise<string> {
  const url = `https://api.github.com/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  const data = (await readJson(await githubFetch(url, options), "Repository")) as {
    default_branch?: string;
  };
  if (!data.default_branch) {
    throw new GitHubError("GitHub repository metadata did not include a default branch.");
  }
  return data.default_branch;
}

export async function resolveGitHubRef(
  target: GitHubTarget,
  options: GitHubFetchOptions,
): Promise<{ ref: string; path: string }> {
  if (target.kind === "repo" || target.rest.length === 0) {
    return { ref: await defaultBranch(target.owner, target.repo, options), path: "" };
  }

  for (let i = 1; i <= target.rest.length; i += 1) {
    const ref = target.rest.slice(0, i).join("/");
    const restPath = target.rest.slice(i).join("/");
    if (target.kind === "blob" && !restPath) {
      continue;
    }
    if (await refExists(target.owner, target.repo, ref, options)) {
      return { ref, path: restPath };
    }
  }
  throw new GitHubError("Could not resolve the GitHub branch, tag, or path from the URL.");
}

function skipRepoPath(repoPath: string): boolean {
  const normalized = repoPath.replace(/\\/g, "/");
  if (normalized === ".git" || normalized === "node_modules") {
    return true;
  }
  return SKIP_PREFIXES.some((prefix) => normalized.startsWith(prefix) || normalized.includes(`/${prefix}`));
}

async function fetchRawFile(
  owner: string,
  repo: string,
  ref: string,
  filePath: string,
  options: GitHubFetchOptions,
): Promise<string | null> {
  const encodedPath = filePath
    .split("/")
    .map((part) => encodeURIComponent(part))
    .join("/");
  const url = `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(ref)}/${encodedPath}`;
  const response = await githubFetch(url, options);
  if (response.status === 404) {
    return null;
  }
  if (!response.ok) {
    throw new GitHubError(`Failed to fetch ${filePath} (HTTP ${response.status}).`);
  }
  const buf = Buffer.from(await response.arrayBuffer());
  if (buf.length > MAX_FILE_BYTES) {
    return null;
  }
  if (buf.includes(0)) {
    return null;
  }
  return buf.toString("utf8");
}

interface TreeEntry {
  path?: string;
  type?: string;
  size?: number;
}

export async function fetchGitHubFiles(
  target: GitHubTarget,
  options: GitHubFetchOptions = {},
): Promise<ScanFile[]> {
  const { ref, path: targetPath } = await resolveGitHubRef(target, options);

  if (target.kind === "blob") {
    if (!targetPath) {
      throw new GitHubError("GitHub blob URL is missing a file path.");
    }
    if (!isProbablyTextPath(targetPath) || skipRepoPath(targetPath)) {
      throw new GitHubError("GitHub blob URL does not point to a scannable text file.");
    }
    const content = await fetchRawFile(target.owner, target.repo, ref, targetPath, options);
    if (content === null) {
      throw new GitHubError(`Could not read ${targetPath} from GitHub.`);
    }
    return [{ path: targetPath, content }];
  }

  const treeUrl = `https://api.github.com/repos/${encodeURIComponent(target.owner)}/${encodeURIComponent(target.repo)}/git/trees/${encodeURIComponent(ref)}?recursive=1`;
  const tree = (await readJson(await githubFetch(treeUrl, options), "Repository tree")) as {
    tree?: TreeEntry[];
    truncated?: boolean;
  };
  const entries = tree.tree ?? [];
  const prefix = targetPath ? `${targetPath.replace(/\/$/, "")}/` : "";
  const files: ScanFile[] = [];

  for (const entry of entries) {
    if (files.length >= MAX_FILES) {
      break;
    }
    if (entry.type !== "blob" || !entry.path) {
      continue;
    }
    const repoPath = entry.path;
    if (targetPath) {
      if (repoPath !== targetPath && !repoPath.startsWith(prefix)) {
        continue;
      }
    }
    if (skipRepoPath(repoPath) || !isProbablyTextPath(repoPath)) {
      continue;
    }
    if (typeof entry.size === "number" && entry.size > MAX_FILE_BYTES) {
      continue;
    }
    const content = await fetchRawFile(target.owner, target.repo, ref, repoPath, options);
    if (content === null) {
      continue;
    }
    files.push({ path: repoPath, content });
  }

  if (files.length === 0) {
    throw new GitHubError("No scannable text files were found at the GitHub target.");
  }
  return files;
}
