/**
 * Read-only GitHub App adapter boundary.
 *
 * The host application supplies a trusted installation-token provider. This
 * adapter never creates, stores, refreshes, or logs GitHub credentials.
 */

const API_ROOT = "https://api.github.com";

function validateRepo(owner, repo) {
  for (const [name, value] of [["owner", owner], ["repo", repo]]) {
    if (typeof value !== "string" || !/^[A-Za-z0-9_.-]+$/.test(value) || value === "." || value === "..") {
      throw new TypeError(`Invalid GitHub repository ${name}`);
    }
  }
}

export function createGitHubReadOnlyClient({ getInstallationToken, fetchImpl = globalThis.fetch }) {
  if (typeof getInstallationToken !== "function") {
    throw new TypeError("getInstallationToken must be provided by the host application");
  }
  if (typeof fetchImpl !== "function") throw new TypeError("A fetch implementation is required");

  async function request(path) {
    const token = await getInstallationToken();
    if (typeof token !== "string" || !token.trim()) {
      throw new Error("GitHub App installation token unavailable");
    }

    const response = await fetchImpl(`${API_ROOT}${path}`, {
      method: "GET",
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${token}`,
        "X-GitHub-Api-Version": "2022-11-28",
      },
      redirect: "error",
    });
    if (!response.ok) {
      // Do not include response bodies or authorization data in thrown errors.
      throw new Error(`GitHub API request failed with status ${response.status}`);
    }
    return response.json();
  }

  return Object.freeze({
    async getRepository(owner, repo) {
      validateRepo(owner, repo);
      return request(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`);
    },
    async getRepositoryContents(owner, repo, path = "") {
      validateRepo(owner, repo);
      if (typeof path !== "string" || path.startsWith("/") || path.split("/").includes("..")) {
        throw new TypeError("Invalid repository content path");
      }
      const suffix = path ? `/${path.split("/").map(encodeURIComponent).join("/")}` : "";
      return request(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents${suffix}`);
    },
  });
}
