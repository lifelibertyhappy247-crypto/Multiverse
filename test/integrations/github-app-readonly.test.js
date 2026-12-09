import test from "node:test";
import assert from "node:assert/strict";
import { createGitHubReadOnlyClient } from "../../src/integrations/github-app-readonly.js";

test("uses injected installation token and performs GET only", async () => {
  let seen;
  const client = createGitHubReadOnlyClient({
    getInstallationToken: async () => "test-installation-token",
    fetchImpl: async (url, options) => {
      seen = { url, options };
      return { ok: true, json: async () => ({ full_name: "sample/repo" }) };
    },
  });
  const result = await client.getRepository("sample", "repo");
  assert.equal(result.full_name, "sample/repo");
  assert.equal(seen.options.method, "GET");
  assert.equal(seen.options.headers.Authorization, "Bearer test-installation-token");
  assert.match(seen.url, /^https:\/\/api\.github\.com\/repos\/sample\/repo$/);
});

test("rejects invalid repository identifiers before making a request", async () => {
  let called = false;
  const client = createGitHubReadOnlyClient({
    getInstallationToken: async () => "token",
    fetchImpl: async () => { called = true; return { ok: true, json: async () => ({}) }; },
  });
  await assert.rejects(() => client.getRepository("../evil", "repo"), /Invalid GitHub repository owner/);
  assert.equal(called, false);
});

test("does not expose response body in API errors", async () => {
  const client = createGitHubReadOnlyClient({
    getInstallationToken: async () => "token",
    fetchImpl: async () => ({ ok: false, status: 403, text: async () => "sensitive body" }),
  });
  await assert.rejects(() => client.getRepository("sample", "repo"), (error) => {
    assert.equal(error.message, "GitHub API request failed with status 403");
    assert.equal(error.message.includes("sensitive"), false);
    return true;
  });
});

test("rejects traversal in content paths", async () => {
  const client = createGitHubReadOnlyClient({
    getInstallationToken: async () => "token",
    fetchImpl: async () => ({ ok: true, json: async () => ({}) }),
  });
  await assert.rejects(() => client.getRepositoryContents("sample", "repo", "../secrets"), /Invalid repository content path/);
});
