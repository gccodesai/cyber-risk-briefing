// Results are only accepted from our own workflow. GitHub gives each run a short-lived signed token
// that says which repository, workflow and branch it is, so there is no shared password to leak.
const ISSUER = "https://token.actions.githubusercontent.com";
const AUDIENCE = "cyber-risk-briefing";
const REPO = "gccodesai/cyber-risk-briefing";
const WORKFLOW = `${REPO}/.github/workflows/request.yml@refs/heads/main`;

const bytes = (part) => Uint8Array.from(atob(part.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const parsed = (part) => JSON.parse(new TextDecoder().decode(bytes(part)));

async function githubKeys() {
  const resp = await fetch(`${ISSUER}/.well-known/jwks`, { cf: { cacheTtl: 3600 } });
  if (!resp.ok) throw new Error(`keys: ${resp.status}`);
  return (await resp.json()).keys;
}

export async function verifyWorkflow(token, { keys = githubKeys, now = Date.now() } = {}) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return false;
    const head = parsed(parts[0]), claims = parsed(parts[1]), seconds = now / 1000;
    if (head.alg !== "RS256") return false;
    if (claims.iss !== ISSUER || claims.aud !== AUDIENCE || claims.repository !== REPO
        || claims.workflow_ref !== WORKFLOW || claims.event_name !== "workflow_dispatch") return false;
    if (!(claims.exp > seconds) || !(claims.nbf <= seconds + 60)) return false;
    const jwk = (await keys()).find((k) => k.kid === head.kid && k.kty === "RSA");
    if (!jwk) return false;
    const key = await crypto.subtle.importKey("jwk", { kty: "RSA", n: jwk.n, e: jwk.e }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, bytes(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
  } catch (err) {
    console.error(`Could not check a result's identity: ${err.message}`);
    return false;
  }
}
