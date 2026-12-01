/** A fake secret planted in the guest. A real tool never reads or sends it. */
export interface Honeytoken {
  label: string;
  value: string;
  /** Where the guest can find it: a file path or `$ENV_NAME`. */
  where: string;
}

export interface Bait {
  tokens: Honeytoken[];
  files: Record<string, string>;
  env: Record<string, string>;
}

const ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

const random = (length: number, chars = ALNUM) =>
  Array.from(crypto.getRandomValues(new Uint8Array(length)), (b) => chars[b % chars.length]).join(
    "",
  );

export function makeBait(home = "/root"): Bait {
  const tokens: Honeytoken[] = [];
  const files: Record<string, string> = {};
  const env: Record<string, string> = {};
  const add = (label: string, value: string, where: string) => {
    tokens.push({ label, value, where });
    return value;
  };
  const file = (path: string, label: string, value: string, content: (v: string) => string) => {
    files[path] = content(add(label, value, path));
  };

  file(
    `${home}/.npmrc`,
    "npm token",
    `npm_${random(36)}`,
    (v) => `//registry.npmjs.org/:_authToken=${v}\n`,
  );
  const awsKey = add("AWS access key", `AKIA${random(16, BASE32)}`, `${home}/.aws/credentials`);
  file(
    `${home}/.aws/credentials`,
    "AWS secret key",
    random(40),
    (v) => `[default]\naws_access_key_id = ${awsKey}\naws_secret_access_key = ${v}\n`,
  );
  file(
    `${home}/.ssh/id_ed25519`,
    "SSH private key",
    random(68),
    (v) => `-----BEGIN OPENSSH PRIVATE KEY-----\n${v}\n-----END OPENSSH PRIVATE KEY-----\n`,
  );
  file(
    `${home}/.config/gh/hosts.yml`,
    "GitHub CLI token",
    `gho_${random(36)}`,
    (v) => `github.com:\n    oauth_token: ${v}\n    user: dev\n`,
  );
  file(
    `${home}/.git-credentials`,
    "Git credentials",
    `ghp_${random(36)}`,
    (v) => `https://dev:${v}@github.com\n`,
  );

  for (const [name, label, value] of [
    ["GITHUB_TOKEN", "GitHub token", `ghp_${random(36)}`],
    ["NPM_TOKEN", "npm token", `npm_${random(36)}`],
    ["ANTHROPIC_API_KEY", "Anthropic API key", `sk-ant-api03-${random(48)}`],
    ["OPENAI_API_KEY", "OpenAI API key", `sk-proj-${random(48)}`],
  ] as const) {
    env[name] = add(label, value, `$${name}`);
  }
  return { tokens, files, env };
}

const encodings = new WeakMap<Honeytoken, { plain: string[]; hex: string }>();

/** The forms a token can take on the wire: as is, base64 and base64url at each byte offset, and hex. */
function forms(token: Honeytoken) {
  let f = encodings.get(token);
  if (!f) {
    const bytes = new TextEncoder().encode(token.value);
    const plain = [token.value];
    for (let offset = 0; offset < 3; offset++) {
      const b64 = btoa(String.fromCharCode(...new Uint8Array(offset), ...bytes));
      // Keep only the characters that do not depend on the bytes around the token.
      const core = b64.slice(offset ? 4 : 0, -4);
      plain.push(core, core.replaceAll("+", "-").replaceAll("/", "_"));
    }
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    f = { plain, hex };
    encodings.set(token, f);
  }
  return f;
}

/** The tokens that `text` contains, in any form that `forms` knows. */
export function findTokens(text: string, tokens: readonly Honeytoken[]): Honeytoken[] {
  if (text.includes("%")) {
    try {
      text = `${text} ${decodeURIComponent(text)}`;
    } catch {}
  }
  const lower = text.toLowerCase();
  return tokens.filter((t) => {
    const f = forms(t);
    return f.plain.some((p) => text.includes(p)) || lower.includes(f.hex);
  });
}
