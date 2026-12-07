export const checkCWE798HardcodedCredential = (expressionText: string) => {
  const KNOWN_TOKEN_PREFIXES = [
    "AKIA",
    "AIza",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "-----BEGIN ",
  ];

  const PLACEHOLDER_VALUES = new Set([
    "",
    "changeme",
    "change-me",
    "secret",
    "password",
    "your-secret-here",
    "your_api_key",
    "todo",
    "test",
    "dummy",
    "example",
    "null",
    "undefined",
  ]);

  const trimmed = expressionText.trim();
  if (!trimmed) return false;

  const lower = trimmed.toLowerCase();

  if (
    PLACEHOLDER_VALUES.has(lower) ||
    (lower.startsWith("<") && lower.endsWith(">"))
  )
    return false;

  if (KNOWN_TOKEN_PREFIXES.some((pref) => trimmed.startsWith(pref)))
    return true;

  if (hasEmbeddedCredentialsInUri(trimmed)) return true;

  // Non-trivial literal assigned to a sensitive name (e.g. >= 8 chars, not just a single word like "true" or "none")
  return trimmed.length >= 8 && !/^[a-z0-9_-]{1,7}$/i.test(trimmed);
};

export const isSensitiveVariableName = (name: string) => {
  const SENSITIVE_NAME_REGEX =
    /^(?!.*(hash|salt|field|label|name|env|path|file|public_?key|pub_?key))(?:.*(?:password|passwd|pwd|secret|token|api_?key|access_?key|private_?key|signing_?key|client_?secret|auth_?key)|.*key)$/i;

  const normalized = name.replace(/^['"]|['"]$/g, "");
  return SENSITIVE_NAME_REGEX.test(normalized);
};

export const hasEmbeddedCredentialsInUri = (value: string) => {
  // Matches scheme://user:password@host where password is not empty or a template placeholder
  return /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/\s:@]+:[^/@\s]+@/.test(value);
};
