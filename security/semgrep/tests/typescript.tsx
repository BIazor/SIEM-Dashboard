// Test targets for security/semgrep/rules/typescript.yaml.
//
// Run them with:
//
//   semgrep --test --config security/semgrep/rules security/semgrep/tests
//
// The file is excluded from scans by .semgrepignore and is never bundled.

export function UnsafeComment({ html }: { html: string }) {
  // ruleid: aegis-xss-dangerously-set-inner-html
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

export function SafeComment({ text }: { text: string }) {
  // ok: aegis-xss-dangerously-set-inner-html
  return <div>{text}</div>;
}

export function storeToken(token: string) {
  // ruleid: aegis-localstorage-sensitive-data
  localStorage.setItem("auth_token", token);
  // ok: aegis-localstorage-sensitive-data
  localStorage.setItem("aegis.user", "{}");
}

export function runExpression(expression: string) {
  // ruleid: aegis-javascript-eval
  return eval(expression);
}
