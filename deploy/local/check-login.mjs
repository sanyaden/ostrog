// Signs a test user in to the web interface through the running Keycloak in a real browser
// (the installed Chrome, driven by Playwright) and checks that Ostrog names them as signed in.
//   node deploy/local/check-login.mjs [user] [screenshot.png]      default user: alice
// curl cannot do this: Keycloak marks its cookies Secure, which only a browser accepts on http://*.localhost.
import { chromium } from 'playwright';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const user = process.argv[2] ?? 'alice';
const realm = JSON.parse(readFileSync(new URL('./keycloak/ostrog-realm.json', import.meta.url)));
const password = realm.users.find((u) => u.username === user).credentials[0].value;

const browser = await chromium.launch({ channel: 'chrome' }) // the installed Chrome: no browser download;
const page = await browser.newPage();
try {
  await page.goto('http://localhost:8181/ui/auth/login');
  assert.match(page.url(), /^http:\/\/keycloak\.localhost:8085\/realms\/ostrog\//, 'not sent to Keycloak');
  await page.fill('#username', user);
  await page.fill('#password', password);
  await page.click('#kc-login');
  await page.waitForURL('http://localhost:8181/ui/**');
  const session = await (await page.request.get('http://localhost:8181/v1/session')).json();
  console.log(JSON.stringify(session));
  assert.ok(JSON.stringify(session).includes(`"${user}"`), `session does not name ${user}`);
  await page.waitForLoadState('networkidle');
  if (process.argv[3]) await page.screenshot({ path: process.argv[3] });
  console.log(`ok: signed in as ${user}, landed on ${page.url()}`);
} finally {
  await browser.close();
}
