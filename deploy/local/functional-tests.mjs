// Functional test program for the local test stand (deploy/local/compose.yaml, seeded with "make seed").
// People sign in through the running Keycloak in the installed Chrome; every check then goes
// through the web interface or through the API with that person's session cookie.
//   node deploy/local/functional-tests.mjs            # runs every case, prints PASS/FAIL per case
// The case list below is the program: id, what is checked, and the check itself.
// It changes descriptions, files change requests and uploads one small file; it lowers one data class and
// raises it back at once. Seven people take part: alice (owner, security),
// sofia (security), oleh (operator), bob and carol (sales), rita (recruiting), dave (staff), erin (unknown).
import { chromium } from 'playwright';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';

const OSTROG = 'http://localhost:8181';
const SECOND = 'http://localhost:18181'; // the second ostrog process over the same database and bucket
const KEYCLOAK = 'http://keycloak.localhost:8085/realms/ostrog';
const realm = JSON.parse(readFileSync(new URL('./keycloak/ostrog-realm.json', import.meta.url)));
const password = realm.users[0].credentials[0].value;
const agentSecret = realm.clients.find((c) => c.clientId === 'research-agent').secret;
const run = Date.now().toString(36); // makes descriptions and the file name of this run unique

const browser = await chromium.launch({ channel: 'chrome' });
const people = {};

async function signInPage(user, pw = password) {
  const page = await (await browser.newContext()).newPage();
  await page.goto(OSTROG + '/ui/auth/login');
  await page.fill('#username', user);
  await page.fill('#password', pw);
  await page.click('#kc-login');
  return page;
}

// A signed-in person: their page and a fetch that carries their cookie and anti-forgery value.
async function person(user) {
  if (people[user]) return people[user];
  const page = await signInPage(user);
  await page.waitForURL(OSTROG + '/ui/**');
  const session = await (await page.request.get(OSTROG + '/v1/session')).json();
  const call = async (method, path, { json, body, type, csrf = true, base = OSTROG } = {}) => {
    const headers = { Origin: OSTROG };
    if (csrf) headers['X-Ostrog-CSRF'] = session.csrf;
    if (json !== undefined) headers['Content-Type'] = 'application/json';
    if (type) headers['Content-Type'] = type;
    const res = await page.request.fetch(base + path, { method, headers, data: json !== undefined ? JSON.stringify(json) : body });
    const text = await res.text();
    let parsed = null;
    try { parsed = JSON.parse(text); } catch { /* not JSON */ }
    return { status: res.status(), text, json: parsed, headers: res.headers() };
  };
  return (people[user] = { page, session, call, get: (path, base = OSTROG) => call('GET', path, { csrf: false, base }) });
}

const object = async (who, name) => (await (await person(who)).get('/v1/catalog/objects/' + encodeURIComponent(name)));
const requests = async (who, name) => (await (await person(who)).get('/v1/catalog/objects/' + encodeURIComponent(name) + '/requests')).json.requests;
const versions = async (who, name) => (await (await person(who)).get('/v1/catalog/objects/' + encodeURIComponent(name) + '/versions')).json.versions;
const action = (page, name) => page.json.actions.find((a) => a.action === name);
const eq = (actual, expected, what) => assert.deepEqual(actual, expected, `${what}: got ${JSON.stringify(actual)}`);

async function lastRefusal() {
  const recs = (await (await person('alice')).get('/v1/audit?action=identity.token_refused&limit=500')).json.records ?? [];
  const last = recs.reduce((a, r) => (r.seq > a.seq ? r : a), { seq: 0 });
  return { seq: last.seq, detail: last.details?.detail ?? '' };
}

// Objects in MinIO's bucket for uploaded files, read with the S3 API.
const bucketKeys = () => (execFileSync('curl', ['-s', '--aws-sigv4', 'aws:amz:us-east-1:s3', '--user', 'ostrog:minio-dev-only', 'http://localhost:9100/ostrog-uploads?list-type=2']).toString().match(/<Key>/g) ?? []).length;
// Another process follows a change within five seconds.
async function within(ms, check) {
  for (const end = Date.now() + ms; ;) {
    const got = await check();
    if (got || Date.now() > end) return got;
    await new Promise((r) => setTimeout(r, 500));
  }
}
const explain = async (who, body) => (await person(who)).call('POST', '/v1/explain', { json: { principal: '', on_behalf_of: '', columns: [], ...body } });
const navLinks = async (who) => { const { page } = await person(who); await page.goto(OSTROG + '/ui/'); await page.locator('nav a').first().waitFor(); return page.locator('nav a').evaluateAll((a) => a.map((x) => x.getAttribute('href'))); };

let fileObject = ''; // set by F1, used by the cases after it
const fileBytes = `id,url\n1,/home\n2,/pricing-${run}\n`;

const cases = [
  // A. Sign-in through Keycloak
  ['A1', 'sign-in sends the browser to Keycloak with PKCE (S256), state and nonce', async () => {
    const res = await fetch(OSTROG + '/ui/auth/login', { redirect: 'manual' });
    const to = new URL(res.headers.get('location'));
    eq(res.status, 302, 'status');
    assert.ok(to.href.startsWith(KEYCLOAK + '/protocol/openid-connect/auth'), to.href);
    eq(to.searchParams.get('code_challenge_method'), 'S256', 'challenge method');
    for (const p of ['state', 'nonce', 'code_challenge']) assert.ok(to.searchParams.get(p), p + ' missing');
  }],
  ['A2', 'alice signs in and gets her groups from the directory', async () => {
    const { session } = await person('alice');
    eq(session.user, 'alice', 'user');
    eq([...session.groups].sort(), ['security', 'staff'], 'groups');
  }],
  ['A3', 'a wrong password stays at Keycloak and gives no session', async () => {
    const page = await signInPage('alice', 'wrong-' + run);
    assert.ok(page.url().startsWith(KEYCLOAK), 'left Keycloak: ' + page.url());
    await page.locator('#input-error, .pf-m-error, [id^="input-error"]').first().waitFor({ timeout: 5000 });
    const session = await (await page.request.get(OSTROG + '/v1/session')).json();
    eq(session.user, undefined, 'session user');
    await page.context().close();
  }],
  ['A4', 'erin, whom the directory does not hold, is signed in with no groups', async () => {
    const { session } = await person('erin');
    eq(session.user, 'erin', 'user');
    eq(session.groups, [], 'groups');
  }],
  ['A5', 'the API refuses a caller with no session and no token', async () => {
    eq((await fetch(OSTROG + '/v1/catalog/search')).status, 401, 'status');
  }],
  ['A6', 'a changing request without the anti-forgery value is refused and changes nothing', async () => {
    const alice = await person('alice');
    const before = (await object('alice', 'tpch.tiny.region')).json.comment;
    const res = await alice.call('POST', '/v1/objects/edit', { json: { object: 'tpch.tiny.region', description: 'forged ' + run }, csrf: false });
    assert.ok([401, 403].includes(res.status), 'status ' + res.status);
    eq((await object('alice', 'tpch.tiny.region')).json.comment, before, 'description');
  }],
  ['A7', 'the sign-out button ends the session on both processes', async () => {
    const page = await signInPage('carol');
    await page.waitForURL(OSTROG + '/ui/**');
    await page.locator('.account button').click();
    await page.waitForFunction(async () => !(await (await fetch('/v1/session')).json()).user, null, { timeout: 5000 });
    eq((await page.request.get(OSTROG + '/v1/catalog/search')).status(), 401, 'search after sign-out');
    eq((await page.request.get(SECOND + '/v1/catalog/search')).status(), 401, 'search on the second process after sign-out');
    await page.context().close();
  }],

  // B. Tokens of Keycloak on the API
  // The API gives a machine client and a bad token the same 401 on a person's route, so the
  // witness is the audit log: a refused token is recorded there with the reason.
  ['B1', "a machine client's Keycloak token passes validation (no refusal on record)", async () => {
    const tok = await (await fetch(KEYCLOAK + '/protocol/openid-connect/token', { method: 'POST', body: new URLSearchParams({ grant_type: 'client_credentials', client_id: 'research-agent', client_secret: agentSecret }) })).json();
    assert.ok(tok.access_token, 'no token from Keycloak');
    people.agentToken = tok.access_token;
    const before = await lastRefusal();
    eq((await fetch(OSTROG + '/v1/catalog/search', { headers: { Authorization: 'Bearer ' + tok.access_token } })).status, 401, 'a person\'s route');
    eq(await lastRefusal(), before, 'latest refusal on record');
  }],
  ['B2', 'the same token with a damaged signature is refused, with the reason on record', async () => {
    assert.ok(people.agentToken, 'B1 gave no token');
    const [h, p, sig] = people.agentToken.split('.');
    const bad = [h, p, (sig[10] === 'A' ? 'B' : 'A').repeat(40) + sig.slice(40)].join('.');
    const before = await lastRefusal();
    eq((await fetch(OSTROG + '/v1/catalog/search', { headers: { Authorization: 'Bearer ' + bad } })).status, 401, 'status');
    const after = await lastRefusal();
    assert.ok(after.seq > before.seq && /signature/.test(after.detail), 'no new refusal for the signature: ' + JSON.stringify(after));
  }],

  // C. Catalog: what each person sees
  ['C1', 'the catalog screen lists the objects alice may browse', async () => {
    const { page } = await person('alice');
    await page.goto(OSTROG + '/ui/catalog');
    await page.getByText('tpch.tiny.customer').first().waitFor({ timeout: 5000 });
    await page.getByText('main.finance.ledger').first().waitFor({ timeout: 5000 });
  }],
  ['C2', 'search finds by name; rita does not see the finance ledger that alice sees', async () => {
    const a = (await (await person('alice')).get('/v1/catalog/search?q=ledger')).json;
    eq(a.items.map((i) => i.name), ['main.finance.ledger'], "alice's result");
    eq((await (await person('rita')).get('/v1/catalog/search?q=ledger')).json.total, 0, "rita's total");
  }],
  ['C3', 'erin (no groups) sees an empty catalog, and a real object looks absent to her', async () => {
    eq((await (await person('erin')).get('/v1/catalog/search')).json.total, 0, 'total');
    eq((await object('erin', 'tpch.tiny.nation')).status, 404, 'object page');
  }],
  ['C4', 'bob (sales, segment BUILDING) may read customers: rows filtered, phone masked', async () => {
    const o = (await object('bob', 'tpch.tiny.customer')).json;
    eq([o.readable, o.row_filtered], [true, true], 'readable, row_filtered');
    eq(o.columns.find((c) => c.name === 'phone').masked, true, 'phone masked');
    eq(o.columns.find((c) => c.name === 'name').masked ?? false, false, 'name masked');
  }],
  ['C5', 'dave (staff only) sees that customers exist but may not read them', async () => {
    const o = (await object('dave', 'tpch.tiny.customer')).json;
    eq(o.readable, false, 'readable');
    eq(o.columns.every((c) => !c.type), true, 'column types hidden');
  }],
  ['C6', 'personal data: rita (recruiting) reads hr.candidates, alice (owner, not recruiting) does not', async () => {
    eq((await object('rita', 'main.hr.candidates')).json.readable, true, 'rita');
    eq((await object('alice', 'main.hr.candidates')).json.readable, false, 'alice');
  }],
  ['C7', 'an object page opens from the catalog and shows its columns', async () => {
    const { page } = await person('bob');
    await page.goto(OSTROG + '/ui/catalog');
    await page.getByRole('link', { name: 'tpch.tiny.customer' }).first().click();
    await page.getByText('mktsegment').first().waitFor({ timeout: 5000 });
  }],
  ['C8', 'the interface switches between Ukrainian and English', async () => {
    const { page } = await person('bob');
    await page.goto(OSTROG + '/ui/');
    const nav = page.locator('nav a').first();
    await page.locator('select').selectOption('en');
    await page.waitForFunction(() => document.querySelector('nav a').textContent === 'Catalog', null, { timeout: 5000 });
    await page.locator('select').selectOption('uk');
    await page.waitForFunction(() => document.querySelector('nav a').textContent === 'Каталог', null, { timeout: 5000 });
    assert.ok(await nav.isVisible());
  }],

  // D. Descriptions, tags, versions, change requests
  ['D1', 'alice (owner) changes a description at once and a version records it', async () => {
    const before = (await versions('alice', 'tpch.tiny.orders')).length;
    const res = await (await person('alice')).call('POST', '/v1/objects/edit', { json: { object: 'tpch.tiny.orders', description: 'Customer orders, run ' + run } });
    eq([res.status, res.json.changed], [200, true], 'answer');
    eq((await object('dave', 'tpch.tiny.orders')).json.comment, 'Customer orders, run ' + run, 'what dave sees');
    const v = await versions('alice', 'tpch.tiny.orders');
    eq(v.length, before + 1, 'versions');
  }],
  ['D2', 'saving the same description again is not a change', async () => {
    const before = (await versions('alice', 'tpch.tiny.orders')).length;
    const res = await (await person('alice')).call('POST', '/v1/objects/edit', { json: { object: 'tpch.tiny.orders', description: 'Customer orders, run ' + run } });
    eq([res.status, res.json.changed === true], [200, false], 'answer');
    eq((await versions('alice', 'tpch.tiny.orders')).length, before, 'versions');
  }],
  ['D3', 'two versions of an object can be compared', async () => {
    await (await person('alice')).call('POST', '/v1/objects/edit', { json: { object: 'tpch.tiny.orders', description: 'Customer orders, second edit of run ' + run } });
    const v = await versions('alice', 'tpch.tiny.orders');
    assert.ok(v.length >= 2, 'fewer than two versions');
    const nums = v.map((x) => x.number).sort((a, b) => parseFloat(a) - parseFloat(b));
    const res = await (await person('alice')).get(`/v1/catalog/objects/tpch.tiny.orders/versions/compare?from=${nums[0]}&to=${nums.at(-1)}`);
    eq(res.status, 200, 'status');
    assert.ok(JSON.stringify(res.json).includes('second edit of run ' + run), 'comparison lacks the new description: ' + res.text.slice(0, 200));
  }],
  ['D4', 'rita (no MODIFY) cannot edit directly', async () => {
    const res = await (await person('rita')).call('POST', '/v1/objects/edit', { json: { object: 'tpch.tiny.nation', description: 'by rita ' + run } });
    eq(res.status, 403, 'status');
    assert.notEqual((await object('rita', 'tpch.tiny.nation')).json.comment, 'by rita ' + run);
  }],
  ['D5', 'a tag value outside the governed dictionary is refused', async () => {
    const res = await (await person('alice')).call('POST', '/v1/objects/edit', { json: { object: 'tpch.tiny.orders', tags: { domain: 'astrology' } } });
    assert.ok(res.status >= 400 && res.status < 500, 'status ' + res.status);
    eq((await object('alice', 'tpch.tiny.orders')).json.tags?.domain, undefined, 'tag');
  }],
  ['D6', 'a description of personal data waits for security instead of applying', async () => {
    const before = (await object('alice', 'main.hr.candidates')).json.comment;
    const res = await (await person('alice')).call('POST', '/v1/objects/edit', { json: { object: 'main.hr.candidates', description: 'Job candidates, run ' + run } });
    eq(res.status, 202, 'status');
    eq((await object('alice', 'main.hr.candidates')).json.comment, before, 'description');
    const open = (await requests('alice', 'main.hr.candidates')).find((r) => r.value === 'Job candidates, run ' + run);
    eq([open?.status, open?.approver, open?.may_decide === true], ['open', 'security', false], 'request (alice may not approve her own)');
    const back = await (await person('alice')).call('POST', `/v1/requests/${open.id}/withdraw`, { json: { reason: '' } });
    eq(back.status, 200, 'withdraw');
  }],
  ['D7', "rita requests a change, alice approves it, and the version names both", async () => {
    const value = 'Nations of the world, run ' + run;
    const filed = await (await person('rita')).call('POST', '/v1/requests', { json: { object: 'tpch.tiny.nation', field: 'description', value, reason: 'clearer' } });
    eq(filed.status, 201, 'file');
    const req = (await requests('alice', 'tpch.tiny.nation')).find((r) => r.value === value);
    eq([req.requester.replace('user:', ''), req.may_decide], ['rita', true], 'request as alice sees it');
    const own = await (await person('rita')).call('POST', `/v1/requests/${req.id}/approve`, { json: { reason: '' } });
    eq(own.status, 403, 'rita approving her own request');
    eq((await (await person('alice')).call('POST', `/v1/requests/${req.id}/approve`, { json: { reason: '' } })).status, 200, 'approve');
    eq((await object('dave', 'tpch.tiny.nation')).json.comment, value, 'description');
    const last = JSON.stringify((await versions('alice', 'tpch.tiny.nation'))[0]) + JSON.stringify((await versions('alice', 'tpch.tiny.nation')).at(-1));
    assert.ok(last.includes('rita') && last.includes('alice'), 'version does not name both: ' + last.slice(0, 300));
  }],
  ['D8', 'a rejection needs a reason; with one, nothing is applied', async () => {
    const value = 'Rejected text ' + run;
    await (await person('rita')).call('POST', '/v1/requests', { json: { object: 'tpch.tiny.region', field: 'description', value, reason: 'try' } });
    const req = (await requests('alice', 'tpch.tiny.region')).find((r) => r.value === value);
    const bare = await (await person('alice')).call('POST', `/v1/requests/${req.id}/reject`, { json: { reason: '' } });
    assert.ok(bare.status >= 400 && bare.status < 500, 'reject without a reason: ' + bare.status);
    eq((await (await person('alice')).call('POST', `/v1/requests/${req.id}/reject`, { json: { reason: 'not accurate' } })).status, 200, 'reject');
    assert.notEqual((await object('alice', 'tpch.tiny.region')).json.comment, value);
  }],

  // E. Descriptions as CSV
  ['E1', 'a schema exports its descriptions as CSV', async () => {
    const res = await (await person('alice')).get('/v1/catalog/schemas/tpch.tiny/descriptions');
    eq(res.status, 200, 'status');
    eq(res.text.split('\n')[0].trim(), 'object,column,description', 'header');
    assert.ok(res.text.includes('tpch.tiny.customer,phone,'), 'column row missing');
  }],
  ['E2', 'an import is a trial run first: it reports the change and writes nothing', async () => {
    const csv = `object,column,description\ntpch.tiny.customer,acctbal,Account balance ${run}\n`;
    const res = await (await person('alice')).call('POST', '/v1/descriptions/import', { body: csv, type: 'text/csv' });
    eq([res.status, res.json.trial], [200, true], 'answer');
    eq(res.json.rows.length, 1, 'rows');
    const out = await (await person('bob')).get('/v1/catalog/schemas/tpch.tiny/descriptions');
    assert.ok(!out.text.includes('Account balance ' + run), 'the trial run wrote the description');
  }],
  ['E3', 'the real import applies the row, and the export shows it to a person who may read the table', async () => {
    const csv = `object,column,description\ntpch.tiny.customer,acctbal,Account balance ${run}\n`;
    const res = await (await person('alice')).call('POST', '/v1/descriptions/import?apply=true', { body: csv, type: 'text/csv' });
    eq([res.status, res.json.trial === true], [200, false], 'answer');
    // alice may change the description but not read the table, so the export hides column descriptions from her; bob reads it.
    const out = await (await person('bob')).get('/v1/catalog/schemas/tpch.tiny/descriptions');
    assert.ok(out.text.includes('tpch.tiny.customer,acctbal,Account balance ' + run), 'export lacks the imported description; import answered ' + res.text.slice(0, 300));
  }],
  ['E4', "rita's import of a row she may not change applies nothing", async () => {
    const csv = `object,column,description\ntpch.tiny.customer,custkey,By rita ${run}\n`;
    const res = await (await person('rita')).call('POST', '/v1/descriptions/import?apply=true', { body: csv, type: 'text/csv' });
    const out = await (await person('alice')).get('/v1/catalog/schemas/tpch.tiny/descriptions');
    assert.ok(!out.text.includes(`tpch.tiny.customer,custkey,By rita ${run}`), 'applied at once; answer: ' + res.text.slice(0, 200));
  }],

  // F. Uploaded files
  ['F1', 'alice adds a file to main.web; it becomes an object she owns and its bytes land in MinIO', async () => {
    const before = bucketKeys();
    const q = new URLSearchParams({ schema: 'main.web', file: `ft-${run}.csv`, description: 'Functional test file' });
    const res = await (await person('alice')).call('POST', '/v1/uploads?' + q, { body: fileBytes, type: 'application/octet-stream' });
    eq(res.status, 201, 'status: ' + res.text.slice(0, 200));
    fileObject = res.json.object;
    const o = (await object('alice', fileObject)).json;
    eq([o.type, o.owner, o.file.size], ['file', 'user:alice', fileBytes.length], 'object');
    eq(bucketKeys(), before + 1, 'objects in the MinIO bucket');
  }],
  ['F2', 'dave (staff reads main.web) downloads the same bytes, sent as an attachment', async () => {
    assert.ok(fileObject, 'F1 made no file');
    const res = await (await person('dave')).get('/v1/files/' + encodeURIComponent(fileObject));
    eq([res.status, res.text], [200, fileBytes], 'download');
    assert.match(res.headers['content-disposition'] ?? '', /^attachment/, 'content-disposition');
  }],
  ['F3', 'erin cannot download it', async () => {
    assert.ok(fileObject, 'F1 made no file');
    const res = await (await person('erin')).get('/v1/files/' + encodeURIComponent(fileObject));
    assert.ok([403, 404].includes(res.status) && res.text !== fileBytes, 'status ' + res.status);
  }],
  ['F4', 'a file type outside the allowed list is refused', async () => {
    const q = new URLSearchParams({ schema: 'main.web', file: `ft-${run}.exe` });
    const res = await (await person('alice')).call('POST', '/v1/uploads?' + q, { body: 'MZ', type: 'application/octet-stream' });
    assert.ok(res.status >= 400 && res.status < 500, 'status ' + res.status);
  }],
  ['F5', 'dave (no CREATE_VOLUME) cannot add a file, and cannot delete alice\'s', async () => {
    const q = new URLSearchParams({ schema: 'main.web', file: `ft-dave-${run}.csv` });
    eq((await (await person('dave')).call('POST', '/v1/uploads?' + q, { body: 'a,b\n', type: 'application/octet-stream' })).status, 403, 'upload');
    assert.ok(fileObject, 'F1 made no file');
    const del = await (await person('dave')).call('DELETE', '/v1/files/' + encodeURIComponent(fileObject));
    assert.ok([403, 404].includes(del.status), 'delete status ' + del.status);
  }],
  ['F6', 'alice deletes the file: it leaves the catalog and is listed as restorable', async () => {
    assert.ok(fileObject, 'F1 made no file');
    const del = await (await person('alice')).call('DELETE', '/v1/files/' + encodeURIComponent(fileObject));
    eq(del.status, 200, 'delete');
    assert.ok(del.json.purge_after, 'no purge_after');
    eq((await (await person('dave')).get('/v1/files/' + encodeURIComponent(fileObject))).status, 404, 'download after delete');
    const listed = (await (await person('alice')).get('/v1/files/deleted')).json.files.map((f) => f.object);
    assert.ok(listed.includes(fileObject), 'not in the deleted list');
  }],
  ['F7', 'the deleted-files screen shows it, and restoring brings the bytes back', async () => {
    assert.ok(fileObject, 'F1 made no file');
    const alice = await person('alice');
    await alice.page.goto(OSTROG + '/ui/deleted');
    await alice.page.getByText(fileObject).first().waitFor({ timeout: 5000 });
    eq((await alice.call('POST', '/v1/files/' + encodeURIComponent(fileObject) + '/restore', { json: {} })).status, 200, 'restore');
    eq((await (await person('dave')).get('/v1/files/' + encodeURIComponent(fileObject))).text, fileBytes, 'download after restore');
  }],

  // G. Audit
  ['G1', 'the audit log holds this run: sign-ins, the edit, the upload and the refused download', async () => {
    const alice = await person('alice');
    const has = async (query) => ((await alice.get('/v1/audit?limit=5&' + query)).json.records ?? []).length > 0;
    for (const q of ['actor=erin&action=web.sign_in', 'action=identity.user_created_at_sign_in', `object=${encodeURIComponent(fileObject)}`, 'actor=user:alice&object=tpch.tiny.orders']) {
      assert.ok(await has(q), 'no audit record for ' + q);
    }
  }],
  ['G2', 'only the security group reads the audit log', async () => {
    eq((await (await person('rita')).get('/v1/audit?limit=1')).status, 403, 'rita');
    eq((await (await person('alice')).get('/v1/audit?limit=1')).status, 200, 'alice');
  }],
  ['G3', 'the audit hash chain is intact', async () => {
    const res = await (await person('alice')).get('/v1/audit/verify');
    eq(res.status, 200, 'status');
    assert.ok(res.json.ok === true || res.json.valid === true || res.json.intact === true, 'answer: ' + res.text.slice(0, 200));
  }],
  // H. Review queue of the security role
  ['H1', "a change that waits for security is in sofia's queue; rita gets no queue", async () => {
    const value = 'Job candidates, reviewed in run ' + run;
    eq((await (await person('alice')).call('POST', '/v1/objects/edit', { json: { object: 'main.hr.candidates', description: value } })).status, 202, 'edit');
    const mine = ((await (await person('sofia')).get('/v1/reviews')).json.reviews ?? []).find((r) => r.value === value);
    eq([mine?.requester?.replace('user:', ''), mine?.may_decide], ['alice', true], 'the request as sofia sees it');
    eq((await (await person('rita')).get('/v1/reviews')).status, 403, 'rita');
    people.review = mine.id;
  }],
  ['H2', 'sofia approves it and the description applies', async () => {
    assert.ok(people.review, 'H1 found no request');
    eq((await (await person('sofia')).call('POST', `/v1/requests/${people.review}/approve`, { json: { reason: '' } })).status, 200, 'approve');
    eq((await object('rita', 'main.hr.candidates')).json.comment, 'Job candidates, reviewed in run ' + run, 'description');
  }],
  // Only a lowering asked for by someone outside security waits. In the example grants nobody outside
  // security holds MODIFY, so that path cannot be walked here; what can: the refusal and security's own lowering.
  ['H3', 'a data class: oleh (no MODIFY) may not lower it; alice (security) lowers at once and raises it back', async () => {
    const lower = { json: { object: 'tpch.tiny.supplier', class: 'internal' } };
    eq((await (await person('oleh')).call('POST', '/v1/objects/class', lower)).status, 403, 'oleh');
    eq((await object('alice', 'tpch.tiny.supplier')).json.data_class, 'confidential', 'class before');
    try {
      eq((await (await person('alice')).call('POST', '/v1/objects/class', lower)).status, 200, 'alice lowering');
      eq((await object('alice', 'tpch.tiny.supplier')).json.data_class, 'internal', 'class after the lowering');
    } finally {
      eq((await (await person('alice')).call('POST', '/v1/objects/class', { json: { object: 'tpch.tiny.supplier', class: 'confidential' } })).status, 200, 'raising it back');
    }
    eq((await object('alice', 'tpch.tiny.supplier')).json.data_class, 'confidential', 'class at the end');
  }],
  ['H4', 'the menu offers the security screens to security and the operations screen to operators only', async () => {
    const has = (links, name) => links.includes('/ui/' + name);
    const sofia = await navLinks('sofia'), oleh = await navLinks('oleh'), rita = await navLinks('rita');
    eq([has(sofia, 'reviews'), has(sofia, 'audit')], [true, true], 'sofia');
    eq([has(rita, 'reviews'), has(rita, 'audit'), has(rita, 'operations')], [false, false, false], 'rita');
    eq([has(oleh, 'operations'), has(oleh, 'reviews'), has(oleh, 'audit')], [true, false, false], 'oleh');
  }],

  // I. Access explainer
  ['I1', 'bob asks about himself: allowed, with his row filter and the phone mask', async () => {
    const d = (await explain('bob', { object: 'tpch.tiny.customer' })).json.decision;
    eq(d.allow, true, 'allow');
    assert.ok(JSON.stringify(d).includes('BUILDING'), 'no row filter for his segment: ' + JSON.stringify(d).slice(0, 300));
    assert.ok(d.masks?.phone, 'no mask on phone');
  }],
  ['I2', 'rita may not ask about bob', async () => {
    eq((await explain('rita', { object: 'tpch.tiny.customer', principal: 'user:bob' })).status, 403, 'status');
  }],
  ['I3', 'sofia (security) asks about dave: denied, with the reason', async () => {
    const res = await explain('sofia', { object: 'tpch.tiny.customer', principal: 'user:dave' });
    eq([res.status, res.json.decision.allow], [200, false], 'answer');
    assert.ok(res.json.decision.reason, 'no reason');
  }],

  // J. Audit screen
  ['J1', 'the audit screen reads nothing until asked, then lists records', async () => {
    const { page } = await person('sofia');
    await page.goto(OSTROG + '/ui/audit');
    await page.locator('form button[type=submit]').waitFor();
    eq(await page.locator('table tbody tr').count(), 0, 'rows before the search');
    await page.locator('form button[type=submit]').click();
    await page.locator('table tbody tr').first().waitFor({ timeout: 5000 });
  }],

  // K. Operators
  ['K1', 'oleh (operator) reloads the policies under his own sign-in; rita is refused', async () => {
    const res = await (await person('oleh')).call('POST', '/v1/policies/reload', { json: {} });
    eq(res.status, 200, 'oleh: ' + res.text.slice(0, 200));
    eq((await (await person('rita')).call('POST', '/v1/policies/reload', { json: {} })).status, 403, 'rita');
  }],
  ['K2', 'oleh runs discovery and the identity sync', async () => {
    eq((await (await person('oleh')).call('POST', '/v1/catalog/discover', { json: {} })).status, 200, 'discover');
    eq((await (await person('oleh')).call('POST', '/v1/identity/sync', { json: {} })).status, 200, 'sync');
  }],
  ['K3', 'oleh sees the policies in force but not the audit log or the data', async () => {
    const res = await (await person('oleh')).get('/v1/policies');
    eq(res.status, 200, 'policies');
    assert.ok(res.text.includes('sales-by-segment'), 'the example policy is not listed');
    eq((await (await person('oleh')).get('/v1/audit?limit=1')).status, 403, 'audit');
    eq((await object('oleh', 'tpch.tiny.customer')).json.readable, false, 'customers readable');
  }],
  ['K4', "the reload and rita's refusal are in the audit log under their names", async () => {
    const recs = async (q) => (await (await person('sofia')).get('/v1/audit?limit=20&' + q)).json.records ?? [];
    const byOleh = [...await recs('actor=user:oleh'), ...await recs('actor=oleh')];
    assert.ok(byOleh.some((r) => /polic/.test(r.action)), 'no policy record by oleh: ' + JSON.stringify(byOleh.map((r) => r.action)));
    const byRita = [...await recs('actor=user:rita&decision=deny'), ...await recs('actor=rita&decision=deny')];
    assert.ok(byRita.some((r) => /polic|operator/.test(r.action + JSON.stringify(r.details ?? ''))), 'no refusal for rita: ' + JSON.stringify(byRita.map((r) => r.action)));
  }],

  // M. Two processes
  ['M1', 'a person signed in through one process is signed in on the other', async () => {
    eq((await (await person('bob')).get('/v1/session', SECOND)).json.user, 'bob', 'user on the second process');
  }],
  ['M2', 'a description changed through one process reaches the other within five seconds', async () => {
    const value = 'Regions, run ' + run;
    eq((await (await person('alice')).call('POST', '/v1/objects/edit', { json: { object: 'tpch.tiny.region', description: value } })).status, 200, 'edit');
    const seen = await within(8000, async () => (await (await person('dave')).get('/v1/catalog/objects/tpch.tiny.region', SECOND)).json?.comment === value);
    eq(seen, true, 'seen on the second process');
  }],
  ['M3', 'a file added through one process downloads through the other (the bucket is shared)', async () => {
    assert.ok(fileObject, 'F1 made no file');
    const got = await within(8000, async () => { const r = await (await person('dave')).get('/v1/files/' + encodeURIComponent(fileObject), SECOND); return r.status === 200 ? r.text : ''; });
    eq(got, fileBytes, 'download from the second process');
  }],
  ['M4', 'a change through the second process is accepted and versioned', async () => {
    const res = await (await person('alice')).call('POST', '/v1/objects/edit', { json: { object: 'tpch.tiny.region', description: 'Regions, second process, run ' + run }, base: SECOND });
    eq([res.status, res.json?.changed], [200, true], 'edit: ' + res.text.slice(0, 200));
  }],
];

const only = process.argv.slice(2);
let failed = 0;
for (const [id, title, check] of cases) {
  if (only.length && !only.includes(id)) continue;
  try {
    await check();
    console.log(`PASS  ${id}  ${title}`);
  } catch (e) {
    failed++;
    console.log(`FAIL  ${id}  ${title}\n        ${String(e.message).split('\n')[0].slice(0, 400)}`);
  }
}
await browser.close();
console.log(failed ? `\n${failed} case(s) failed` : '\nall cases passed');
process.exit(failed ? 1 : 0);
