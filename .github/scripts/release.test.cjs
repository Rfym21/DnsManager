const {test} = require('node:test');
const assert = require('node:assert/strict');
const {versionOf, shouldPromote} = require('./release.cjs');

function fixture() {
  const context = {repo: {owner: 'owner', repo: 'example'}, ref: 'refs/heads/main', sha: 'a'.repeat(40)};
  const build = {tag: 'v2.3.2', image: 'ghcr.io/owner/example', digest: 'sha256:' + 'b'.repeat(64)};
  const live = {release: 'v2.3.1', registry: '2.3.1', releases: []};
  const github = {
    rest: {
      git: {
        getRef: async () => ({data: {object: {type: 'tag', sha: 'annotated'}}}),
        getTag: async () => ({data: {object: {type: 'commit', sha: context.sha}}}),
      },
      repos: {
        get: async () => ({data: {default_branch: 'main'}}),
        getLatestRelease: async () => {
          if (live.release === null) throw {status: 404};
          return {data: {tag_name: live.release, draft: false, prerelease: false}};
        },
      },
    },
    paginate: async () => live.releases,
  };
  const index = {
    digest: build.digest,
    manifests: ['amd64', 'arm64'].map(architecture => ({platform: {architecture, os: 'linux'}})),
  };
  const config = value => ({config: {Labels: {'org.opencontainers.image.version': value}}});
  const readImage = (reference, field) => {
    if (reference === build.image + ':latest') {
      assert.equal(field, 'Image');
      if (live.registry === null) return null;
      return {'linux/amd64': config(live.registry), 'linux/arm64': config(live.arm64 ?? live.registry)};
    }
    assert.equal(field, 'Manifest');
    if (reference === build.image + ':' + live.badTag) return {...index, digest: 'different'};
    return index;
  };
  const check = () => shouldPromote(github, context, build, readImage);
  return {context, github, live, build, index, check};
}

test('accept only supported VERSION formats', () => {
  for (const value of ['2.21', '2.21.0', '2.21-rc.1', '2.21.1-beta.1']) {
    assert.equal(versionOf(value), value);
    assert.equal(versionOf('v' + value), value);
  }
  for (const value of [undefined, '', 'v', '2', 'v02.3', '2x3', '2.3.0+build', '2.3-01', '1.' + '9'.repeat(126)]) {
    assert.throws(() => versionOf(value));
  }
});

test('failed-job rerun with unchanged build outputs observes a newer version on either service', async () => {
  const {live, check} = fixture();
  assert.equal(await check(), true);
  live.registry = '2.3.3';
  assert.equal(await check(), false);
  live.release = 'v2.3.2';
  await assert.rejects(check, /demote/);
  live.release = 'v2.3.3';
  assert.equal(await check(), false);
  live.registry = '2.3.1';
  assert.equal(await check(), false);
});

test('first release and exact-tag retries can finish an interrupted promotion', async () => {
  const {github, live, check} = fixture();
  github.rest.git.getRef = async () => { throw {status: 404}; };
  live.release = live.registry = null;
  live.releases = [{prerelease: true}, {draft: true}];
  assert.equal(await check(), true);
  live.release = 'v2.3.2';
  assert.equal(await check(), true);
  live.registry = '2.3.1';
  assert.equal(await check(), true);
  live.registry = '2.3.2';
  assert.equal(await check(), true);
});

test('compare numeric components, normalize omitted patches and keep equal aliases separate', async () => {
  const {live, build, check} = fixture();
  for (const [candidate, current, expected] of [
    ['2.10', '2.9.99', true], ['2.9', '2.10', false], ['3.0', '2.99.99', true],
    ['2.10.1', '2.10', true], ['2.10', '2.10.0', false], ['2.10.0', '2.10', false],
    ['2.9007199254740993', '2.9007199254740992', true],
  ]) {
    build.tag = 'v' + candidate;
    live.release = 'v' + current;
    live.registry = current;
    assert.equal(await check(), expected);
  }
});

test('never promote prereleases, other branches or tag runs', async () => {
  const {build, context, check} = fixture();
  build.tag = 'v9.9-rc.1';
  assert.equal(await check(), false);
  build.tag = 'v9.9';
  for (const ref of ['refs/heads/maintenance', 'refs/tags/v9.9']) {
    context.ref = ref;
    assert.equal(await check(), false);
  }
  build.tag = 'v2.3.1';
  await assert.rejects(check, /demote/);
});

test('fail before changing latest on unreadable or inconsistent service state', async () => {
  const {live, github, check} = fixture();
  live.registry = null;
  await assert.rejects(check, /GHCR latest is missing/);
  live.registry = '2.3.1';
  live.release = null;
  live.releases = [{tag_name: 'v2.3.3'}];
  await assert.rejects(check, /GitHub latest is missing/);
  for (const tag of [undefined, 'invalid', 'v2.1-rc.1', '2.3']) {
    live.release = tag;
    await assert.rejects(check);
  }
  live.release = 'v2.3.1';
  live.registry = undefined;
  await assert.rejects(check);
  live.registry = '2.3.1';
  live.arm64 = '2.3.2';
  await assert.rejects(check, /disagree/);
  github.rest.repos.getLatestRelease = async () => { throw new Error('unavailable'); };
  await assert.rejects(check, /unavailable/);
});

test('recheck Git commit and every fixed tag against the built two-platform image', async () => {
  const {live, build, context, index, github, check} = fixture();
  for (const badTag of ['2.3.2', 'v2.3.2', 'sha-' + context.sha]) {
    live.badTag = badTag;
    await assert.rejects(check, /multi-platform digest/);
  }
  delete live.badTag;
  index.manifests.pop();
  await assert.rejects(check, /multi-platform digest/);
  build.digest = '';
  await assert.rejects(check, /invalid image digest/);
  github.rest.git.getTag = async () => ({data: {object: {type: 'commit', sha: 'different'}}});
  await assert.rejects(check, /another commit/);
});
