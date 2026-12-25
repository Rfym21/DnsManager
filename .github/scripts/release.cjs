const {execFileSync} = require('node:child_process');

const number = '(0|[1-9][0-9]*)';
const identifier = '(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)';
const versionPattern = new RegExp(`^${number}[.]${number}([.]${number})?(-${identifier}([.]${identifier})*)?$`);

function versionOf(value) {
  const version = typeof value === 'string' ? value.replace(/^v/, '') : '';
  if (!versionPattern.test(version) || version.length > 127) {
    throw new Error('Expected a version such as 2.21, 2.21.0 or v2.21.0-rc.1, without build metadata.');
  }
  return version;
}

async function checkTag(github, context, tag) {
  if (tag !== `v${versionOf(tag)}`) throw new Error('Expected a v-prefixed release tag.');
  let ref;
  try {
    ref = (await github.rest.git.getRef({...context.repo, ref: `tags/${tag}`})).data.object;
  } catch (error) {
    if (error.status === 404) return;
    throw error;
  }
  while (ref.type === 'tag') {
    ref = (await github.rest.git.getTag({...context.repo, tag_sha: ref.sha})).data.object;
  }
  if (ref.type !== 'commit' || ref.sha !== context.sha) {
    throw new Error(`${tag} already points to another commit. Bump VERSION before publishing this commit.`);
  }
}

function stable(value) {
  const version = versionOf(value);
  if (version.includes('-')) throw new Error('Unexpected prerelease in latest.');
  return version;
}

// Keep the original spelling on a tie (2.21 and 2.21.0 are different tags).
function canAdvance(version, current) {
  if (current === null || current === version) return true;
  const next = version.split('.');
  const previous = current.split('.');
  for (let i = 0; i < 3; i++) {
    const difference = BigInt(next[i] ?? 0) - BigInt(previous[i] ?? 0);
    if (difference !== 0n) return difference > 0n;
  }
  return false;
}

async function githubLatest(github, repo) {
  let release;
  try {
    release = (await github.rest.repos.getLatestRelease(repo)).data;
  } catch (error) {
    if (error.status !== 404) throw error;
    // A 404 is only a bootstrap signal if we can independently list releases.
    const releases = await github.paginate(github.rest.repos.listReleases, {...repo, per_page: 100});
    if (releases.some(r => !r.draft && !r.prerelease)) {
      throw new Error('GitHub latest is missing despite existing stable releases.');
    }
    return null;
  }
  const version = stable(release.tag_name);
  if (release.draft || release.prerelease || release.tag_name !== `v${version}`) {
    throw new Error('Unexpected GitHub latest release.');
  }
  return version;
}

function inspect(reference, field) {
  try {
    const args = ['buildx', 'imagetools', 'inspect', reference, '--format', `{{json .${field}}}`];
    const data = JSON.parse(execFileSync('docker', args, {encoding: 'utf8', stdio: 'pipe', timeout: 60000}));
    if (!data) throw new Error(`Missing inspection data for ${reference}.`);
    return data;
  } catch (error) {
    if (reference.endsWith(':latest') && error.stderr?.trim() === `ERROR: ${reference}: not found`) return null;
    throw error;
  }
}

function imageLatest(configs) {
  if (configs === null) return null;
  const versions = ['linux/amd64', 'linux/arm64'].map(platform =>
    stable(configs[platform]?.config?.Labels?.['org.opencontainers.image.version']));
  if (versions[0] !== versions[1]) throw new Error('GHCR latest platform versions disagree.');
  return versions[0];
}

// Re-read both pointers inside the publishing job, including failed-job retries.
async function shouldPromote(github, context, {tag, image, digest}, readImage = inspect) {
  await checkTag(github, context, tag);
  const version = versionOf(tag);
  if (!/^sha256:[0-9a-f]{64}$/.test(digest)) throw new Error('Missing or invalid image digest.');
  for (const fixed of [version, tag, `sha-${context.sha}`]) {
    const index = readImage(`${image}:${fixed}`, 'Manifest');
    if (index.digest !== digest || !['amd64', 'arm64'].every(arch =>
      index.manifests?.some(m => m.platform?.os === 'linux' && m.platform.architecture === arch))) {
      throw new Error(`GHCR tag ${fixed} does not match the built multi-platform digest.`);
    }
  }
  if (version.includes('-')) return false;
  const branch = (await github.rest.repos.get(context.repo)).data.default_branch;
  if (!branch) throw new Error('Missing default branch.');
  const release = await githubLatest(github, context.repo);
  const onDefaultBranch = context.ref === `refs/heads/${branch}`;
  if (!onDefaultBranch && version !== release) return false;
  const registry = imageLatest(readImage(`${image}:latest`, 'Image'));
  if (registry === null && release !== null && release !== version) {
    throw new Error('GHCR latest is missing. Retry the current stable release first.');
  }
  const promote = onDefaultBranch && canAdvance(version, release) && canAdvance(version, registry);
  // Never send make_latest=false for the currently designated GitHub release.
  if (!promote && version === release) throw new Error('Refusing to demote the current GitHub release.');
  console.log(`GitHub latest=${release}, GHCR latest=${registry}, candidate=${version}, promote=${promote}`);
  return promote;
}

module.exports = {versionOf, checkTag, shouldPromote};
