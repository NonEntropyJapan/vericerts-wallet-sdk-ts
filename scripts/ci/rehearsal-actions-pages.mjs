const repository = 'NonEntropyJapan/vericerts-wallet-sdk-ts';
const repositoryId = 1481929386;
const positive = (value) => Number.isSafeInteger(value) && value > 0;

function requireEvidence(condition, message) {
  if (!condition) throw new Error(message);
}

function pageUrl(path, filters, page, perPage) {
  return `${path}?${new URLSearchParams({ ...filters, per_page: perPage, page })}`;
}

function nextPageMatches(link, expected) {
  if (!link) return !expected;
  const links = new Map();
  for (const term of link.split(/,\s*(?=<)/)) {
    const match = /^<([^>]+)>\s*;\s*rel="(next|prev|first|last)"$/.exec(term.trim());
    if (!match || links.has(match[2])) return false;
    links.set(match[2], match[1]);
  }
  if (!expected) return !links.has('next');
  if (!links.has('next')) return false;
  const actual = new URL(links.get('next'));
  const url = new URL(expected);
  actual.searchParams.sort();
  url.searchParams.sort();
  return (
    !actual.username &&
    !actual.password &&
    !actual.hash &&
    actual.origin === url.origin &&
    actual.search === url.search &&
    [
      url.pathname,
      url.pathname.replace(`/repos/${repository}/`, `/repositories/${repositoryId}/`),
    ].includes(actual.pathname)
  );
}

export async function readPages(
  transport,
  path,
  field,
  { filters = {}, expectedTotal, perPage = 100 },
) {
  requireEvidence(positive(perPage) && perPage <= 100, 'Invalid GitHub page size');
  const rows = [];
  const ids = new Set();
  let total;
  for (let page = 1; ; page++) {
    const { data, link } = await transport.getPage(pageUrl(path, filters, page, perPage));
    total ??= data?.total_count;
    const batch = data?.[field];
    requireEvidence(
      positive(total) &&
        total < 1000 &&
        total === data?.total_count &&
        (expectedTotal === undefined || expectedTotal === total) &&
        Array.isArray(batch) &&
        batch.length === Math.min(perPage, total - rows.length),
      'Incomplete or excessive GitHub Actions pagination',
    );
    for (const row of batch) {
      requireEvidence(positive(row?.id) && !ids.has(row.id), 'Duplicate or missing GitHub record');
      ids.add(row.id);
      rows.push(row);
    }
    const next = rows.length < total && pageUrl(path, filters, page + 1, perPage);
    requireEvidence(nextPageMatches(link, next), 'Incomplete GitHub Actions pagination links');
    if (!next) return rows;
  }
}
