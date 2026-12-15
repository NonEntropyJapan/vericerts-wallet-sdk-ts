// Approved CI artifact, independent readback 47320909679 and public npm 0.1.2
// agree on these exact bytes. The 0.1.1 baseline below is a different package.
export const hostedReleaseBootstrap = Object.freeze({
  version: '0.1.2',
  channel: 'latest',
  sha: '3f86c08af294c59c8e80215400c9a87901fe21f7',
  runId: 47314849867,
  attempt: 2,
  artifactId: 15834160102,
  archiveSha256: '38fec52176e6a420d105fdd88ffa26183739cd0923f4bda3568e237cf9d5171a',
  tarballSha256: 'b909c187c62ffbb22bfaeff9a1675fd643deda3c5b3bc473ffe4be26edd3a945',
  integrity:
    'sha512-f8kxQhG/20CuKgQ7qgZYfAN4kqccIFw6xS/4EdDHZct2PYfPuAiJlNfs3OK/Ol3S42KHzToQOW17o41m+LqpzA==',
});

// The verified npm state before this repository's first release. The ledger
// seed in release-plan.mjs (`baseline`, `baselineSha`) must agree with it.
export const firstReleaseBaseline = {
  version: '0.1.1',
  sha: '96e2e297cce2b3c5f810d73de566eb0e8290a249',
  integrity:
    'sha512-DrQLEdbSpfqRtse3/OPjLuwIhjCsFDY7YtZHiNHnK611gyHBYqBVwXiQ4c35YxsLLWNkddNeOrdUXPAM23hT9w==',
};
