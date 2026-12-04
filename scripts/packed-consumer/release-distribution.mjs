export function normalizeComparisonFile(name, bytes) {
  if (name !== 'sbom/sdk.cdx.json') return bytes;
  const sbom = JSON.parse(bytes);
  delete sbom.serialNumber;
  delete sbom.metadata.timestamp;
  return JSON.stringify(sbom);
}
