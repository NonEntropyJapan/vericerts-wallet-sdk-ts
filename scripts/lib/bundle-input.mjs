// Package name of a bundler metafile input: the segment(s) after its last node_modules.
export function packageNameFromInput(input) {
  const parts = input.replace(/\\/g, '/').split('/');
  const start = parts.lastIndexOf('node_modules') + 1;
  if (!start || !parts[start]) return undefined;
  const end = start + (parts[start].startsWith('@') ? 2 : 1);
  return parts.slice(start, end).join('/');
}
