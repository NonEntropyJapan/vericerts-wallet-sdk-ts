import { SUPPORTED_CREDENTIAL_ALGS as acceptedAlgorithms } from './jws.js';

const values = new Set(acceptedAlgorithms);

/** @stable 許可アルゴリズムの読み取り専用スナップショット。 */
export const SUPPORTED_CREDENTIAL_ALGS: ReadonlySet<string> = Object.freeze<ReadonlySet<string>>({
  size: values.size,
  has: values.has.bind(values),
  entries: values.entries.bind(values),
  keys: values.keys.bind(values),
  values: values.values.bind(values),
  [Symbol.iterator]: values[Symbol.iterator].bind(values),
  forEach(callback, thisArg) {
    for (const value of values) callback.call(thisArg, value, value, SUPPORTED_CREDENTIAL_ALGS);
  },
  // Set composition methods follow the host runtime, including Node 20.
  union: values.union?.bind(values),
  intersection: values.intersection?.bind(values),
  difference: values.difference?.bind(values),
  symmetricDifference: values.symmetricDifference?.bind(values),
  isSubsetOf: values.isSubsetOf?.bind(values),
  isSupersetOf: values.isSupersetOf?.bind(values),
  isDisjointFrom: values.isDisjointFrom?.bind(values),
});
