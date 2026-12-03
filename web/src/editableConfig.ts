// Display adapters may supply defaults, but an unrelated form edit must not
// serialize those defaults over the original wire representation.
const snapshots = new WeakMap<object, { wire: unknown; display: unknown }>();
const missing = Symbol("missing");
const record = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);
const same = (a: unknown, b: unknown): boolean => {
  if (Object.is(a, b)) return true;
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => same(x, b[i]));
  if (record(a) && record(b)) {
    const keys = Object.keys(a);
    return keys.length === Object.keys(b).length && keys.every(k => Object.prototype.hasOwnProperty.call(b, k) && same(a[k], b[k]));
  }
  return false;
};
const copy = (x: unknown): unknown => x === missing ? missing : structuredClone(x);

export function rememberEditableConfig<T extends object>(display: T, wire: unknown): T {
  snapshots.set(display, { wire: structuredClone(wire), display: structuredClone(display) });
  return display;
}

export function editableConfig<T extends object>(display: T): T {
  return structuredClone(snapshots.get(display)?.wire ?? display) as T;
}

function apply(wire: unknown, base: unknown, next: unknown): unknown {
  if (same(base, next)) return copy(wire);
  if (Array.isArray(base) && Array.isArray(next)) {
    const raw = Array.isArray(wire) ? wire : [];
    // Config collections use stable IDs; insertion/deletion/reordering must not
    // transfer absent/null fields from the previous row to a different object.
    const keyed = base.every(x => record(x) && typeof x.id === "string") && next.every(x => record(x) && typeof x.id === "string");
    return next.map((item, index) => {
      const before = keyed ? base.find(x => x.id === item.id) : base[index];
      const original = keyed ? raw.find(x => record(x) && x.id === item.id) : raw[index];
      return before === undefined ? copy(item) : apply(original, before, item);
    });
  }
  if (record(base) && record(next)) {
    const raw = record(wire) ? wire : {};
    const result: Record<string, unknown> = {};
    for (const key of Object.keys(next)) {
      const value = apply(Object.prototype.hasOwnProperty.call(raw, key) ? raw[key] : missing, base[key], next[key]);
      if (value !== missing) result[key] = value;
    }
    return result;
  }
  return copy(next);
}

export function configEditPayload<T extends object>(display: T, edited: T): T {
  const saved = snapshots.get(display);
  return (saved ? apply(saved.wire, saved.display, edited) : structuredClone(edited)) as T;
}
