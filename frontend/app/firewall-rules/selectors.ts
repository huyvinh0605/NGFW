export type Port = { proto: string; from: string; to: string };
export const all = (proto = "tcp"): Port => ({ proto, from: "any", to: "" });
export function decode(value: string) {
  const rows = value.split(",").map((item) => {
    const [, proto, from, to] = /^(tcp|udp):(\d+)(?:-(\d+))?$/.exec(item) || [];
    return from === "1" && to === "65535"
      ? all(proto)
      : { proto, from, to: to || "" };
  });
  if (["any", "icmp"].includes(value)) return { mode: value, rows: [all()] };
  if (rows.some((r) => !r.proto)) return { mode: "legacy", rows: [] };
  return {
    mode: rows.every((r) => r.proto === rows[0].proto)
      ? rows[0].proto
      : "mixed",
    rows,
  };
}
export function encode(mode: string, rows: Port[]) {
  if (mode === "any" || mode === "icmp") return mode;
  if (!rows.length) throw Error("Select a service.");
  const result: string[] = [];
  const seen: { proto: string; start: number; end: number; index: number }[] =
    [];
  rows.forEach(({ proto, from, to }, index) => {
    const start = from === "any" ? 1 : Number(from),
      end = from === "any" ? 65535 : to ? Number(to) : start;
    if (
      (from !== "any" && !/^\d+$/.test(from)) ||
      (to && !/^\d+$/.test(to)) ||
      start < 1 ||
      end > 65535 ||
      end < start
    )
      throw Error(
        "Service " + (index + 1) + " · Enter ports 1–65535 in ascending order.",
      );
    for (const p of mode === "both"
      ? ["tcp", "udp"]
      : [mode === "mixed" ? proto : mode]) {
      const overlap = seen.find(
        (s) => s.proto === p && s.start <= end && start <= s.end,
      );
      if (overlap)
        throw Error(
          "Services " +
            (overlap.index + 1) +
            " and " +
            (index + 1) +
            " overlap.",
        );
      seen.push({ proto: p, start, end, index });
      result.push(p + ":" + start + (start === end ? "" : "-" + end));
    }
  });
  return result.join(",");
}
export type Address = { kind: string; ip: string; bits: string };
export function addresses(value: string): Address[] {
  return value.split(",").map((item) => {
    const [ip, bits] = item.split("/");
    return item === "any"
      ? { kind: "Any", ip: "", bits: "" }
      : {
          kind: !bits || bits === "32" ? "Single host" : "Network",
          ip,
          bits: bits || "32",
        };
  });
}
export function cidr(a: Address) {
  if (a.kind === "Any") return "any";
  const octets = a.ip.split(".");
  if (
    octets.length !== 4 ||
    octets.some((x) => !/^(0|[1-9]\d{0,2})$/.test(x) || Number(x) > 255)
  )
    throw Error("Enter a valid IPv4 address.");
  if (a.kind === "Single host") return a.ip + "/32";
  if (!/^(0|[1-9]\d?)$/.test(a.bits) || Number(a.bits) > 32)
    throw Error("Prefix must be 0–32.");
  const net = octets
    .map(
      (x, i) =>
        Number(x) &
        (255 << Math.min(8, Math.max(0, 8 * (i + 1) - Number(a.bits)))),
    )
    .join(".");
  if (net !== a.ip) throw Error("Use network " + net + "/" + a.bits);
  return net + "/" + a.bits;
}
