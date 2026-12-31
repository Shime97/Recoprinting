#!/usr/bin/env node

const IP_REGEX =
  /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/;

function normalizeTarget(raw) {
  return raw
    .trim()
    .replace(/^https?:\/\//i, "")
    .replace(/\/.*$/, "")
    .replace(/:\d+$/, "")
    .toLowerCase();
}

function getNonPublicIpKind(ip) {
  const [a, b, c] = ip.split(".").map(Number);

  if (a === 0) return "reserved";
  if (a === 10) return "private";
  if (a === 100 && b >= 64 && b <= 127) return "shared (carrier-grade NAT)";
  if (a === 127) return "loopback";
  if (a === 169 && b === 254) return "link-local";
  if (a === 172 && b >= 16 && b <= 31) return "private";
  if (a === 192 && b === 0 && c === 0) return "reserved";
  if (a === 192 && b === 0 && c === 2) return "documentation";
  if (a === 192 && b === 88 && c === 99) return "reserved";
  if (a === 192 && b === 168) return "private";
  if (a === 198 && (b === 18 || b === 19)) return "benchmarking";
  if (a === 198 && b === 51 && c === 100) return "documentation";
  if (a === 203 && b === 0 && c === 113) return "documentation";
  if (a >= 224 && a <= 239) return "multicast";
  if (a >= 240) return "reserved";

  return null;
}

async function fetchDnsRecords(domain) {
  const types = ["A", "AAAA", "MX", "NS", "TXT"];
  const results = await Promise.all(
    types.map(async (type) => {
      const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(
        domain
      )}&type=${type}`;
      const res = await fetch(url, {
        headers: { Accept: "application/dns-json" },
      });
      if (!res.ok) return `  [${type}] HTTP ${res.status}`;
      const data = await res.json();
      const answers = (data.Answer || []).map(
        (a) => `  [${type}] ${a.data} (TTL ${a.TTL}s)`
      );
      return answers.length ? answers.join("\n") : `  [${type}] No records`;
    })
  );
  return results.join("\n");
}

async function resolveFirstA(domain) {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(
    domain
  )}&type=A`;
  const res = await fetch(url, {
    headers: { Accept: "application/dns-json" },
  });
  if (!res.ok) return null;
  const data = await res.json();
  const firstA = (data.Answer || []).find((r) => r.type === 1);
  return firstA ? firstA.data : null;
}

async function fetchReverseDns(ip) {
  const ptrName = `${ip.split(".").reverse().join(".")}.in-addr.arpa`;
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(
    ptrName
  )}&type=PTR`;
  const res = await fetch(url, {
    headers: { Accept: "application/dns-json" },
  });
  if (!res.ok) return `PTR: HTTP ${res.status}`;
  const data = await res.json();
  const answers = (data.Answer || []).map(
    (a) => `  [PTR] ${a.data} (TTL ${a.TTL}s)`
  );
  return answers.length ? answers.join("\n") : "  [PTR] No records";
}

async function fetchIpInfo(ip) {
  const nonPublicKind = getNonPublicIpKind(ip);
  if (nonPublicKind) {
    return {
      ip,
      provider: `Skipped (${nonPublicKind} IP address, not publicly routable)`,
      country: "N/A",
    };
  }

  const res = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`);
  if (!res.ok) throw new Error(`IP lookup failed (${res.status})`);
  const data = await res.json();
  if (data.success === false) {
    throw new Error(data.message || "IP lookup failed");
  }
  return {
    ip: data.ip || ip,
    provider: data.connection?.org || data.connection?.isp || "Unknown",
    country: data.country
      ? `${data.country}${data.country_code ? ` (${data.country_code})` : ""}`
      : "Unknown",
  };
}

function getVcardText(entity, key) {
  const row = entity?.vcardArray?.[1]?.find((entry) => entry[0] === key);
  const value = row?.[3];
  return Array.isArray(value) ? value.filter(Boolean).join(" ") : value;
}

function formatIpEntity(data) {
  const entities = data.entities || [];
  const registrants = entities.filter((ent) =>
    (ent.roles || []).includes("registrant")
  );
  const entity =
    registrants.find(
      (ent) => getVcardText(ent, "fn") || getVcardText(ent, "org")
    ) ||
    registrants[0] ||
    entities.find((ent) => getVcardText(ent, "org")) ||
    entities[0];

  if (!entity) return "";

  const name = getVcardText(entity, "fn") || getVcardText(entity, "org") || "";
  if (name && entity.handle && name !== entity.handle) {
    return `${name} (${entity.handle})`;
  }
  return name || entity.handle || "";
}

function formatRdap(data) {
  const events = (data.events || [])
    .map((e) => `${e.eventAction}: ${e.eventDate}`)
    .join("\n");
  const statuses = (data.status || []).join(", ");

  const isIpNetwork = Boolean(
    data.startAddress || data.endAddress || data.ipVersion || data.cidr0_cidrs
  );

  if (isIpNetwork) {
    const cidrs = (data.cidr0_cidrs || [])
      .map((c) => {
        const prefix = c.v4prefix || c.v6prefix || c.prefix;
        if (!prefix) return "";
        return c.length !== undefined ? `${prefix}/${c.length}` : prefix;
      })
      .filter(Boolean)
      .join(", ");
    const range =
      data.startAddress || data.endAddress
        ? `${data.startAddress || "N/A"} - ${data.endAddress || "N/A"}`
        : "";

    return [
      `Handle        : ${data.handle || "N/A"}`,
      `Name          : ${data.name || "N/A"}`,
      range ? `Range         : ${range}` : "",
      `CIDR          : ${cidrs || "N/A"}`,
      `Country       : ${data.country || "N/A"}`,
      `Org / Handle  : ${formatIpEntity(data) || "N/A"}`,
      `Status        : ${statuses || "N/A"}`,
      events ? `\nEvents:\n${events}` : "",
    ]
      .filter(Boolean)
      .join("\n");
  }

  const nameservers = (data.nameservers || [])
    .map((ns) => ns.ldhName)
    .filter(Boolean)
    .join(", ");

  const registrarEntity = (data.entities || []).find((ent) =>
    (ent.roles || []).includes("registrar")
  );
  const registrarName =
    registrarEntity?.vcardArray?.[1]?.find((row) => row[0] === "fn")?.[3] ||
    registrarEntity?.handle ||
    "N/A";

  return [
    `Handle / Name : ${data.ldhName || data.handle || "N/A"}`,
    `Registrar     : ${registrarName}`,
    `Status        : ${statuses || "N/A"}`,
    `Nameservers   : ${nameservers || "N/A"}`,
    events ? `\nEvents:\n${events}` : "",
  ]
    .filter(Boolean)
    .join("\n");
}

async function fetchWhoisRdap(target, isIp) {
  if (isIp) {
    const nonPublicKind = getNonPublicIpKind(target);
    if (nonPublicKind) {
      return `WHOIS/RDAP skipped: ${target} is a ${nonPublicKind} IP address (not publicly routable).`;
    }
  }

  const endpoint = isIp
    ? `https://rdap.org/ip/${encodeURIComponent(target)}`
    : `https://rdap.org/domain/${encodeURIComponent(target)}`;
  const res = await fetch(endpoint, {
    headers: {
      Accept: "application/rdap+json",
      "User-Agent": "RecoPrinting-CLI/1.0",
    },
  });
  if (!res.ok) throw new Error(`RDAP lookup failed (${res.status})`);
  const data = await res.json();
  return formatRdap(data);
}

async function scanTarget(target) {
  const isIp = IP_REGEX.test(target);

  let resolvedIp = isIp ? target : null;
  let dnsPromise;
  let ipInfoPromise;

  if (isIp) {
    dnsPromise = fetchReverseDns(target);
    ipInfoPromise = fetchIpInfo(target);
  } else {
    dnsPromise = fetchDnsRecords(target);
    ipInfoPromise = (async () => {
      const ip = await resolveFirstA(target);
      if (!ip) throw new Error("No A record");
      resolvedIp = ip;
      return fetchIpInfo(ip);
    })();
  }

  const [ipSettled, dnsSettled, whoisSettled] = await Promise.allSettled([
    ipInfoPromise,
    dnsPromise,
    fetchWhoisRdap(target, isIp),
  ]);

  return {
    ip:
      ipSettled.status === "fulfilled"
        ? ipSettled.value.ip
        : resolvedIp || "Not found",
    provider:
      ipSettled.status === "fulfilled" ? ipSettled.value.provider : "Unavailable",
    country:
      ipSettled.status === "fulfilled" ? ipSettled.value.country : "Unavailable",
    dns:
      dnsSettled.status === "fulfilled"
        ? dnsSettled.value
        : `DNS lookup error: ${dnsSettled.reason?.message || "Failed"}`,
    whois:
      whoisSettled.status === "fulfilled"
        ? whoisSettled.value
        : `WHOIS/RDAP error: ${whoisSettled.reason?.message || "Failed"}`,
  };
}

function printHelp() {
  console.log("RecoPrinting - Intelligence Gathering Platform");
  console.log("");
  console.log("Usage: reco <ip-or-domain>");
  console.log("");
  console.log("Examples:");
  console.log("  reco example.com");
  console.log("  reco 1.1.1.1");
  console.log("");
  console.log("Options:");
  console.log("  -h, --help    Show this help");
}

function printResult(result) {
  console.log("[ RESULTS ]");
  console.log(`IP Address : ${result.ip}`);
  console.log(`Provider   : ${result.provider}`);
  console.log(`Country    : ${result.country}`);
  console.log("");
  console.log("[ DNS ]");
  console.log(result.dns);
  console.log("");
  console.log("[ WHOIS / RDAP ]");
  console.log(result.whois);
}

async function main() {
  const args = process.argv.slice(2);

  if (args.includes("-h") || args.includes("--help")) {
    printHelp();
    return;
  }

  if (args.length === 0) {
    printHelp();
    process.exitCode = 1;
    return;
  }

  if (args[0].startsWith("-")) {
    console.error(`Unknown option: ${args[0]}`);
    console.error("");
    printHelp();
    process.exitCode = 1;
    return;
  }

  const target = normalizeTarget(args[0]);
  if (!target) {
    console.error("Error: target cannot be empty.");
    console.error("");
    printHelp();
    process.exitCode = 1;
    return;
  }

  const result = await scanTarget(target);
  printResult(result);
}

main().catch((err) => {
  console.error(`Error: ${err?.message || err}`);
  process.exitCode = 1;
});
