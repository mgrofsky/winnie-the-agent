// Operator console front-end.
//
// Everything this page shows was typed by attackers, so the rules are strict and simple:
// - DOM is built only with createElement and textContent (the el() helper below). There is
//   no HTML parsing anywhere in this file.
// - Data never becomes an attribute. The exceptions: record, approval, digest, detection
//   and honeytoken names that match the server's own patterns may build in-app routes or
//   API paths, and a few fixed sets (judgement, status, tier, transcript role, table
//   alignment) choose a CSS class through a lookup table. A feed id that matches the
//   server's feed id pattern builds element ids for labels, and a catalog feed's terms link
//   keeps its href only when it parses as a plain https URL. Timestamps become a title only
//   after they parse as dates. A digest's Markdown link keeps its href only when the target
//   is one of those in-app routes, rebuilt from its checked parts.
// - State lives in memory and in the URL hash. Nothing is stored in the browser.
//
// Layout of this file: constants, DOM and format helpers, the API client, shared widgets,
// the shell (header, router, polling), then one function per screen.

"use strict";

(function () {
  // ---- constants ------------------------------------------------------------------------

  const POLL_MS = 30000;
  const LIVE_POLL_MS = 5000;
  const LOADING_DELAY_MS = 250;
  const REVEAL_MS = 60000;
  const STALE_WARN_HOURS = 6;
  const STALE_BAD_HOURS = 24;
  const PER_PAGE = 50;
  const FILTER_NARROW_AT = 10;        // a filter panel with more options starts with a narrowing box
  const TRANSCRIPT_PER = 100;
  const MORE_LINES = 6;
  const MORE_CHARS = 600;
  const SAVE_REVOKE_MS = 60000;

  // Same patterns the server enforces (agents/ui/api.py).
  const RECORD_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/;
  const APPROVAL_ID_RE = /^a-[0-9a-f]{12}$/;
  // Targets named in a bulk confirmation before "and N more".
  const BULK_TARGETS_SHOWN = 3;
  // Detection file names listed in a bulk confirmation before "and N more".
  const BULK_FILES_SHOWN = 10;
  const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
  const DETECTION_RE = /^[0-9a-f]{8}-[a-z0-9-]{1,60}\.yml$/;
  const TOKEN_NAME_RE = /^[A-Za-z0-9_.-]{1,64}$/;
  const PROTOCOL_RE = /^[a-z0-9]{1,16}$/;
  const COUNTRY_RE = /^[A-Z]{2}$/;
  const FRAMEWORK_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$/;
  const TECHNIQUE_RE = /^T\d{4}(\.\d{3})?$/;
  // A behaviour, indicator, feed or technique id, or a rule's rule.<source>.<rule id> (a
  // Sigma rule's UUID, a YARA rule's name, a STIX indicator's id or a Suricata alert's
  // gid:sid), as agents/ui/api.py's RULE_SIGNAL_PATTERN.
  const SIGNAL_RE = /^(?:[a-z0-9][a-z0-9_.-]{1,63}|rule\.[a-z0-9][a-z0-9_-]{0,47}\.(?:(?:indicator--)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Za-z_][A-Za-z0-9_]{0,127}|[1-9][0-9]{0,9}:[1-9][0-9]{0,9}))$/;
  // What a record is (agents/identity.py), strongest first, with the words the console uses.
  const IDENTITIES = [["chain", "Multi-stage chain"], ["agent", "AI agent"],
    ["replay", "Replayed script"], ["probe", "Single-GET prober"],
    ["behaviour", "Behaviour"], ["framework", "Framework-like"], ["tool", "Tool"],
    ["research", "Research scanner"], ["unidentified", "Unidentified"]];
  const IDENTITY_CLASSES = IDENTITIES.map(([key]) => key);
  // What kind of network a source is on (agents/netclass.py): the class, its words, and a
  // text glyph whose shape tells the classes apart (colour only repeats it). Fixed text;
  // the server's answer only picks a row.
  const NETCLASSES = [["cloud", "Cloud provider", "\u2601\uFE0E"], ["hosting", "Hosting / data centre", "\u25A4"],
    ["vpn", "VPN or proxy", "\u25D0"], ["tor", "Tor exit", "\u25C9"], ["cdn", "Content network", "\u2756"],
    ["isp", "Residential ISP", "\u2302"], ["mobile", "Mobile carrier", "\u25AF"], ["business", "Business", "\u25A5"],
    ["education", "Education / research", "\u270E\uFE0E"], ["government", "Government", "\u2696\uFE0E"],
    ["scanner", "Research scanner", "\u2316"], ["unknown", "Unknown", "?"]];
  const NETCLASS_KEYS = NETCLASSES.map(([key]) => key);
  // A source's actor assessment (agents/actor.py): each key with its words. Fixed text; the
  // server's answer only picks a row.
  const ACTORS = [["unknown", "Unknown"], ["research", "Research scanner"],
    ["automated", "Automated scanning or botnet"], ["low_skill", "Low-skill operator"],
    ["experienced", "Experienced operator"], ["tracked_group", "Linked to a tracked group"]];
  const ACTOR_KEYS = ACTORS.map(([key]) => key);
  // A MITRE Engage activity id (agents/engage.py): an engagement or a strategic activity.
  const ENGAGE_RE = /^(EAC|SAC)\d{4}$/;
  const ACTOR_CATEGORIES = [["network", "Network"], ["location", "Location"],
    ["prior_activity", "Prior activity"], ["tactics", "Tactics"], ["tooling", "Tooling"],
    ["behaviour", "Behaviour"]];
  const NET_BASIS = { range: "an operator range file", type_db: "a database type field",
    asn: "the AS number list", name: "a word in the network owner's name", none: "nothing matched" };
  const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/;
  const COMPACT_TIME_RE = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/;
  const SESSION_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
  // An IPv4 or IPv6 address as the log writes it: only these characters reach a link.
  const ADDRESS_RE = /^[0-9A-Fa-f:.]{2,45}$/;
  const SOURCE_NET_RE = /^[0-9A-Fa-f:]{2,39}\/64$/;   // an IPv6 source group
  const USER_TIME_RE = /^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?(Z|[+-]\d{2}:\d{2})?)?$/;
  // Threat feeds (agents/feeds.py): a feed id, and the fields a custom feed has.
  const FEED_ID_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;
  const FEED_FORM_FIELDS = ["name", "id", "url", "format", "kind", "column", "has_header",
    "list_path", "value_path", "key_header", "key_prefix", "secret_env", "secret_file",
    "interval_minutes", "expires_hours", "enabled", "on"];

  // Every API path this page requests. Ids are checked against their pattern by the caller
  // and URL-encoded here as well.
  const enc = encodeURIComponent;
  const API = {
    session: "/api/session",
    overview: "/api/overview",
    records: "/api/records",
    record: (id) => "/api/records/" + enc(id),
    transcript: (id) => "/api/records/" + enc(id) + "/transcript",
    replies: (id) => "/api/records/" + enc(id) + "/replies",
    activity: "/api/activity",
    activitySession: (id) => "/api/activity/session/" + enc(id),
    queue: "/api/queue",
    approve: (id) => "/api/queue/" + enc(id) + "/approve",
    reject: (id) => "/api/queue/" + enc(id) + "/reject",
    bulk: "/api/queue/bulk",
    blocklist: "/api/blocklist",
    unblock: "/api/blocklist/unblock",
    enforce: "/api/blocklist/enforce",
    digests: "/api/digests",
    digest: (day) => "/api/digests/" + enc(day),
    decoy: "/api/decoy",
    playbooks: "/api/playbooks",
    detections: "/api/detections",
    detection: (kind, name) => "/api/detections/" + enc(kind) + "/" + enc(name),
    honeytokens: "/api/honeytokens",
    map: "/api/map",
    feeds: "/api/feeds",
    feedSwitch: "/api/feeds/switch",
    feedTitles: "/api/feeds/titles",
    rules: "/api/rules",
    rulesCovered: "/api/rules/covered",
    rulesSwitch: "/api/rules/switch",
    rulesBulk: "/api/rules/bulk_off",
    feedAdd: "/api/feeds/add",
    feedRemove: "/api/feeds/remove",
    feedTest: "/api/feeds/test",
    settings: "/api/settings",
    knownSave: "/api/settings/known/save",
    knownRemove: "/api/settings/known/remove",
    indicatorsSave: "/api/settings/indicators/save",
    behavioursSave: "/api/settings/behaviours/save",
    switchesSave: "/api/settings/switches/save",
  };

  const JUDGEMENTS = ["BENIGN", "SUSPICIOUS", "MALICIOUS"];
  const JUDGEMENT_CLASS = { BENIGN: "j-benign", SUSPICIOUS: "j-suspicious", MALICIOUS: "j-malicious" };
  const STATUS_CLASS = {
    pending: "st-pending", executing: "st-pending", done: "st-ok", failed: "st-bad",
    rejected: "st-neutral", expired: "st-neutral",
  };
  const TIER_CLASS = { local: "tier-local", notify: "tier-notify", enforce: "tier-enforce" };
  const ROLE_CLASS = { input: "turn t-input", response: "turn t-response" };
  const ROLE_LABEL = { input: "attacker", response: "decoy" };
  const HEALTH_MARK = { ok: "OK", warn: "Check", bad: "Problem" };
  const ACTIVITY_KINDS = [
    ["connection", "Connection"], ["login", "Login attempt"], ["input", "Input"], ["reply", "Reply"],
    ["request", "Request"], ["transfer", "Transfer"], ["register", "Register"], ["call", "Call attempt"],
    ["error", "Error"], ["close", "Close"], ["other", "Other"],
  ];
  const ACTIVITY_KIND_LABEL = Object.fromEntries(ACTIVITY_KINDS);
  const ACTIVITY_WINDOWS = { "1h": 3600000, "24h": 86400000, "7d": 7 * 86400000 };

  const SECTIONS = [
    { key: "overview", label: "Overview", hash: "#/" },
    { key: "queue", label: "Queue", hash: "#/queue" },
    { key: "records", label: "Records", hash: "#/records" },
    { key: "digests", label: "Digests", hash: "#/digests" },
    { key: "decoy", label: "Decoy", hash: "#/decoy" },
    { key: "playbooks", label: "Playbooks", hash: "#/playbooks" },
    { key: "activity", label: "Activity", hash: "#/activity" },
    { key: "map", label: "Map", hash: "#/map" },
    { key: "feeds", label: "Feeds", hash: "#/feeds" },
    { key: "rules", label: "Rules", hash: "#/rules" },
    // Past the tenth: reached from the navigation, with no number key.
    { key: "settings", label: "Settings", hash: "#/settings" },
  ];
  const NUMBER_KEYS = 10;

  const state = {
    session: null,     // {csrf, actions, operator}; csrf is never shown
    view: null,        // {refresh(kind)} of the current screen
    gen: 0,            // bumped on every navigation; late answers for old screens are dropped
    pollTimer: null,
    confirm: null,     // the open confirmation panel, if any
    revealed: null,    // the one revealed honeytoken, if any
    signedOut: false,
    pending: 0,
    knownShown: false, // the "Known sources" control: show [known_sources] addresses
    knownEntries: [],  // their entry names, as the last answer listed them
  };
  const shell = { main: null, links: {}, badge: null, mode: null, updated: null };

  // ---- DOM helpers ----------------------------------------------------------------------

  // el(tag, classOrOptions, ...children). Options: cls, text, attrs (fixed names and values
  // chosen in this file), on (event listeners). Children: nodes, strings (become text
  // nodes), arrays, or null/false (skipped).
  function el(tag, opts, ...kids) {
    const node = document.createElement(tag);
    if (typeof opts === "string") {
      node.className = opts;
    } else if (opts) {
      if (opts.cls) node.className = opts.cls;
      if (opts.text !== undefined && opts.text !== null) node.textContent = String(opts.text);
      if (opts.attrs) {
        for (const name of Object.keys(opts.attrs)) node.setAttribute(name, opts.attrs[name]);
      }
      if (opts.on) {
        for (const name of Object.keys(opts.on)) node.addEventListener(name, opts.on[name]);
      }
    }
    append(node, kids);
    return node;
  }

  function append(node, kids) {
    for (const kid of kids) {
      if (kid === null || kid === undefined || kid === false) continue;
      if (Array.isArray(kid)) append(node, kid);
      else if (kid instanceof Node) node.append(kid);
      else node.append(document.createTextNode(String(kid)));
    }
  }

  // Replaces a node's children. Unlike the native replaceChildren, null entries are
  // skipped instead of becoming the text "null".
  function setKids(node, ...kids) {
    node.replaceChildren();
    append(node, kids);
  }

  function button(label, onClick, cls) {
    const b = el("button", { cls: "btn", attrs: { type: "button" }, text: label });
    if (cls) b.classList.add(...cls.split(" "));
    b.addEventListener("click", onClick);
    return b;
  }

  function link(href, ...kids) {
    return el("a", { attrs: { href: href } }, ...kids);
  }

  // A value from a fixed table, looked up without touching the prototype chain.
  function lookup(table, key, fallback) {
    return typeof key === "string" && Object.prototype.hasOwnProperty.call(table, key)
      ? table[key] : fallback;
  }

  function str(value) {
    if (value === null || value === undefined) return "";
    if (typeof value === "string") return value;
    if (typeof value === "number" || typeof value === "boolean") return String(value);
    return JSON.stringify(value);
  }

  function arr(value) {
    return Array.isArray(value) ? value : [];
  }

  function obj(value) {
    return value && typeof value === "object" && !Array.isArray(value) ? value : {};
  }

  // ---- format helpers -------------------------------------------------------------------

  const NUMBER = new Intl.NumberFormat("en-US");

  function num(value) {
    return typeof value === "number" && isFinite(value) ? NUMBER.format(value) : "-";
  }

  function bytes(value) {
    if (typeof value !== "number" || !isFinite(value)) return "-";
    if (value < 1024) return NUMBER.format(value) + " B";
    if (value < 1024 * 1024) return (value / 1024).toFixed(1) + " KiB";
    if (value < 1024 * 1024 * 1024) return (value / 1024 / 1024).toFixed(1) + " MiB";
    return (value / 1024 / 1024 / 1024).toFixed(2) + " GiB";
  }

  function yesNo(value) {
    return value === true ? "yes" : value === false ? "no" : "-";
  }

  function fmtValue(value) {
    if (value === null || value === undefined) return "-";
    if (typeof value === "number") return num(value);
    if (typeof value === "boolean") return yesNo(value);
    if (Array.isArray(value)) return value.map(fmtValue).join(", ");
    return str(value);
  }

  function plural(n, one, many) {
    return num(n) + " " + (n === 1 ? one : many);
  }

  // ISO 8601 from the API, or the tuner's compact 20261117T195242Z. Anything else: null.
  function parseTime(value) {
    if (typeof value !== "string" || value.length > 40) return null;
    const m = COMPACT_TIME_RE.exec(value);
    let d;
    if (m) d = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
    else if (ISO_RE.test(value)) d = new Date(value);
    else return null;
    return isNaN(d.getTime()) ? null : d;
  }

  function absUtc(d) {
    return d.toISOString().slice(0, 19).replace("T", " ") + " UTC";
  }

  function clockUtc(d) {
    return d.toISOString().slice(11, 19);
  }

  function relative(d, now) {
    const diff = (d.getTime() - now) / 1000;
    const past = diff <= 0;
    const s = Math.abs(diff);
    let t;
    if (s < 45) return past ? "just now" : "in under a minute";
    if (s < 90 * 60) t = Math.max(1, Math.round(s / 60)) + "m";
    else if (s < 36 * 3600) t = Math.round(s / 3600) + "h";
    else if (s < 14 * 86400) {
      const days = Math.floor(s / 86400);
      const hours = Math.floor((s % 86400) / 3600);
      t = hours ? days + "d " + hours + "h" : days + "d";
    } else t = Math.round(s / 86400) + "d";
    return past ? t + " ago" : "in " + t;
  }

  // Relative time with the absolute UTC time on hover. Unparseable values are shown as
  // plain text with no title.
  function timeNode(value, fallback) {
    const d = parseTime(value);
    if (!d) {
      if (value === null || value === undefined || value === "") {
        return el("span", { cls: "faint", text: fallback || "-" });
      }
      return el("span", { cls: "mono wrap", text: str(value) });
    }
    const node = el("time", { text: relative(d, Date.now()) });
    node.dateTime = d.toISOString();
    node.title = absUtc(d);
    return node;
  }

  function hoursSince(value) {
    const d = parseTime(value);
    return d ? (Date.now() - d.getTime()) / 3600000 : null;
  }

  // ---- routes ---------------------------------------------------------------------------

  function recordHref(id) {
    return typeof id === "string" && RECORD_ID_RE.test(id) ? "#/records/" + enc(id) : null;
  }

  function approvalHref(id) {
    return typeof id === "string" && APPROVAL_ID_RE.test(id) ? "#/queue?all=1&focus=" + id : null;
  }

  function digestHref(day) {
    return typeof day === "string" && DAY_RE.test(day) ? "#/digests/" + day : null;
  }

  // Hash for an in-app path with query values typed by the operator (filters, pages).
  function hashFor(path, params) {
    const q = new URLSearchParams();
    for (const key of Object.keys(params || {})) {
      const value = params[key];
      if (value !== undefined && value !== null && value !== "") q.set(key, String(value));
    }
    const s = q.toString();
    return "#" + path + (s ? "?" + s : "");
  }

  function pageParam(params, name) {
    const n = Number.parseInt(params.get(name) || "1", 10);
    return Number.isFinite(n) && n >= 1 && n <= 1000000 ? n : 1;
  }

  function recordLink(id, ...kids) {
    const href = recordHref(id);
    return href ? link(href, ...kids) : el("span", null, ...kids);
  }

  // ---- API client -----------------------------------------------------------------------

  class ApiError extends Error {
    constructor(status, message) {
      super(message);
      this.status = status;
    }
  }

  // The screens that list or count events, sources or records: known sources are left out
  // of their answers unless the "Known sources" control asks for them.
  const KNOWN_PATHS = [API.overview, API.records, API.activity, API.map, API.queue,
    API.blocklist, API.decoy, API.honeytokens];

  async function request(method, path, params, body) {
    let url = path;
    const knownParam = method === "GET" && state.knownShown && KNOWN_PATHS.includes(path);
    if (params || knownParam) {
      const q = new URLSearchParams();
      for (const key of Object.keys(params || {})) {
        const value = params[key];
        if (value !== undefined && value !== null && value !== "") q.set(key, String(value));
      }
      if (knownParam) q.set("known", "1");
      const s = q.toString();
      if (s) url += "?" + s;
    }
    const init = {
      method: method,
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      headers: { Accept: "application/json" },
    };
    if (body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.headers["X-Winnie-CSRF"] = state.session ? str(state.session.csrf) : "";
      init.body = JSON.stringify(body);
    }
    const liveRead = method === "GET" && (path === API.overview || path === API.map);
    if (liveRead) init.signal = AbortSignal.timeout(20000);
    let resp;
    try {
      resp = await fetch(url, init);
    } catch (err) {
      throw new ApiError(0, "The console server did not answer.");
    }
    let data = null;
    try {
      data = await resp.json();
    } catch (err) {
      data = null;
    }
    if (resp.status === 401) {
      showSignedOut();
      throw new ApiError(401, "not signed in");
    }
    if (!resp.ok) {
      const message = data && typeof data.error === "string" ? data.error : "HTTP " + resp.status;
      const err = new ApiError(resp.status, message);
      // A refused field, for an inline message: only names from the form's fixed list.
      if (data && FEED_FORM_FIELDS.includes(data.field)) err.field = data.field;
      // A known sources change that adds addresses, sent before it was confirmed.
      // It carries the addresses and ranges as the server parsed them, shown as text.
      if (data && data.needs_confirmation === true) {
        err.needsConfirmation = true;
        err.confirmation = {
          networks: arr(data.networks).map(str).slice(0, 20),
          more: Number.isSafeInteger(data.more) && data.more > 0 ? data.more : 0,
          widest: arr(data.widest).map(str).slice(0, 2),
          // The existing file's content is refused: the save replaces it.
          replacesFile: data.replaces_file === true,
        };
        // An operator file save: the ids it adds, changes and removes, and the hash of the
        // text the confirmation is for.
        if (typeof data.confirm_hash === "string" && /^[0-9a-f]{64}$/.test(data.confirm_hash)) {
          const more = obj(data.more);
          const count = (v) => (Number.isSafeInteger(v) && v > 0 ? v : 0);
          const onDisk = data.file_sha256;
          err.fileConfirmation = {
            hash: data.confirm_hash,
            // The file the confirmation was shown against ("none": no file).
            file: typeof onDisk === "string" && /^([0-9a-f]{64}|none)$/.test(onDisk) ? onDisk : "none",
            added: arr(data.added).map(str).slice(0, 20),
            changed: arr(data.changed).map(str).slice(0, 20),
            removed: arr(data.removed).map(str).slice(0, 20),
            more: { added: count(more.added), changed: count(more.changed), removed: count(more.removed) },
            replaces: data.replaces_refused_file === true,
          };
          // A feature switch save: each key whose value changes, with its old and new
          // effective value, what turning it on or off makes possible, and who picks it up.
          if (Array.isArray(data.switches)) {
            const ini = data.config_sha256;
            err.switchConfirmation = {
              hash: err.fileConfirmation.hash,
              file: err.fileConfirmation.file,
              // The config.ini values the confirmation was shown against.
              config: typeof ini === "string" && /^[0-9a-f]{64}$/.test(ini) ? ini : undefined,
              keys: data.switches.slice(0, 20).map(obj).map((k) => ({
                key: str(k.key), label: str(k.label), before: str(k.before), after: str(k.after),
                afterFrom: str(k.after_from), note: str(k.note), context: str(k.context),
                pickup: arr(k.pickup).map(str).slice(0, 4),
              })),
              dropped: arr(data.dropped).map(str).slice(0, 25),
              replaces: data.replaces_refused_file === true,
            };
          }
        }
      }
      // A refused operator file save: each problem, as text.
      if (data && Array.isArray(data.problems)) err.problems = data.problems.slice(0, 60).map(str);
      throw err;
    }
    if (liveRead) {
      const count = path === API.overview ? data?.totals?.records : data?.totals?.events;
      if (!Number.isSafeInteger(count) || count < 0 ||
          (path === API.map && (!Array.isArray(data.items) || !Array.isArray(data.sources)))) {
        throw new ApiError(0, "The console returned an incomplete update.");
      }
    }
    if (method === "GET" && KNOWN_PATHS.includes(path) && data && typeof data === "object") {
      const known = obj(data.known_sources);
      state.knownEntries = arr(known.entries).filter((n) => typeof n === "string").slice(0, 64);
      syncKnownControls();
    }
    return data;
  }

  // ---- known sources ----------------------------------------------------------------------

  // The one "Known sources" control, drawn beside a screen's filters. It is shown only when
  // there are known sources ([known_sources] in config.ini or the Settings screen's entries).
  function knownControl() {
    const box = el("input", { attrs: { type: "checkbox", name: "known" } });
    box.checked = state.knownShown;
    box.addEventListener("change", () => {
      state.knownShown = box.checked;
      render();
    });
    const label = el("label", { cls: "field field-check known-toggle" }, box,
      el("span", { text: "Known sources" }));
    syncKnownControl(label);
    return label;
  }

  function syncKnownControl(label) {
    const names = state.knownEntries;
    label.hidden = names.length === 0;
    label.title = names.length
      ? "Show the known sources' addresses (" + names.join(", ") + "). They are hidden and counted out by default."
      : "";
  }

  function syncKnownControls() {
    for (const label of document.querySelectorAll(".known-toggle")) syncKnownControl(label);
  }

  // A row's "known source" tag, with the entry's name; null for any other source.
  function knownTag(item) {
    const name = typeof item.known_source === "string" ? item.known_source : "";
    return name ? el("span", { cls: "tag tag-known", text: "known: " + name.slice(0, 32) }) : null;
  }

  function apiGet(path, params) {
    return request("GET", path, params);
  }

  function apiPost(path, body) {
    return request("POST", path, null, body);
  }

  // ---- shared widgets -------------------------------------------------------------------

  function empty(text) {
    return el("div", { cls: "state", text: text });
  }

  function errorMessage(err) {
    if (!(err instanceof ApiError)) return "Something went wrong while drawing this view.";
    if (err.status === 0) return err.message;
    if (err.status === 404) return "Not found (" + err.message + ").";
    return "Request failed (" + err.status + "): " + err.message;
  }

  function errorState(err, retry) {
    return el("div", { cls: "state state-error", attrs: { role: "alert" } },
      errorMessage(err), retry ? button("Retry", retry, "btn-small") : null);
  }

  // Loads data into target. The loading line appears only when a load is slow, so fast
  // loads do not flash. A failed background refresh keeps what is on screen (the header
  // says the refresh failed); a failed first load shows the error with a retry.
  const filled = new WeakMap();

  async function fill(target, load, draw, quiet) {
    const gen = state.gen;
    const hadContent = filled.get(target) === "ok";
    let timer = null;
    if (!quiet || !hadContent) {
      timer = setTimeout(() => {
        if (gen === state.gen) target.replaceChildren(el("div", { cls: "state", text: "Loading..." }));
      }, LOADING_DELAY_MS);
    }
    try {
      const data = await load();
      if (gen !== state.gen || state.signedOut) return false;
      clearTimeout(timer);
      const out = draw(data);
      target.replaceChildren();
      // The server caps list and dict sizes and drops keys with hidden characters, and says
      // so with a top-level flag (a digest or detection uses the same flag for its text and
      // shows its own note).
      const d = obj(data);
      if (d.truncated === true && typeof d.text !== "string") {
        append(target, [el("p", { cls: "muted", text: "Part of this answer was cut at the server's size limits." })]);
      }
      append(target, [out]);
      filled.set(target, "ok");
      return true;
    } catch (err) {
      clearTimeout(timer);
      if (gen !== state.gen || state.signedOut) return false;
      if (!(quiet && hadContent)) {
        target.replaceChildren(errorState(err, () => fill(target, load, draw, false)));
        filled.set(target, "error");
      }
      if (!(err instanceof ApiError)) console.error(err);
      return false;
    }
  }

  // One line under a screen's title saying what the screen is.
  function intro(text) {
    return el("p", { cls: "intro", text: text });
  }

  function pageHead(title, ...extras) {
    return el("div", "page-head", el("h1", { text: title }), el("div", "spacer"), ...extras);
  }

  // A bordered section. Returns {node, head, body}.
  function section(title, opts) {
    const options = opts || {};
    const head = el("div", "section-head", el("h2", { text: title }), el("div", "spacer"),
      options.extra || null);
    const body = el("div", options.flush ? "section-body flush" : "section-body");
    const node = el("section", "section", head, body);
    return { node, head, body };
  }

  function kv(pairs) {
    const dl = el("dl", "kv");
    for (const pair of pairs) {
      if (!pair) continue;
      dl.append(el("dt", { text: pair[0] }), el("dd", null, pair[1]));
    }
    return dl;
  }

  // Scrollable monospace block for long or multi-line attacker text.
  function textBlock(text, cls) {
    const pre = el("pre", { cls: "text-block", text: str(text), attrs: { tabindex: "0" } });
    if (cls) pre.classList.add(...cls.split(" "));
    return pre;
  }

  // A record's narrative laid out in parts (headline, who / volume / target, what they did,
  // what it means, not seen) from the server's "layout" object. Every value is model or
  // attacker text and goes in as a text node. A record without parts (written before they
  // existed) shows its paragraph instead: through textBlock when "block" is set, otherwise
  // as a plain line.
  function narrativeView(layout, narrative, block) {
    const l = obj(layout);
    if (l.structured !== true) {
      return block ? textBlock(narrative) : el("div", { cls: "hit-narrative", text: str(narrative) });
    }
    const joined = (v) => arr(v).map(str).join(", ");
    const list = (title, items) => arr(items).length
      ? el("div", "nl-block", el("div", { cls: "label", text: title }),
        el("ul", "nl-list", arr(items).map((i) => el("li", { text: str(i) }))))
      : null;
    return el("div", "narrative-layout",
      str(l.headline) ? el("div", "nl-head", el("strong", { text: str(l.headline) }),
        el("span", { cls: "muted", text: " (" + str(l.judgement) + ")" })) : null,
      kv([
        ["Who", el("span", { cls: "wrap", text: joined(l.who) })],
        ["Volume", el("span", { text: joined(l.volume) })],
        ["Target", el("span", { cls: "wrap", text: joined(l.target) })],
      ]),
      list("What they did", l.actions),
      list("What it means", l.assessment),
      arr(l.not_seen).length ? el("p", { cls: "muted", text: "Not seen: " + joined(l.not_seen) }) : null);
  }

  // Short identifier (address, id, name): one line inside tables.
  function mono(text) {
    return el("span", { cls: "mono", text: str(text) });
  }

  // Where an address is (city, country, network owner) from the server's "geo" object, as
  // muted text after the address; nothing when the lookup is off or knows nothing. The
  // text comes from a database file, so it is a text node like everything else.
  function geoText(geo) {
    const short = str(obj(geo).short);
    const net = netNode(obj(geo).netclass);
    if (!short && !net) return null;
    return el("span", "geo", short ? el("span", { cls: "muted", text: " · " + short }) : null, net ? [" ", net] : null);
  }

  // The network class of an address (the server's geo.netclass): a glyph and a short label,
  // with the provider when asked. The glyph is hidden from screen readers; the label is the
  // text alternative. The provider comes from a data file or a database, so it is a text
  // node; the title is fixed text.
  function netNode(value, withProvider) {
    const v = obj(value);
    const hit = NETCLASSES.find(([key]) => key === v.class);
    if (!hit) return null;
    const conf = ["low", "medium", "high"].includes(v.confidence) ? v.confidence : "";
    const basis = NET_BASIS[v.basis] || "";
    const said = "Network: " + hit[1] + (conf ? ", " + conf + " confidence" : "") + (basis ? ", from " + basis : "");
    const provider = withProvider ? str(v.provider).slice(0, 64) : "";
    return el("span", { cls: "net net-" + hit[0], attrs: { title: said } },
      el("span", { cls: "net-icon", text: hit[2], attrs: { "aria-hidden": "true" } }),
      el("span", { cls: "net-label", text: hit[1] }),
      provider ? el("span", { cls: "net-provider", text: " · " + provider }) : null);
  }

  function netName(key) {
    const hit = NETCLASSES.find(([k]) => k === key);
    return hit ? hit[1] : key;
  }

  // The scenario site a request named (``[[sites]]``), as small muted text after the
  // service; nothing for a request on no site.
  function siteText(site) {
    const name = str(site);
    return name ? el("span", { cls: "muted site-name", text: " · " + name }) : null;
  }

  function addressNode(addr, geo) {
    return el("span", null, mono(addr), geoText(geo));
  }

  // What Shodan InternetDB knew about an address, from the server's "shodan" object: a
  // compact line that opens to the full lists, the lookup date and the credit. Nothing when
  // the feature is off or the file has no answer. Third-party data (host names are
  // attacker-influenced), so text nodes only, like everything else.
  function shodanNode(info, opts) {
    const s = obj(info);
    const short = str(s.short);
    if (!short) return null;
    const o = obj(opts);
    const list = (label, items) => arr(items).length
      ? [label, el("span", { cls: "mono wrap", text: arr(items).map(str).join(", ") })] : null;
    return el("details", "shodan",
      el("summary", { cls: "muted", text: (o.prefix ? "Shodan: " : "") + short }),
      kv([list("Ports", s.ports), list("Tags", s.tags), list("Known CVEs", s.vulns),
        list("Host names", s.hostnames), list("CPEs", s.cpes),
        ["Looked up", el("span", null, str(s.looked_up),
          o.note ? el("span", { cls: "muted", text: o.note }) : null)]]),
      el("div", { cls: "faint", text: "Data from Shodan InternetDB." }));
  }

  function clip(text, wide) {
    return el("span", { cls: wide ? "clip clip-wide mono" : "clip mono", text: str(text) });
  }

  function badge(text, cls) {
    const b = el("span", { cls: "badge", text: text });
    b.classList.add(cls);
    return b;
  }

  function judgementBadge(level) {
    const label = typeof level === "string" && level ? level : "UNKNOWN";
    return badge(label, lookup(JUDGEMENT_CLASS, label, "j-unknown"));
  }

  function statusBadge(status) {
    const label = typeof status === "string" && status ? status : "unknown";
    const b = badge(label, lookup(STATUS_CLASS, label, "st-neutral"));
    b.classList.add("plain");
    return b;
  }

  function tierBadge(tier) {
    const label = typeof tier === "string" && tier ? tier : "unknown";
    const b = badge(label, lookup(TIER_CLASS, label, "tier-local"));
    b.classList.add("plain");
    return b;
  }

  function tags(values) {
    const list = arr(values);
    if (!list.length) return el("span", { cls: "faint", text: "-" });
    return el("span", "tag-list", list.map((v) => el("span", { cls: "tag", text: str(v) })));
  }

  // columns: [{label, num?, cls?}]. rows: [{cells: [...], href?}]. A row with an href
  // navigates on click; its first link is the keyboard-reachable equivalent.
  function table(columns, rows, opts) {
    const headRow = el("tr", null, columns.map((c) =>
      el("th", { cls: c.num ? "num" : "", attrs: { scope: "col" }, text: c.label })));
    const tbody = el("tbody");
    for (const row of rows) {
      const tr = el("tr");
      row.cells.forEach((cell, i) => {
        const col = columns[i] || {};
        tr.append(el("td", col.num ? "num" : col.cls || "", cell));
      });
      if (row.href) {
        const href = row.href;
        tr.classList.add("nav-row");
        tr.addEventListener("click", (ev) => {
          if (ev.target.closest("a, button") || String(window.getSelection())) return;
          location.hash = href;
        });
      }
      tbody.append(tr);
    }
    const wrap = el("div", opts && opts.short ? "table-wrap short" : "table-wrap",
      el("table", null, el("thead", null, headRow), tbody));
    return wrap;
  }

  // "1-50 of 213" with previous/next links. hrefFor(page) builds the hash for a page.
  function pager(data, hrefFor) {
    const total = typeof data.total === "number" ? data.total : 0;
    const page = typeof data.page === "number" ? data.page : 1;
    const per = typeof data.per === "number" && data.per > 0 ? data.per : PER_PAGE;
    if (total <= per && page === 1) return null;
    const first = total ? Math.min(total, (page - 1) * per + 1) : 0;
    const last = Math.min(total, page * per);
    const prev = page > 1 ? link(hrefFor(page - 1), "Previous")
      : el("span", { cls: "disabled", text: "Previous" });
    const next = page * per < total ? link(hrefFor(page + 1), "Next")
      : el("span", { cls: "disabled", text: "Next" });
    return el("div", "pager", el("span", { text: num(first) + "-" + num(last) + " of " + num(total) }),
      el("span", "spacer"), prev, next);
  }

  function segmented(options, current, onPick) {
    return el("div", { cls: "segmented", attrs: { role: "group" } }, options.map(([value, label]) => {
      const b = button(label, () => onPick(value), "btn-small");
      b.setAttribute("aria-pressed", value === current ? "true" : "false");
      return b;
    }));
  }

  function notice(level, ...kids) {
    const cls = lookup({ ok: "notice notice-ok", warn: "notice notice-warn", bad: "notice notice-bad" },
      level, "notice");
    return el("div", { cls: cls, attrs: { role: "status" } }, ...kids);
  }

  // ---- confirmation panel ---------------------------------------------------------------

  // Opens below `after`. Restates what will happen, needs a second explicit click, and
  // starts with focus on Cancel so a stray Enter does nothing. Esc closes it.
  function openConfirm(after, opts) {
    closeConfirm();
    const returnFocus = document.activeElement;
    const status = el("div", { cls: "muted", attrs: { "aria-live": "polite" } });
    const go = button(opts.confirmLabel, () => run(), opts.danger ? "btn-danger-solid" : "btn-primary");
    const cancel = button("Cancel", () => close());
    // The title can name a target, so it is text only; the group gets a fixed label.
    const panel = el("div", { cls: opts.danger ? "confirm confirm-danger" : "confirm",
      attrs: { role: "group", "aria-label": "Confirmation" } },
    el("div", { cls: "confirm-title", text: opts.title }),
    kv(opts.rows),
    opts.note ? el("p", { cls: "muted", text: opts.note }) : null,
    status,
    el("div", "confirm-buttons", go, cancel));
    const handle = { busy: false, close: close };

    function close() {
      if (handle.busy) return;
      panel.remove();
      if (state.confirm === handle) state.confirm = null;
      if (returnFocus && returnFocus.isConnected) returnFocus.focus();
    }

    async function run() {
      handle.busy = true;
      go.disabled = true;
      cancel.disabled = true;
      status.textContent = "Sending...";
      try {
        await opts.onConfirm();
      } finally {
        handle.busy = false;
        panel.remove();
        if (state.confirm === handle) state.confirm = null;
      }
    }

    after.after(panel);
    state.confirm = handle;
    cancel.focus();
  }

  function closeConfirm() {
    if (state.confirm && !state.confirm.busy) state.confirm.close();
  }

  // ---- shell: header, router, polling ---------------------------------------------------

  function buildShell() {
    const icons = document.getElementById("console-icons").content;
    const icon = (name) => icons.querySelector('[data-icon="' + name + '"]').cloneNode(true);
    const nav = el("nav", { cls: "nav sidebar", attrs: { id: "console-navigation", "aria-label": "Sections" } });
    const groups = [
      ["Monitor", ["overview", "activity", "map"]],
      ["Investigate", ["records", "digests"]],
      ["Respond", ["queue", "playbooks"]],
      ["System", ["decoy", "feeds", "rules", "settings"]],
    ];
    for (const [name, keys] of groups) {
      const group = el("div", { cls: "nav-group", attrs: { role: "group", "aria-label": name } },
        el("span", { cls: "nav-group-label", text: name, attrs: { "aria-hidden": "true" } }));
      for (const key of keys) {
        const i = SECTIONS.findIndex((section) => section.key === key);
        const sec = SECTIONS[i];
        const a = link(sec.hash, icon(key), el("span", { cls: "nav-label", text: sec.label }));
        a.setAttribute("title", sec.label);
        a.setAttribute("aria-label", sec.label);
        if (i < NUMBER_KEYS) a.setAttribute("aria-keyshortcuts", String((i + 1) % 10));
        if (key === "queue") {
          shell.badge = el("span", { cls: "nav-badge" });
          shell.badge.hidden = true;
          a.append(shell.badge);
        }
        shell.links[key] = a;
        group.append(a);
      }
      nav.append(group);
    }

    const narrow = window.matchMedia("(max-width: 760px)");
    const toggle = button("", () => setCollapsed(!document.body.classList.contains("nav-collapsed")),
      "nav-toggle");
    toggle.append(icon("sidebar"));
    toggle.setAttribute("aria-controls", nav.id);
    function setCollapsed(collapsed) {
      document.body.classList.toggle("nav-collapsed", collapsed);
      toggle.setAttribute("aria-expanded", String(!collapsed));
      const label = collapsed ? "Expand navigation" : "Collapse navigation";
      toggle.setAttribute("aria-label", label);
      toggle.title = label;
    }
    setCollapsed(narrow.matches);
    narrow.addEventListener("change", () => setCollapsed(narrow.matches));
    nav.addEventListener("click", (event) => {
      if (narrow.matches && event.target.closest("a")) setCollapsed(true);
    });

    const actions = state.session.actions === true;
    shell.mode = el("span", { cls: actions ? "mode mode-actions" : "mode",
      text: actions ? "Actions enabled" : "Read-only" });
    const operator = str(state.session.operator);
    const who = operator ? el("span", { cls: "updated", text: operator }) : null;
    shell.updated = el("span", { cls: "updated", attrs: { "aria-live": "polite" } });
    const refresh = button("Refresh", manualRefresh, "btn-small");
    refresh.setAttribute("aria-keyshortcuts", "r");

    refresh.prepend(icon("refresh"));
    const header = el("header", "header",
      el("div", "brand", "Winnie the Agent"), toggle,
      el("div", "header-right", shell.mode, who, shell.updated, refresh));
    shell.main = el("main", "main");
    const hint = el("div", { cls: "footer-hint",
      text: "Keys: 1-9 and 0 switch sections, r refreshes, / searches records or activity, Esc closes a confirmation." });
    // [geoip] attribution (free databases require credit), plain text.
    const credit = str(state.session.attribution);
    document.body.replaceChildren(header, nav, shell.main, el("footer", "console-footer", hint,
      credit ? el("div", { cls: "footer-hint", text: credit }) : null));
  }

  function setNav(key) {
    for (const sec of SECTIONS) {
      const a = shell.links[sec.key];
      if (sec.key === key) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
  }

  function setTitle(name) {
    const count = state.pending > 0 ? "(" + state.pending + ") " : "";
    document.title = count + name + " - Winnie console";
    state.title = name;
  }

  function markUpdated(ok) {
    const now = new Date();
    if (ok) {
      shell.updated.textContent = "Updated " + clockUtc(now) + " UTC";
      shell.updated.classList.remove("updated-failed");
    } else {
      shell.updated.textContent = "Refresh failed " + clockUtc(now) + " UTC";
      shell.updated.classList.add("updated-failed");
    }
  }

  function safeDecode(part) {
    try {
      return decodeURIComponent(part);
    } catch (err) {
      return "";
    }
  }

  function parseHash() {
    const raw = location.hash.replace(/^#/, "") || "/";
    const qi = raw.indexOf("?");
    const path = qi >= 0 ? raw.slice(0, qi) : raw;
    const params = new URLSearchParams(qi >= 0 ? raw.slice(qi + 1) : "");
    const parts = path.split("/").filter(Boolean).map(safeDecode);
    return { parts, params };
  }

  function resolve(route) {
    const [a, b, c, d] = route.parts;
    if (d !== undefined || (c !== undefined && a !== "activity")) return { view: viewNotFound, key: null };
    if (!a) return { view: viewOverview, key: "overview" };
    if (a === "queue" && !b) return { view: viewQueue, key: "queue" };
    if (a === "records" && !b) return { view: viewRecords, key: "records" };
    if (a === "records") return { view: viewRecord, key: "records" };
    if (a === "digests") return { view: viewDigests, key: "digests" };
    if (a === "decoy" && !b) return { view: viewDecoy, key: "decoy" };
    if (a === "playbooks" && !b) return { view: viewPlaybooks, key: "playbooks" };
    if (a === "activity" && !b) return { view: viewActivity, key: "activity" };
    if (a === "activity" && b === "session" && c !== undefined) return { view: viewActivitySession, key: "activity" };
    if (a === "map" && !b) return { view: viewMap, key: "map" };
    if (a === "feeds" && !b) return { view: viewFeeds, key: "feeds" };
    if (a === "rules" && !b) return { view: viewRules, key: "rules" };
    if (a === "settings" && !b) return { view: viewSettings, key: "settings" };
    return { view: viewNotFound, key: null };
  }

  function render() {
    if (state.signedOut) return;
    if (state.confirm) {
      state.confirm.busy = false;
      closeConfirm();
    }
    hideRevealed();
    // A screen with its own timers (the map) stops them before the next one is drawn.
    if (state.view && state.view.stop) state.view.stop();
    const route = parseHash();
    const { view, key } = resolve(route);
    state.gen += 1;
    setNav(key);
    shell.main.replaceChildren();
    state.view = view(route, shell.main) || {};
    startPolling();
    window.scrollTo(0, 0);
    refreshView("initial");
  }

  // kind: "initial" (first draw of a screen), "poll" (background) or "manual"
  // (the Refresh control). Screens skip parts that would lose what the operator is doing.
  async function refreshView(kind) {
    const view = state.view;
    if (!view || !view.refresh) return;
    const gen = state.gen;
    let ok = false;
    try {
      ok = await view.refresh(kind);
    } catch (err) {
      console.error(err);
    }
    if (gen === state.gen && !state.signedOut && !view.managesStatus) markUpdated(ok !== false);
  }

  async function updatePendingBadge() {
    if (state.view && state.view.handlesPending) return;
    const gen = state.gen;
    try {
      const data = await apiGet(API.queue, { per: 1 });
      if (gen === state.gen && !state.signedOut) setPendingCount(typeof data.total === "number" ? data.total : 0);
    } catch (err) {
      return;
    }
  }

  function setPendingCount(count) {
    state.pending = count;
    shell.badge.hidden = state.pending === 0;
    shell.badge.textContent = num(state.pending);
    shell.links.queue.setAttribute("aria-label",
      "Queue, " + plural(state.pending, "pending approval", "pending approvals"));
    if (state.title) setTitle(state.title);
  }

  function manualRefresh() {
    if (state.signedOut) return;
    closeConfirm();
    refreshView("manual");
    updatePendingBadge();
  }

  function pollTick() {
    if (state.signedOut || state.confirm || document.hidden) return;
    refreshView("poll");
    updatePendingBadge();
  }

  function startPolling() {
    stopPolling();
    if (!document.hidden) state.pollTimer = setInterval(pollTick, state.view?.pollMs || POLL_MS);
  }

  function stopPolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = null;
  }

  function showSignedOut() {
    if (state.signedOut) return;
    state.signedOut = true;
    if (state.view && state.view.stop) state.view.stop();
    stopPolling();
    hideRevealed();
    document.title = "Signed out - Winnie console";
    document.body.replaceChildren(el("main", "signed-out",
      el("h1", { text: "Signed out" }),
      el("p", { text: "This console session is no longer valid. The server may have restarted or its token changed." }),
      el("p", { text: "Open the sign-in link printed in the server log to sign in again." })));
  }

  function onKey(ev) {
    if (ev.key === "Escape" && state.confirm) {
      ev.preventDefault();
      closeConfirm();
      return;
    }
    if (ev.ctrlKey || ev.metaKey || ev.altKey || state.signedOut || !shell.main ||
        document.body.classList.contains("map-display")) return;
    const target = ev.target;
    if (target instanceof Element && target.closest("input, select, textarea, button, [contenteditable]")) return;
    if (ev.key === "r") {
      manualRefresh();
    } else if (/^[0-9]$/.test(ev.key)) {
      // 1-9 are the first nine sections and 0 the tenth.
      location.hash = SECTIONS[ev.key === "0" ? 9 : Number(ev.key) - 1].hash;
    } else if (ev.key === "/") {
      const search = shell.main.querySelector("input[data-search]");
      if (search) {
        ev.preventDefault();
        search.focus();
      }
    }
  }

  async function boot() {
    try {
      state.session = await apiGet(API.session);
    } catch (err) {
      if (err.status === 401) return;
      document.body.replaceChildren(el("main", "signed-out",
        el("h1", { text: "Console unavailable" }),
        el("p", { text: errorMessage(err) }),
        button("Try again", boot)));
      return;
    }
    buildShell();
    window.addEventListener("hashchange", render);
    document.addEventListener("keydown", onKey);
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) {
        stopPolling();
      } else {
        pollTick();
        startPolling();
      }
    });
    render();
    updatePendingBadge();
  }

  // ---- screen: overview -----------------------------------------------------------------

  function viewOverview(route, main) {
    setTitle("Overview");
    const win = route.params.get("window") === "7d" ? "7d" : "24h";
    const windowLabel = win === "7d" ? "last 7 days" : "last 24 hours";
    const toggle = segmented([["24h", "Last 24 hours"], ["7d", "Last 7 days"]], win, (value) => {
      location.hash = hashFor("/", value === "7d" ? { window: "7d" } : {});
    });
    const preview = createMapPreview();
    const note = el("div", "overview-note");
    const queueLabel = el("strong", { cls: "overview-queue-label", text: "Pending approvals" });
    const queueDetail = el("span", { cls: "overview-queue-detail" });
    const queueLink = link("#/queue", "Open queue");
    queueLink.classList.add("btn", "btn-small");
    const queue = el("div", "overview-queue", el("div", null, queueLabel, queueDetail), queueLink);
    const records = tile("Records, " + windowLabel, "—");
    const honey = tile("Honeytoken use", "—");
    const newest = tile("Newest record", "—");
    const incidents = section("Recent incidents", { flush: true, extra: link("#/records", "View records →") });
    const judgement = section("By judgement, " + windowLabel);
    const protocol = section("By protocol, " + windowLabel);
    const health = section("Pipeline health", { flush: true });
    const urgentChecks = el("div");
    const otherChecks = el("div");
    const moreChecks = el("summary");
    const healthMore = el("details", "overview-health-more", moreChecks, otherChecks);
    healthMore.hidden = true;
    health.body.append(urgentChecks, healthMore);
    const sources = section("Top sources, " + windowLabel, { flush: true });
    const hits = section("Honeytoken use", { flush: true });
    const detail = el("div", "overview-body",
      el("div", "overview-metrics", queue, records, honey, newest),
      el("div", "overview-investigation", incidents.node, preview.node),
      el("div", "overview-signals", judgement.node, protocol.node, health.node),
      el("div", "overview-secondary", sources.node, hits.node));
    main.append(el("div", "overview-page", pageHead("Overview", toggle),
      intro("Live signal and response posture"), note, detail));

    const recentTable = table(["Last seen", "Severity", "Source", "Service", "Summary"].map((label) => ({ label })), [], { short: true });
    const sourceTable = table([{ label: "Source" }, { label: "Records", num: true }, { label: "Worst" }], [], { short: true });
    const hitItems = el("ul", "hit-list");
    const updateRecent = overviewList(incidents.body, recentTable, "No incidents in this window.", (r) => r.id,
      (r) => el("tr", null, el("td", null, recordLink(r.id, timeNode(r.time))), el("td", null, judgementBadge(r.judgement)),
        el("td", null, mono(r.src_ip)), el("td", null, mono(r.protocol)),
        el("td", null, el("span", { cls: "clip clip-wide", text: str(r.summary) }))));
    const updateSources = overviewList(sources.body, sourceTable, "No sources in this window.", (s) => s.src_ip,
      (s) => el("tr", null, el("td", null, addressNode(s.src_ip, s.geo), shodanNode(s.shodan, { prefix: true })),
        el("td", { cls: "num", text: num(s.records) }), el("td", null, judgementBadge(s.worst))));
    const updateHits = overviewList(hits.body, hitItems, "No stored record used a honeytoken in this window.", (r) => r.id, hitItem);

    function renderData(data) {
      const totals = obj(data.totals), h = obj(data.health), approvals = obj(data.approvals);
      const pending = Number(approvals.pending) || 0;
      const matches = arr(data.honeytoken_hits);
      queueLabel.textContent = plural(pending, "pending approval", "pending approvals");
      queue.classList.toggle("tile-attention", pending > 0);
      setKids(queueDetail, pending && approvals.soonest_expiry
        ? ["Soonest expires ", timeNode(approvals.soonest_expiry)] : null);
      setPendingCount(pending);
      function metric(node, value, sub) {
        setKids(node.querySelector(".tile-value"), value);
        setKids(node.querySelector(".tile-sub"), sub);
      }
      metric(records, num(totals.records), plural(totals.sessions || 0, "session", "sessions") + ", " +
        plural(totals.campaigns || 0, "campaign", "campaigns"));
      metric(honey, num(data.honeytoken_records), matches.length
        ? ["Newest ", timeNode(matches[0].last_seen || matches[0].first_seen)] : "None seen");
      metric(newest, timeNode(h.newest_record, "None"), plural(h.records_total || 0, "record", "records") + " stored");
      updateRecent(arr(data.recent_incidents));
      updateSources(arr(data.top_sources));
      updateHits(matches);
      const byJ = obj(totals.by_judgement);
      const jEntries = [...JUDGEMENTS, ...Object.keys(byJ).filter((j) => !JUDGEMENTS.includes(j))]
        .map((j) => [j, Number(byJ[j]) || 0]);
      const pEntries = Object.entries(obj(totals.by_protocol))
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
      function replaceChanged(body, node) {
        if (!node.isEqualNode(body.firstChild)) body.replaceChildren(node);
      }
      replaceChanged(judgement.body, totals.records
        ? bars(jEntries, judgementBadge, (j) => lookup(JUDGEMENT_CLASS, j, "j-unknown"))
        : empty("No records in this window."));
      replaceChanged(protocol.body, pEntries.length ? bars(pEntries, mono, null) : empty("No records in this window."));
      const priority = { bad: 0, warn: 1, ok: 2 };
      const checks = healthRows(h).sort((a, b) => priority[a[1]] - priority[b[1]]);
      replaceChanged(urgentChecks, healthList(checks.slice(0, 3)));
      replaceChanged(otherChecks, healthList(checks.slice(3)));
      healthMore.hidden = checks.length <= 3;
      const remainder = plural(checks.length - 3, "more check", "more checks");
      if (moreChecks.textContent !== remainder) moreChecks.textContent = remainder;
      // The same rows can stay on screen longer than their relative time labels.
      for (const node of detail.querySelectorAll("time[datetime]")) {
        const label = relative(new Date(node.dateTime), Date.now());
        if (node.textContent !== label) node.textContent = label;
      }
      setKids(note, data.truncated ? empty("Part of this answer was cut at the server's size limits.") : null);
    }

    let stopped = false, pendingRequest = null, lastGood = 0, deadline = null;
    function status(label) {
      if (shell.updated.textContent !== label) shell.updated.textContent = label;
      shell.updated.classList.toggle("updated-live", label === "Live");
      shell.updated.classList.toggle("updated-failed", label === "Delayed" || label === "Reconnecting");
      shell.updated.title = lastGood ? "Last successful update " + absUtc(new Date(lastGood)) : "";
    }
    function delayed() {
      clearTimeout(deadline);
      deadline = setTimeout(() => {
        if (!stopped && !document.hidden) status("Delayed");
      }, LIVE_POLL_MS * 2);
    }
    status("Connecting");
    delayed();
    async function update() {
      if (lastGood && Date.now() - lastGood >= LIVE_POLL_MS * 2 && shell.updated.textContent === "Live") status("Delayed");
      try {
        const data = await apiGet(API.overview, { window: win });
        if (stopped) return;
        renderData(obj(data));
        lastGood = Date.now();
        status("Live");
        delayed();
      } catch (err) {
        if (stopped) return;
        clearTimeout(deadline);
        status("Reconnecting");
        if (!lastGood) setKids(note, errorState(err, () => refreshView("manual")));
        if (!(err instanceof ApiError)) console.error(err);
      }
    }
    return {
      managesStatus: true, handlesPending: true, pollMs: LIVE_POLL_MS,
      refresh(kind) {
        if (kind !== "poll") preview.refresh(kind);
        if (!pendingRequest) pendingRequest = update().finally(() => { pendingRequest = null; });
        return pendingRequest;
      },
      stop() {
        stopped = true;
        clearTimeout(deadline);
        preview.stop();
        shell.updated.classList.remove("updated-live", "updated-failed");
        shell.updated.removeAttribute("title");
        shell.updated.textContent = "";
      },
    };
  }

  // Keep each live row in place across polls. A focused row or an open disclosure
  // keeps its contents while the operator reads it; the other rows keep updating.
  function overviewList(container, list, emptyLabel, keyOf, drawRow) {
    const parent = list.querySelector("tbody") || list;
    const noItems = empty(emptyLabel);
    const rows = new Map();
    list.hidden = noItems.hidden = true;
    container.append(list, noItems);
    return (items) => {
      const present = new Set();
      let position = parent.firstElementChild;
      for (const [index, item] of items.entries()) {
        const key = keyOf(item) || index;
        present.add(key);
        const value = JSON.stringify(item);
        let row = rows.get(key);
        if (!row || (row.value !== value && !row.node.contains(document.activeElement) &&
            !row.node.querySelector("details[open]"))) {
          const node = drawRow(item);
          if (row) {
            if (position === row.node) position = node;
            row.node.replaceWith(node);
          }
          row = { value, node };
          rows.set(key, row);
        }
        if (position !== row.node) {
          const focused = row.node.contains(document.activeElement) ? document.activeElement : null;
          parent.insertBefore(row.node, position);
          if (focused && document.activeElement !== focused) focused.focus({ preventScroll: true });
        }
        position = row.node.nextElementSibling;
      }
      for (const [key, row] of rows) {
        if (!present.has(key) && !row.node.contains(document.activeElement)) {
          row.node.remove();
          rows.delete(key);
        }
      }
      list.hidden = rows.size === 0;
      noItems.hidden = rows.size > 0;
    };
  }

  function tile(label, value, attention, ...sub) {
    return el("div", attention ? "tile tile-attention" : "tile",
      el("div", { cls: "tile-label", text: label }),
      el("div", "tile-value", value),
      el("div", "tile-sub", ...sub));
  }

  function bars(entries, labelNode, classFor) {
    const max = Math.max(1, ...entries.map((e) => e[1]));
    const grid = el("div", "bars");
    for (const [label, value] of entries) {
      const fillBar = el("div", "bar-fill");
      if (classFor) fillBar.classList.add(classFor(label));
      fillBar.style.width = ((value / max) * 100).toFixed(1) + "%";
      grid.append(el("div", "bar-label", labelNode(label)),
        el("div", { cls: "bar-track", attrs: { "aria-hidden": "true" } }, fillBar),
        el("div", { cls: "num", text: num(value) }));
    }
    return grid;
  }

  function hitItem(r) {
    return el("li", null,
      el("div", "hit-line",
        judgementBadge(r.judgement),
        recordLink(r.id, mono(r.id)),
        el("span", { cls: "muted", text: str(r.protocol) + " " + str(r.kind) }),
        addressNode(r.src_ip, r.geo),
        tags(r.honeytokens),
        el("span", "faint", timeNode(r.last_seen || r.first_seen))),
      narrativeView(r.layout, r.narrative));
  }

  // Each row: name, level ("ok" | "warn" | "bad") and a detail. Healthy rows stay quiet.
  function healthRows(h) {
    const rows = [];
    const recordsTotal = typeof h.records_total === "number" ? h.records_total : 0;

    const log = obj(h.event_log);
    if (log.state === "ok") {
      const index = obj(log.index);
      if (index.caught_up === false) {
        rows.push(["Event log", "warn", bytes(log.bytes) + "; the transcript index is still reading a backlog."]);
      } else {
        rows.push(["Event log", "ok", bytes(log.bytes) + ", " + plural(index.sessions || 0, "session", "sessions") +
          " indexed" + (index.rebuilds ? ", " + plural(index.rebuilds, "rebuild", "rebuilds") : "") + "."]);
      }
    } else if (log.state === "missing") {
      rows.push(["Event log", recordsTotal > 0 ? "warn" : "ok",
        recordsTotal > 0 ? "No event log file. It may have rotated or the path changed."
          : "Nothing logged yet (normal on a new sensor)."]);
    } else {
      rows.push(["Event log", "bad", "Not configured or unreadable."]);
    }

    const age = hoursSince(h.newest_record);
    if (age === null) {
      rows.push(["Triage", "ok", recordsTotal ? "No timestamp on the newest record." : "No records yet."]);
    } else {
      const level = age >= STALE_BAD_HOURS ? "bad" : age >= STALE_WARN_HOURS ? "warn" : "ok";
      rows.push(["Triage", level, ["Newest record ", timeNode(h.newest_record),
        level === "ok" ? "." : ". Triage may not be running."]]);
    }

    const calls = obj(h.analyst_calls);
    const [callLevel, callText] = usage(calls, "calls");
    rows.push(["Analyst calls", callLevel, typeof calls.reused === "number" && calls.reused > 0
      ? callText + " " + num(calls.reused) + " reused today." : callText]);
    rows.push(["Front-end tokens", ...usage(obj(h.frontend_tokens), "tokens", "tokens")]);

    const limits = arr(h.sensor_limits);
    if (!limits.length) {
      rows.push(["Sensor limits", "ok", "No drops or rate limits."]);
    } else {
      rows.push(["Sensor limits", "warn", limits.map((l) =>
        str(l.protocol) + " " + str(l.reason) + (l.pool ? " (" + str(l.pool) + ")" : "") + ": " + num(l.count)).join("; ")]);
    }

    const alarm = h.size_alarm;
    if (alarm && typeof alarm === "object") {
      rows.push(["Response state", "bad", "State is " + bytes(alarm.bytes) + ", over the " +
        bytes(alarm.limit_bytes) + " alarm."]);
    } else {
      rows.push(["Response state", "ok", "Within its size limit."]);
    }

    const failures = arr(h.ship_failures);
    if (!failures.length) {
      rows.push(["Event export", "ok", "No recent failures."]);
    } else {
      const f = obj(failures[0]);
      rows.push(["Event export", "bad", [plural(failures.length, "recent failure", "recent failures") +
        "; newest ", timeNode(f.timestamp), ": " + str(f.event) + " " + str(f.error) +
        (typeof f.lines === "number" ? " (" + plural(f.lines, "line", "lines") + ")" : "") + "."]]);
    }

    // Shown only where a match loop has run (python -m agents match --follow).
    const loop = h.match_loop;
    if (loop && typeof loop === "object") {
      const counts = plural(loop.turns || 0, "turn", "turns") + ", " +
        plural(loop.actions_total || 0, "action", "actions") + ", lag " + bytes(loop.lag_bytes || 0);
      if (loop.state === "stopped") {
        rows.push(["Match loop", "warn", ["Stopped; last turn ", timeNode(loop.last_turn_at), ". " + counts + "."]]);
      } else if (loop.failure_alarm) {
        rows.push(["Match loop", "bad", plural(loop.consecutive_failures || 0, "turn", "turns") +
          " failed in a row (" + str(loop.last_error) + "). " + counts + "."]);
      } else if (loop.stale) {
        rows.push(["Match loop", "bad", ["No turn since ", timeNode(loop.last_turn_at),
          ". The loop may have stopped. " + counts + "."]]);
      } else {
        rows.push(["Match loop", "ok", ["Last turn ", timeNode(loop.last_turn_at), ". " + counts + "."]]);
      }
    }
    return rows;
  }

  function usage(u, unit) {
    const used = typeof u.calls === "number" ? u.calls : u.tokens;
    if (typeof used !== "number") return ["ok", "None today."];
    const limit = u.limit;
    if (typeof limit !== "number" || limit <= 0) {
      return ["ok", num(used) + " " + unit + " today (limit unknown)."];
    }
    const ratio = used / limit;
    const level = ratio >= 1 ? "bad" : ratio >= 0.8 ? "warn" : "ok";
    return [level, num(used) + " of " + num(limit) + " " + unit + " today" +
      (level === "bad" ? ", limit reached." : ".")];
  }

  function healthList(rows) {
    const list = el("div", "health");
    for (const [name, level, detail] of rows) {
      const row = el("div", "health-row");
      row.classList.add(lookup({ ok: "ok", warn: "warn", bad: "bad" }, level, "ok"));
      row.append(el("div", "health-name",
        el("span", { cls: "health-mark", text: lookup(HEALTH_MARK, level, "") }), name),
      el("div", "health-detail", detail));
      list.append(row);
    }
    return list;
  }

  // ---- screen: queue --------------------------------------------------------------------

  function viewQueue(route, main) {
    setTitle("Queue");
    const params = route.params;
    const showClosed = params.get("all") === "1";
    const focusParam = params.get("focus");
    const focusId = focusParam && APPROVAL_ID_RE.test(focusParam) ? focusParam : null;
    const cpage = pageParam(params, "cpage");
    const bpage = pageParam(params, "bpage");
    const actions = state.session.actions === true;
    const here = (extra) => hashFor("/queue", Object.assign(
      { all: showClosed ? "1" : "", cpage: cpage > 1 ? cpage : "", bpage: bpage > 1 ? bpage : "" }, extra));

    const toggle = button(showClosed ? "Hide closed items" : "Show closed items", () => {
      location.hash = here({ all: showClosed ? "" : "1", cpage: "", focus: "" });
    }, "btn-small");
    toggle.setAttribute("aria-pressed", showClosed ? "true" : "false");

    const noticeBox = el("div", { attrs: { "aria-live": "polite" } });
    const pendingBody = el("div");
    const closed = showClosed ? section("Closed items", { flush: true }) : null;
    const block = section("Approved blocklist", { flush: true });
    main.append(pageHead("Approval queue", knownControl(), toggle),
      intro("Actions the playbooks want to take that wait for a person to approve or reject them, " +
        "and the blocklist those approvals feed."), noticeBox);
    if (!actions) {
      main.append(el("p", "readonly-line",
        "Read-only. Decide with ", el("code", { text: "python -m agents approve <id>" }), " or ",
        el("code", { text: "python -m agents reject <id>" }),
        ", or restart the console with actions enabled."));
    }
    // Outside the redrawn list, so it and its confirmation stay put while the list refreshes.
    const bulkBar = actions ? el("div", { cls: "bulk-bar", attrs: { role: "group", "aria-label": "Selected items" } }) : null;
    if (bulkBar) {
      bulkBar.hidden = true;
      main.append(bulkBar);
    }
    main.append(pendingBody);
    if (closed) main.append(closed.node);
    main.append(block.node);

    const ctx = {
      actions,
      focusId,
      focusDone: false,
      reload: () => refreshView("manual"),
      say: (level, ...kids) => noticeBox.replaceChildren(notice(level, ...kids)),
      cards: new Map(),
      // id -> what was shown when its box was ticked (id, view hash, action, target).
      selected: new Map(),
      shown: [],
      updateBar: () => {},
    };
    if (bulkBar) ctx.updateBar = bulkControls(bulkBar, ctx);

    function focusItem() {
      if (!ctx.focusId || ctx.focusDone) return;
      const node = ctx.cards.get(ctx.focusId);
      if (!node) return;
      ctx.focusDone = true;
      node.classList.add("focused");
      node.scrollIntoView({ block: "center" });
    }

    return {
      refresh: async (kind) => {
        const quiet = kind !== "initial";
        const jobs = [
          fill(pendingBody, () => apiGet(API.queue, { per: 200 }),
            (data) => drawPending(obj(data), ctx), quiet),
          fill(block.body, () => apiGet(API.blocklist, { page: bpage, per: PER_PAGE }),
            (data) => drawBlocklist(obj(data), ctx, (p) => here({ bpage: p })), quiet),
        ];
        if (closed) {
          jobs.push(fill(closed.body, () => apiGet(API.queue, { all: 1, page: cpage, per: PER_PAGE }),
            (data) => drawClosed(obj(data), ctx, (p) => here({ cpage: p })), quiet));
        }
        const results = await Promise.all(jobs);
        focusItem();
        return results.every(Boolean);
      },
    };
  }

  function drawPending(data, ctx) {
    ctx.track = obj(data.mode).track_before_enforce === true;
    ctx.shown = [];
    const items = arr(data.items).filter((it) => obj(obj(it).approval).status === "pending");
    const more = typeof data.total === "number" && data.total > arr(data.items).length
      ? el("p", { cls: "muted", text: "Showing the newest " + num(arr(data.items).length) + " of " + num(data.total) + " pending items." })
      : null;
    const out = items.length ? [more, el("div", "cards", items.map((it) => approvalCard(obj(it), ctx)))]
      : empty("Nothing is waiting for a decision.");
    // A selection holds only items still shown exactly as they were when ticked.
    const shown = new Map(ctx.shown.map((s) => [s.id, s]));
    for (const [id, sel] of ctx.selected) {
      if (!shown.has(id) || shown.get(id).viewHash !== sel.viewHash) ctx.selected.delete(id);
    }
    ctx.updateBar();
    return out;
  }

  // The bar above the pending list: select all shown, the count selected, and approve or
  // reject the selection in one request. Returns the function that redraws its state.
  function bulkControls(bar, ctx) {
    const count = el("span", { cls: "bulk-count", attrs: { "aria-live": "polite" } });
    const selectAll = button("Select all shown", () => {
      const all = ctx.shown.length > 0 && ctx.shown.every((s) => ctx.selected.has(s.id));
      ctx.selected.clear();
      if (!all) for (const s of ctx.shown) ctx.selected.set(s.id, s);
      for (const s of ctx.shown) s.box.checked = ctx.selected.has(s.id);
      update();
    }, "btn-small");
    const approveSel = button("Approve selected", () => confirmBulk("approve"), "btn-small btn-primary");
    const rejectSel = button("Reject selected", () => confirmBulk("reject"), "btn-small");
    bar.append(selectAll, count, el("span", "spacer"), rejectSel, approveSel);

    function update() {
      const n = ctx.selected.size;
      bar.hidden = ctx.shown.length === 0;
      count.textContent = plural(n, "item selected", "items selected");
      const all = ctx.shown.length > 0 && ctx.shown.every((s) => ctx.selected.has(s.id));
      selectAll.textContent = all ? "Clear selection" : "Select all shown";
      approveSel.disabled = n === 0;
      rejectSel.disabled = n === 0;
    }

    function confirmBulk(verb) {
      const picked = [...ctx.selected.values()];
      if (!picked.length) return;
      const items = verb === "approve" ? picked.filter((s) => s.canApprove) : picked;
      const left = picked.length - items.length;
      const leftText = left ? plural(left, "selected item is", "selected items are") +
        " left out: approving needs a connector this console does not have. Approve " +
        (left === 1 ? "it" : "them") + " with the CLI in the agents container." : "";
      if (!items.length) {
        ctx.say("warn", leftText);
        return;
      }
      const tracking = verb === "approve" && ctx.track === true &&
        items.some((s) => s.action === "export_blocklist" || s.action === "block_webhook");
      const note = verb === "reject" ? "Nothing is executed. Each item is closed as rejected."
        : "Approving runs each action now, one after another." + (tracking
          ? " export_blocklist and block_webhook items are added to the tracked list only; nothing is blocked." : "");
      openConfirm(bar, {
        title: (verb === "approve" ? "Approve " : "Reject ") + plural(items.length, "item", "items") + "?",
        rows: bulkRows(items),
        note: left ? note + " " + leftText : note,
        confirmLabel: verb === "approve" ? "Approve selected" : "Reject selected",
        danger: verb === "approve",
        onConfirm: () => decideBulk(verb, items, left, ctx),
      });
    }

    update();
    return update;
  }

  // What a bulk decision covers: the count per action, the first few targets, and the
  // detection files the publish_detection items name (their target is the files).
  function bulkRows(items) {
    const byAction = new Map();
    for (const s of items) byAction.set(s.action, (byAction.get(s.action) || 0) + 1);
    const rows = [...byAction].map(([action, n]) => [action, plural(n, "item", "items")]);
    const some = (all, shown) => el("span", "mono wrap", all.slice(0, shown).join(", ") +
      (all.length > shown ? " and " + num(all.length - shown) + " more" : ""));
    const targets = items.filter((s) => !s.files).map((s) => s.target);
    const files = items.flatMap((s) => s.files || []);
    if (targets.length) rows.push(["Targets", some(targets, BULK_TARGETS_SHOWN)]);
    if (files.length) rows.push(["Detection files", some(files, BULK_FILES_SHOWN)]);
    return rows;
  }

  async function decideBulk(verb, items, left, ctx) {
    const label = verb === "approve" ? "Approve selected" : "Reject selected";
    try {
      const res = obj(await apiPost(API.bulk, {
        verb: verb, items: items.map((s) => ({ id: s.id, view_hash: s.viewHash })),
      }));
      const counts = obj(res.counts);
      const results = arr(res.results).map((r) => obj(r));
      const notDone = results.filter((r) => !(r.code === 200 &&
        ["done", "rejected"].includes(obj(r.approval).status)));
      const lines = notDone.map((r) => {
        const a = obj(r.approval);
        const why = r.code === 200
          ? str(a.status) + (obj(a.result).status !== undefined ? ": " + str(obj(a.result).status) : "")
          : r.code === 409 ? "changed after this page loaded; review it and decide again" : str(r.error);
        return el("li", null, mono(r.id), " ", el("span", { cls: "wrap", text: why }));
      });
      const summary = label + ": " + num(counts.decided) + " decided, " + num(counts.failed) +
        " failed, " + num(counts.refused) + " refused" +
        (left ? ", " + num(left) + " left out (need a connector)" : "") + ".";
      ctx.say(notDone.length ? "warn" : "ok", el("div", { text: summary }),
        lines.length ? el("ul", "bulk-results", lines) : null);
    } catch (err) {
      if (err.status === 401) return;
      ctx.say("bad", label + " was refused: ", el("span", { cls: "mono wrap", text: err.message }));
    }
    ctx.selected.clear();
    ctx.cards.clear();
    await ctx.reload();
    updatePendingBadge();
  }

  // The detection files a publish_detection approval names, as the server listed them
  // (names it checked against DETECTION_FILE_RE; checked here again). Text nodes only.
  function detectionFiles(item) {
    return arr(item.detection_files).map((f) => obj(f))
      .filter((f) => typeof f.name === "string" && DETECTION_RE.test(f.name));
  }

  function fileNames(files) {
    if (!files.length) return el("span", { cls: "muted", text: "(no files listed)" });
    return el("span", "wrap", files.map((f, i) => [i ? ", " : null, mono(f.name),
      f.present === false ? el("span", { cls: "muted", text: " (no longer pending)" }) : null]));
  }

  // The rule matches a request names as evidence: title, level, author and techniques, as
  // the response engine wrote them. Text nodes only; nothing here is decided on.
  function ruleEvidence(evidence) {
    const rows = arr(obj(evidence).rule_matches).map(obj).slice(0, 10);
    if (!rows.length) return null;
    // Title, author and level come from a third-party rule file: shown as what the rule
    // source says, as text only.
    return el("div", null, el("div", { cls: "label", text: "Rule matches" }),
      el("ul", "plain-list", rows.map((m) => el("li", null,
        el("span", { cls: "muted rule-says", text: "rule source says: " }),
        el("span", { cls: "rule-title", text: str(m.title) }),
        m.level ? el("span", { cls: "muted", text: " (" + str(m.level) + ")" }) : null,
        m.author ? el("span", { cls: "muted rule-author", text: " by " + str(m.author) }) : null,
        arr(m.techniques).length ? el("span", { cls: "mono", text: " " + arr(m.techniques).map(str).join(", ") }) : null,
        el("span", { cls: "muted mono", text: " " + str(m.source_id) + "/" + str(m.rule_id) })))));
  }

  function approvalCard(item, ctx) {
    const a = obj(item.approval);
    // Decisions go to the approval file's own name (item.id). The server marks an item
    // decidable only when the id inside the file is the same and every value it acts on
    // is shown exactly; this checks the id again.
    const id = typeof item.id === "string" && APPROVAL_ID_RE.test(item.id) ? item.id : null;
    const record = item.record && typeof item.record === "object" ? item.record : null;
    // publish_detection acts on files, not on the source: the files are its target, and the
    // source is context.
    const publish = a.action === "publish_detection";
    const files = publish ? detectionFiles(item) : [];

    const head = el("div", "card-title", mono(a.action),
      publish ? [" of ", fileNames(files), el("span", { cls: "muted", text: " from " }), mono(a.subject)]
        : [" on ", mono(a.subject), geoText(item.geo), knownTag(item)]);
    const headRow = el("div", "card-head", head,
      statusBadge(a.status), tierBadge(a.tier),
      a.unverified_source === true ? badge("source may be forged", "st-bad") : null);

    const params = obj(a.params);
    const paramPairs = publish
      ? [["Files", fileNames(files)], ["Source", mono(a.subject)]]
      : Object.keys(params).map((k) => [k, el("span", { cls: "mono wrap", text: fmtValue(params[k]) })]);
    const expires = parseTime(a.expires_at);
    const soon = expires && expires.getTime() - Date.now() < 6 * 3600000;
    const why = el("div", "stack",
      el("div", null, el("div", { cls: "label", text: "Why" }),
        kv([["Playbook", mono(a.playbook)], ["Tier", str(a.tier)]].concat(paramPairs))),
      el("div", null, el("div", { cls: "label", text: "Summary" }), textBlock(a.summary)),
      ruleEvidence(a.evidence),
      kv([
        ["Created", timeNode(a.created_at)],
        ["Expires", el("span", soon ? "expiry-soon" : "", timeNode(a.expires_at),
          expires ? " (" + absUtc(expires) + ")" : "")],
      ]));

    const facts = record ? el("div", "stack",
      el("div", "hit-line", judgementBadge(record.judgement),
        el("span", { cls: "muted", text: str(record.protocol) + " " + str(record.kind) })),
      kv([
        ["Source", el("span", null, mono(record.src_ip),
          geoText(record.geo || (record.src_ip === a.subject ? item.geo : null)),
          record.unverified_source === true ? el("span", { cls: "muted", text: " (unverified)" }) : null)],
        ["Last seen", timeNode(record.last_seen || record.first_seen)],
        ["User", clip(record.username)],
        ["Activity", num(record.commands) + " commands, " + num(record.auth_successes) + "/" +
          num(record.auth_attempts) + " logins"],
        ["Honeytokens", tags(record.honeytokens)],
      ]),
      narrativeView(record.layout, record.narrative),
      recordHref(record.id) ? link(recordHref(record.id), "Open record") : null)
      : el("div", "stack", el("p", { cls: "muted", text: "The triggering record is no longer stored." }),
        kv([["Record id", mono(a.record_id)]]));

    const body = el("div", "card-body", why,
      el("div", null, el("div", { cls: "label", text: "Triggering record" }), facts));

    const foot = el("div", "card-foot", el("span", { cls: "muted", text: "Id " }), mono(id || a.id), el("span", "spacer"));
    const card = el("article", "card", headRow, body, foot);
    if (id) ctx.cards.set(id, card);

    if (a.status === "pending" && item.can_decide_here !== true && typeof item.undecidable_reason === "string") {
      // Not decidable here: say why (a fixed server text) and where to decide it.
      foot.append(el("span", { cls: "muted",
        text: "Cannot be decided in the console: " + item.undecidable_reason + ". Check the file and use the CLI. " }));
    }

    const viewHash = typeof item.view_hash === "string" ? item.view_hash : null;
    if (ctx.actions && id && viewHash && a.status === "pending" && item.can_decide_here === true && a.id === id) {
      const target = str(a.subject);
      const action = str(a.action);
      const names = files.map((f) => f.name);
      // Built per panel: a node can sit in one panel only.
      const rows = () => publish
        ? [["Action", mono(action)], ["Files", fileNames(files)], ["Source", mono(target)],
          ["Approval", mono(id)], ["Playbook", mono(a.playbook)]]
        : [["Action", mono(action)], ["Target", mono(target)], ["Approval", mono(id)],
          ["Playbook", mono(a.playbook)]];
      // With two stages, approving export_blocklist or block_webhook only tracks the
      // address (enforce is what blocks and calls the block connector); say so.
      const tracking = ctx.track === true && (action === "export_blocklist" || action === "block_webhook");
      const approveTitle = publish
        ? "Approve and publish " + plural(names.length, "detection file", "detection files") + ": " + names.join(", ") + "?"
        : tracking ? "Approve and track " + target + "?"
          : "Approve and run " + action + " on " + target + "?";
      // The selection for the bulk buttons above the list. A ticked box keeps the hash it
      // was ticked with; drawPending drops it when the item is no longer shown that way.
      const box = el("input", { attrs: { type: "checkbox" } });
      const sel = { id: id, viewHash: viewHash, action: action, target: target,
        files: publish ? names : null, canApprove: item.can_approve_here === true, box: box };
      const prior = ctx.selected.get(id);
      box.checked = !!prior && prior.viewHash === viewHash;
      box.addEventListener("change", () => {
        if (box.checked) ctx.selected.set(id, sel);
        else ctx.selected.delete(id);
        ctx.updateBar();
      });
      ctx.shown.push(sel);
      headRow.prepend(el("label", "card-select", box,
        el("span", { cls: "visually-hidden", text: "Select " + action + " on " + target + " (" + id + ")" })));
      // Reject works for every pending item. Approve only when this process can run the
      // action (open_ticket and block_webhook need a connector the console usually lacks).
      if (item.can_approve_here !== true) {
        foot.append(el("span", { cls: "muted",
          text: "This action needs a connector; approve it with the CLI in the agents container. " }));
      }
      foot.append(
        button("Reject", () => openConfirm(foot, {
          title: "Reject " + id + "?",
          rows: rows(),
          note: "Nothing is executed. The item is closed as rejected.",
          confirmLabel: "Reject",
          danger: false,
          onConfirm: () => decide("reject", id, viewHash, ctx),
        })));
      if (item.can_approve_here === true) {
        foot.append(button("Approve", () => openConfirm(foot, {
          title: approveTitle,
          rows: rows(),
          note: tracking
            ? "Approving adds " + target + " to the tracked list (tracked.json) for your cloud to watch. " +
              "Nothing is blocked and no connector is called; enforcing it is a separate decision " +
              "on the blocklist below."
            : "Approving runs the action now. It can take as long as the action does.",
          confirmLabel: tracking ? "Approve and track" : "Approve and run",
          danger: true,
          onConfirm: () => decide("approve", id, viewHash, ctx),
        }), "btn-primary"));
      }
    }
    return card;
  }

  async function decide(verb, id, viewHash, ctx) {
    const label = verb === "approve" ? "Approve" : "Reject";
    try {
      const res = await apiPost(verb === "approve" ? API.approve(id) : API.reject(id), { view_hash: viewHash });
      const a = obj(obj(res).approval);
      const status = str(a.status) || "unknown";
      const level = status === "failed" ? "bad" : "ok";
      // A 200 can still be a failure: respond may refuse after taking the approval, and
      // result.status says why.
      const result = obj(a.result);
      const why = result.status !== undefined ? el("div", null, "Result: ",
        el("span", { cls: "mono wrap", text: str(result.status) })) : null;
      ctx.say(level, el("div", null, label + " " + id + ": " + status + "."), why);
    } catch (err) {
      if (err.status === 401) return;
      if (err.status === 409) {
        ctx.say("warn", "Approval " + id + " changed after this page loaded, so nothing was decided. " +
          "The queue has been reloaded; review the current item and decide again.");
      } else {
        ctx.say("bad", label + " " + id + " was refused: ", el("span", { cls: "mono wrap", text: err.message }));
      }
    }
    ctx.focusId = id;
    ctx.focusDone = false;
    ctx.cards.clear();
    await ctx.reload();
  }

  function drawClosed(data, ctx, hrefFor) {
    const items = arr(data.items).map((it) => obj(it)).filter((it) => obj(it.approval).status !== "pending");
    if (!items.length && !data.total) return empty("No closed items yet.");
    const rows = items.map((it) => {
      const a = obj(it.approval);
      const decidedAt = a.approved_at || a.rejected_at || a.expired_at || null;
      const by = a.approved_by || a.rejected_by || "";
      const result = a.result && typeof a.result === "object"
        ? (a.result.ok === true ? "ok" : "failed") + (a.result.status !== undefined ? " (" + str(a.result.status) + ")" : "")
        : "";
      return {
        cells: [statusBadge(a.status), mono(a.action), el("span", null, clip(a.subject), knownTag(it)), mono(a.playbook),
          timeNode(decidedAt), clip(by), clip(result),
          a.record_id ? recordLink(a.record_id, clip(a.record_id)) : "-", mono(it.id)],
      };
    });
    const wrap = items.length ? table([
      { label: "Status" }, { label: "Action" }, { label: "Target" }, { label: "Playbook" },
      { label: "Decided" }, { label: "By" }, { label: "Result" }, { label: "Record" }, { label: "Id" },
    ], rows) : empty("No closed items on this page.");
    for (const [i, it] of items.entries()) {
      const id = it.id;   // the approval file's name
      if (typeof id === "string" && APPROVAL_ID_RE.test(id) && !ctx.cards.has(id)) {
        ctx.cards.set(id, wrap.querySelectorAll("tbody tr")[i]);
      }
    }
    return [wrap, pager(data, hrefFor)];
  }

  function drawBlocklist(data, ctx, hrefFor) {
    const items = arr(data.items).map((it) => obj(it));
    // The server adds mode (and per-entry status and sightings) only when entries have two
    // stages; otherwise the list is drawn as one stage.
    if (data.mode && typeof data.mode === "object") return drawStagedBlocklist(data, items, ctx, hrefFor);
    if (!items.length) return empty("The blocklist is empty.");
    const columns = [{ label: "Target" }, { label: "Approved" }, { label: "Expires" }];
    if (ctx.actions) columns.push({ label: "" });
    const wrap = table(columns, items.map((it) => {
      const target = str(it.target);
      const cells = [el("span", null, addressNode(target, it.geo), knownTag(it)), timeNode(it.approved_at),
        timeNode(it.expires_at)];
      if (ctx.actions) {
        const cell = el("span");
        cell.append(button("Unblock", () => openConfirm(wrap, {
          title: "Remove " + target + " from the blocklist?",
          rows: [["Target", mono(target)]],
          note: "Every live entry equal to or inside this address or network is removed.",
          confirmLabel: "Unblock",
          danger: true,
          onConfirm: () => unblock(target, ctx),
        }), "btn-small btn-danger"));
        cells.push(cell);
      }
      return { cells };
    }));
    return [wrap, pager(data, hrefFor)];
  }

  const STAGE_LABEL = { tracked: "Tracked", enforced: "Enforced" };
  const STAGE_CLASS = { tracked: "st-pending", enforced: "st-bad" };

  // Where the sightings file stands: age, stale or refused. All text nodes.
  function sightingsLine(info) {
    const s = obj(info);
    if (s.state === "missing") {
      return el("p", { cls: "muted", text: "No sightings file yet. Sightings are display only; see docs/operations.md." });
    }
    const parts = [];
    if (s.generated_at) {
      parts.push(el("span", null, "Sightings file generated ", timeNode(s.generated_at), "."));
    }
    if (s.stale === true) {
      parts.push(" ", badge("stale", "st-bad"),
        el("span", { text: " older than " + num(s.stale_hours) + " hours; counts may be out of date." }));
    }
    if (s.state === "invalid") {
      parts.push(" ", badge("refused", "st-bad"),
        el("span", { text: " The newest file was refused (" + str(s.error) + ")" +
          (s.generated_at ? "; showing the last good copy." : "; nothing to show.") }));
    }
    return el("p", { cls: "muted" }, parts);
  }

  function sightingsCell(sum) {
    const s = obj(sum);
    const rows = arr(s.rows).map((r) => obj(r));
    if (!rows.length) return el("span", { cls: "faint", text: "No sightings yet" });
    const head = el("div", null, el("strong", { text: num(s.total) }),
      el("span", { cls: "muted", text: " seen in " + plural(num(s.places), "place", "places") + ", last " }),
      timeNode(s.last_seen));
    const detail = table([{ label: "Where" }, { label: "Service" }, { label: "Count", num: true },
      { label: "Last seen" }, { label: "Source" }],
    rows.map((r) => ({ cells: [clip(r.where), clip(r.service), num(r.count), timeNode(r.last_seen), clip(r.source)] })),
    { short: true });
    return el("div", "stack", head, detail);
  }

  function drawStagedBlocklist(data, items, ctx, hrefFor) {
    const mode = obj(data.mode);
    const fileName = str(mode.blocklist_file) || "the blocklist file";
    const trackedName = str(mode.tracked_file) || "tracked.json";
    const line = sightingsLine(data.sightings);
    if (!items.length) return [line, empty("The blocklist is empty.")];
    const columns = [{ label: "Target" }, { label: "Status" }, { label: "Since" }, { label: "Expires" },
      { label: "Sightings" }];
    if (ctx.actions) columns.push({ label: "" });
    const wrap = table(columns, items.map((it) => {
      const target = str(it.target);
      const stage = it.status === "enforced" ? "enforced" : "tracked";
      const since = stage === "enforced" && it.enforced_at ? it.enforced_at : it.approved_at;
      const cells = [el("span", null, addressNode(target, it.geo), knownTag(it)),
        badge(STAGE_LABEL[stage], STAGE_CLASS[stage]), timeNode(since),
        timeNode(it.expires_at), sightingsCell(it.sightings)];
      if (ctx.actions) {
        const cell = el("span", "stack");
        const viewHash = typeof it.view_hash === "string" ? it.view_hash : null;
        if (stage === "tracked" && viewHash) {
          const connector = mode.block_connector === true
            ? "The block connector is enabled and will be called with " + target + "."
            : "The block connector is not enabled here, so nothing is sent to it.";
          cell.append(button("Enforce", () => openConfirm(wrap, {
            title: "Enforce " + target + "?",
            rows: [["Target", mono(target)], ["Now", el("span", { text: "Tracked" })],
              ["After", el("span", { text: "Enforced" })]],
            note: "This blocks it: " + target + " is added to " + fileName + " (what your firewall loads) and " +
              "marked enforced in " + trackedName + ". " + connector + " Unblock removes it again.",
            confirmLabel: "Enforce",
            danger: true,
            onConfirm: () => enforceEntry(target, viewHash, ctx),
          }), "btn-small btn-danger"));
        }
        cell.append(button("Unblock", () => openConfirm(wrap, {
          title: "Remove " + target + " from the blocklist?",
          rows: [["Target", mono(target)], ["Status", el("span", { text: STAGE_LABEL[stage] })]],
          note: "It is removed from " + trackedName + (stage === "enforced" ? " and from " + fileName : "") +
            ". Every live entry equal to or inside this address or network is removed.",
          confirmLabel: "Unblock",
          danger: true,
          onConfirm: () => unblock(target, ctx),
        }), "btn-small btn-danger"));
        cells.push(cell);
      }
      return { cells };
    }));
    return [line, wrap, pager(data, hrefFor)];
  }

  async function enforceEntry(target, viewHash, ctx) {
    try {
      const res = obj(await apiPost(API.enforce, { target: target, view_hash: viewHash }));
      const conn = obj(res.connector);
      const level = conn.ok === false ? "warn" : "ok";
      ctx.say(level, el("div", null, "Enforced " + str(res.target) + "; it is in " + str(res.file) + "."),
        el("div", null, "Block connector: ", el("span", { cls: "mono wrap", text: str(conn.status) })));
    } catch (err) {
      if (err.status === 401) return;
      if (err.status === 409) {
        ctx.say("warn", "The entry for " + target + " changed after this page loaded, so nothing was enforced. " +
          "The list has been reloaded; check it and decide again.");
      } else {
        ctx.say("bad", "Enforce " + target + " was refused: ", el("span", { cls: "mono wrap", text: err.message }));
      }
    }
    await ctx.reload();
  }

  async function unblock(target, ctx) {
    try {
      const res = obj(await apiPost(API.unblock, { target: target }));
      const removed = arr(res.removed).map(str);
      const left = typeof res.entries === "number" ? " " + plural(res.entries, "entry", "entries") + " left." : "";
      ctx.say("ok", (removed.length ? "Removed from the blocklist: " + removed.join(", ") + "."
        : "Nothing matched " + target + "; the blocklist is unchanged.") + left);
    } catch (err) {
      if (err.status === 401) return;
      ctx.say("bad", "Unblock " + target + " was refused: ", el("span", { cls: "mono wrap", text: err.message }));
    }
    await ctx.reload();
  }

  // ---- screen: records ------------------------------------------------------------------

  function recordFilters(params) {
    const pick = (name, allowed) => {
      const v = params.get(name);
      return v && allowed.includes(v) ? v : "";
    };
    const protocol = (params.get("protocol") || "").toLowerCase();
    const country = (params.get("country") || "").trim().toUpperCase();
    return {
      kind: pick("kind", ["session", "campaign"]),
      protocol: PROTOCOL_RE.test(protocol) ? protocol : "",
      judgement: pick("judgement", JUDGEMENTS),
      honeytoken: pick("honeytoken", ["1", "0"]),
      src: (params.get("src") || "").trim().slice(0, 64),
      country: COUNTRY_RE.test(country) ? country : "",
      q: (params.get("q") || "").slice(0, 200),
      sort: pick("sort", ["rank"]),
      ...signalFilters(params),
    };
  }

  // The filter values the bar sets, every one cleared by "Clear all".
  const SIGNAL_KINDS = ["behaviour", "indicator", "feed", "rule"];
  const BAR_PARAMS = ["actor", "identity", "net", "framework", "technique", "engage", ...SIGNAL_KINDS, "signal"];

  // The filter bar's values of a route: a framework name, a technique id, one behaviour,
  // indicator, feed and rule id, an id of any of those kinds (`signal`, from older links),
  // an identity class, a network class, an actor assessment key and a MITRE Engage activity
  // id, each kept only when it has the server's form.
  function signalFilters(params) {
    const framework = (params.get("framework") || "").trim();
    const technique = (params.get("technique") || "").trim().toUpperCase();
    const identity = (params.get("identity") || "").trim();
    const net = (params.get("net") || "").trim();
    const actor = (params.get("actor") || "").trim();
    const engage = (params.get("engage") || "").trim();
    const out = {
      framework: FRAMEWORK_RE.test(framework) ? framework : "",
      technique: TECHNIQUE_RE.test(technique) ? technique : "",
      identity: IDENTITY_CLASSES.includes(identity) ? identity : "",
      net: NETCLASS_KEYS.includes(net) ? net : "",
      actor: ACTOR_KEYS.includes(actor) ? actor : "",
      engage: ENGAGE_RE.test(engage) ? engage : "",
    };
    for (const key of [...SIGNAL_KINDS, "signal"]) {
      const v = (params.get(key) || "").trim();
      out[key] = SIGNAL_RE.test(v) ? v : "";
    }
    return out;
  }

  // The filter group of each signal type the server sends; a trap signal is a behaviour and
  // a type this page does not know is listed with the indicators.
  function signalKind(type) {
    return type === "behaviour" || type === "trap" ? "behaviour"
      : type === "feed" ? "feed" : type === "rule" ? "rule" : "indicator";
  }

  // A record's (or a source's latest record's) "what this is" label, as text, from the
  // server's {class, label}; nothing for an unidentified one or a malformed answer.
  function identityNode(value, cls) {
    const v = obj(value);
    if (!IDENTITY_CLASSES.includes(v.class) || v.class === "unidentified" || !str(v.label)) return null;
    return el("span", { cls: cls || "identity", text: str(v.label).slice(0, 60),
      attrs: { title: "What this is, from its behaviour and indicator matches" } });
  }

  function identityName(key) {
    const hit = IDENTITIES.find(([k]) => k === key);
    return hit ? hit[1] : key;
  }

  function actorName(key) {
    const hit = ACTORS.find(([k]) => k === key);
    return hit ? hit[1] : "";
  }

  // A source's actor assessment beside its address on the Records list, from the server's
  // {key, confidence}; nothing for "unknown" or a malformed answer. The words are fixed text.
  function actorNode(value) {
    const v = obj(value);
    if (!ACTOR_KEYS.includes(v.key) || v.key === "unknown") return null;
    const level = ["low", "medium", "high"].includes(v.confidence) ? ", " + v.confidence + " confidence" : "";
    return el("span", { cls: "tag actor-tag", text: actorName(v.key),
      attrs: { title: "Actor assessment of this source" + level + ". An assessment, not an attribution." } });
  }

  // "ARTEX" beside a judgement: the record (or, with `who`, a source's latest record)
  // matched an indicator naming that framework. Never an attribution.
  function frameworkBadge(name, confidence, who) {
    const level = typeof confidence === "string" && confidence ? ", " + confidence + " confidence" : "";
    const said = (who || "Matched") + " an " + name + " indicator" + level;
    const b = el("span", { cls: "badge fw", attrs: { title: said } }, name,
      el("span", { cls: "visually-hidden", text: " (" + said + ")" }));
    return b;
  }

  function frameworkBadges(list, who) {
    return arr(list).map((f) => typeof f === "string" ? { name: f } : obj(f))
      .filter((f) => typeof f.name === "string" && FRAMEWORK_RE.test(f.name)).slice(0, 3)
      .map((f) => frameworkBadge(f.name, f.confidence, who));
  }

  // Where the filter bar picks up after one of its clicks re-renders the screen: the hash
  // that click set, the panel to open again and the control to focus.
  let barReturn = null;

  // The filter bar's options from the list answer's facets, one group per kind: "Actor"
  // (actor assessments of the sources, when there are any), "What this is" (identity classes), "Network" (network classes), Frameworks, Techniques, Engage
  // (MITRE Engage activities), Behaviours
  // (with the trap signals), Indicators, Feeds (with malware families) and Rules (with the
  // ATT&CK techniques rules name). An option sets its group's filter in the route hash, so
  // one option of each group can be on together; its count is the number of records it
  // selects.
  function drawSignals(bar, facets, f, ui) {
    const fx = obj(facets);
    const make = () => {
      const opts = [];
      const add = (param, value, label, count, cls, kind) => {
        // One id can be listed twice (a shipped rule and an operator rule of that id on
        // different records); its one option filters on both, so it shows both counts.
        const seen = opts.find((c) => c.param === param && c.value === value);
        if (seen) {
          seen.count += Number(count) || 0;
          return;
        }
        opts.push({ param, value, label: str(label).slice(0, 160), count: Number(count) || 0, cls, kind,
          on: f[param] === value });
      };
      return { opts, add };
    };
    const actors = make();
    for (const x of arr(fx.actors).map(obj)) {
      if (ACTOR_KEYS.includes(x.key)) actors.add("actor", x.key, actorName(x.key), x.records, "chip-actor", "");
    }
    if (f.actor) actors.add("actor", f.actor, actorName(f.actor), 0, "chip-actor", "");
    const ids = make();
    for (const x of arr(fx.identities).map(obj)) {
      if (IDENTITY_CLASSES.includes(x.class)) ids.add("identity", x.class, identityName(x.class), x.records, "chip-id", "");
    }
    if (f.identity) ids.add("identity", f.identity, identityName(f.identity), 0, "chip-id", "");
    // Every record unidentified says nothing; the group stays while its filter is on.
    if (!f.identity && ids.opts.every((c) => c.value === "unidentified")) ids.opts.length = 0;
    const nets = make();
    for (const x of arr(fx.networks).map(obj)) {
      if (NETCLASS_KEYS.includes(x.class)) {
        const hit = NETCLASSES.find(([k]) => k === x.class);
        nets.add("net", x.class, hit[2] + " " + hit[1], x.records, "chip-net", "");
      }
    }
    if (f.net) nets.add("net", f.net, netName(f.net), 0, "chip-net", "");
    const fws = make();
    for (const x of arr(fx.frameworks).map(obj)) {
      if (FRAMEWORK_RE.test(str(x.name))) fws.add("framework", x.name, x.name, x.records, "chip-fw", "");
    }
    // An active filter keeps its option even when nothing matches it now.
    if (f.framework) fws.add("framework", f.framework, f.framework, 0, "chip-fw", "");
    const techs = make();
    for (const x of arr(fx.techniques).map(obj)) {
      if (TECHNIQUE_RE.test(str(x.id))) techs.add("technique", x.id, (x.id + " " + str(x.name)).trim(), x.records, "", "");
    }
    if (f.technique) techs.add("technique", f.technique, f.technique, 0, "", "");
    // MITRE Engage activities the sensor carried out (present with the labels on).
    const engage = make();
    for (const x of arr(fx.engage).map(obj)) {
      if (ENGAGE_RE.test(str(x.id))) engage.add("engage", x.id, (x.id + " " + str(x.name)).trim(), x.records, "", "");
    }
    if (f.engage) engage.add("engage", f.engage, f.engage, 0, "", "");
    // Each signal kind's options, under a sub-heading when the group holds two: trap signals
    // after the behaviours, malware families after the feeds, and the ATT&CK techniques
    // rules name after the rules.
    const sub = (kind, id, type) => kind === "behaviour" ? (type === "trap" ? "Trap signals" : "Behaviour matches")
      : kind === "feed" ? (id.startsWith("malware.") ? "Malware families" : "Feed matches")
        : kind === "rule" ? (id.startsWith("attack.") ? "ATT&CK techniques" : "Rule matches") : "";
    const order = ["Behaviour matches", "Trap signals", "Feed matches", "Malware families", "Rule matches",
      "ATT&CK techniques", ""];
    const signals = arr(fx.signals).map(obj).filter((x) => SIGNAL_RE.test(str(x.id)))
      .map((x) => ({ id: str(x.id), label: str(x.label) || str(x.id), records: x.records, kind: signalKind(x.type),
        sub: sub(signalKind(x.type), str(x.id), x.type) }))
      .sort((a, b) => order.indexOf(a.sub) - order.indexOf(b.sub));
    const kinds = Object.fromEntries(SIGNAL_KINDS.map((k) => [k, make()]));
    // A `signal` filter from an older link shows as its entry's option (removing it clears
    // `signal`), in the group of the first kind that lists it, or by its prefix.
    const legacy = f.signal ? signals.find((x) => x.id === f.signal) : null;
    for (const x of signals) {
      if (x === legacy) kinds[x.kind].add("signal", x.id, x.label, x.records, "", x.sub);
      else kinds[x.kind].add(x.kind, x.id, x.label, x.records, "", x.sub);
    }
    for (const k of SIGNAL_KINDS) {
      if (f[k]) kinds[k].add(k, f[k], f[k], 0, "", sub(k, f[k], ""));
    }
    if (f.signal && !legacy) {
      const k = /^(feed|malware)\./.test(f.signal) ? "feed" : /^(rule|attack)\./.test(f.signal) ? "rule" : "indicator";
      kinds[k].add("signal", f.signal, f.signal, 0, "", sub(k, f.signal, ""));
    }
    drawFilterBar(bar, [
      { key: "actor", name: "Actor", opts: actors.opts },
      { key: "identity", name: "What this is", opts: ids.opts },
      { key: "net", name: "Network", opts: nets.opts },
      { key: "framework", name: "Frameworks", opts: fws.opts },
      { key: "technique", name: "Techniques", opts: techs.opts },
      { key: "engage", name: "Engage", opts: engage.opts },
      { key: "behaviour", name: "Behaviours", opts: kinds.behaviour.opts },
      { key: "indicator", name: "Indicators", opts: kinds.indicator.opts },
      { key: "feed", name: "Feeds", opts: kinds.feed.opts },
      { key: "rule", name: "Rules", opts: kinds.rule.opts },
    ], f, ui);
  }

  // One line under the search form: a button per group that opens a panel of its options,
  // the selected filters as removable chips, and "Clear all". A background refresh redraws
  // it only when the options changed, keeping the open panel, its narrowing text and focus.
  function drawFilterBar(bar, groups, f, ui) {
    const back = barReturn && barReturn.hash === location.hash ? barReturn : null;
    barReturn = null;
    const key = JSON.stringify(groups);
    if (key === ui.key && !back) return;
    ui.key = key;
    let held = back;
    if (!held) {
      const now = [...ui.refs].find(([, node]) => node === document.activeElement);
      held = { open: ui.open, narrow: ui.open && ui.groups.get(ui.open)?.box?.value || "", focus: now ? now[0] : "" };
    }
    ui.open = "";
    ui.refs = new Map();
    ui.groups = new Map();
    const shown = groups.filter((g) => g.opts.length);
    bar.hidden = !shown.length;
    if (!shown.length) {
      bar.replaceChildren();
      return;
    }
    const go = (params, ret) => {
      const hash = hashFor("/records", Object.assign({}, f, params, { page: "" }));
      barReturn = Object.assign({ hash: hash, open: "", narrow: "", focus: "" }, ret);
      location.hash = hash;
    };
    const selected = shown.flatMap((g) => g.opts.filter((o) => o.on).map((o) => Object.assign({ group: g.key }, o)));
    const chips = selected.map((o) => {
      const b = button("", () => go({ [o.param]: "" }, { focus: "group:" + o.group }),
        ("btn-small chip filterbar-chip " + o.cls).trim());
      b.append(el("span", { cls: "visually-hidden", text: "Remove filter: " }),
        el("span", { cls: "chip-label", text: o.label }),
        el("span", { cls: "filterbar-x", attrs: { "aria-hidden": "true" }, text: "×" }));
      ui.refs.set("chip:" + o.param + ":" + o.value, b);
      return b;
    });
    if (selected.length) {
      chips.push(button("Clear all", () => go(Object.fromEntries(BAR_PARAMS.map((p) => [p, ""])),
        { focus: "group:" + shown[0].key }), "btn-small btn-link"));
    }
    setKids(bar, shown.map((g) => filterGroup(g, ui, go)), chips);
    if (held.open && ui.groups.has(held.open)) {
      openPanel(ui, held.open);
      const box = ui.groups.get(held.open).box;
      if (box && held.narrow) {
        box.value = held.narrow;
        box.dispatchEvent(new Event("input"));
      }
    }
    const target = ui.refs.get(held.focus) || (held.focus ? ui.refs.get("group:" + shown[0].key) : null);
    if (target) target.focus();
  }

  // One group of the filter bar: its button, with the number selected, and its panel. The
  // panel lists the options most records first (under a sub-heading each when the group
  // holds two kinds, such as behaviours and trap signals); past
  // FILTER_NARROW_AT options it starts with a box that narrows the list as you type.
  function filterGroup(g, ui, go) {
    const count = g.opts.filter((o) => o.on).length;
    const panelId = "filter-panel-" + g.key;
    const toggle = button("", () => (ui.open === g.key ? closePanel(ui, false) : openPanel(ui, g.key)),
      "btn-small filterbar-button");
    append(toggle, [el("span", { text: g.name }),
      count ? el("span", { cls: "filterbar-count", text: num(count) }) : null,
      count ? el("span", { cls: "visually-hidden", text: " selected" }) : null,
      el("span", { cls: "filterbar-caret", attrs: { "aria-hidden": "true" } })]);
    toggle.setAttribute("aria-expanded", "false");
    toggle.setAttribute("aria-controls", panelId);
    ui.refs.set("group:" + g.key, toggle);
    const kinds = [];
    for (const o of g.opts) {
      let k = kinds.find((x) => x.name === o.kind);
      if (!k) kinds.push(k = { name: o.kind, opts: [] });
      k.opts.push(o);
    }
    const rows = [];
    const sections = kinds.map((k) => {
      const items = k.opts.slice().sort((a, b) => b.count - a.count).map((o) => {
        const ref = "opt:" + o.param + ":" + o.value;
        // Choosing an option replaces an older link's `signal` filter shown in the same group.
        const replaces = o.param !== "signal" && g.opts.some((x) => x.param === "signal" && x.on) ? { signal: "" } : {};
        const b = button("", () => go(Object.assign({ [o.param]: o.on ? "" : o.value }, replaces), { open: g.key, focus: ref,
          narrow: entry.box ? entry.box.value : "" }), ("filterbar-option " + o.cls).trim());
        b.append(el("span", { cls: "filterbar-check", attrs: { "aria-hidden": "true" } }),
          el("span", { cls: "filterbar-label", text: o.label }),
          el("span", { cls: "chip-count", text: num(o.count) }));
        b.setAttribute("aria-pressed", String(o.on));
        ui.refs.set(ref, b);
        rows.push({ node: b, text: o.label.toLowerCase() });
        return b;
      });
      if (!k.name || kinds.length < 2) return el("div", "filterbar-section", items);
      return el("div", { cls: "filterbar-section", attrs: { role: "group", "aria-label": k.name } },
        el("div", { cls: "filterbar-kind", attrs: { "aria-hidden": "true" }, text: k.name }), items);
    });
    const panel = el("div", { cls: "filterbar-panel", attrs: { id: panelId, role: "group", "aria-label": g.name } });
    panel.hidden = true;
    const entry = { toggle, panel, box: null };
    if (g.opts.length > FILTER_NARROW_AT) {
      const box = el("input", { cls: "filterbar-narrow", attrs: { type: "text", "aria-label": "Narrow " + g.name,
        placeholder: "Type to narrow", autocomplete: "off", spellcheck: "false" } });
      const none = el("p", { cls: "muted filterbar-none", text: "No option matches." });
      none.hidden = true;
      box.addEventListener("input", () => {
        const want = box.value.trim().toLowerCase();
        for (const r of rows) r.node.hidden = Boolean(want) && !r.text.includes(want);
        for (const s of sections) s.hidden = ![...s.querySelectorAll(".filterbar-option")].some((n) => !n.hidden);
        none.hidden = rows.some((r) => !r.node.hidden);
      });
      entry.box = box;
      ui.refs.set("narrow:" + g.key, box);
      panel.append(box, none);
    }
    panel.append(el("div", "filterbar-options", sections));
    ui.groups.set(g.key, entry);
    const wrap = el("div", "filterbar-group", toggle, panel);
    wrap.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && ui.open === g.key) {
        ev.preventDefault();
        ev.stopPropagation();
        closePanel(ui, true);
      }
    });
    wrap.addEventListener("focusout", (ev) => {
      if (ui.open === g.key && ev.relatedTarget instanceof Node && !wrap.contains(ev.relatedTarget)) closePanel(ui, false);
    });
    return wrap;
  }

  function openPanel(ui, key) {
    closePanel(ui, false);
    const g = ui.groups.get(key);
    if (!g) return;
    ui.open = key;
    g.panel.hidden = false;
    g.toggle.setAttribute("aria-expanded", "true");
    // A panel that would run past the right edge lines up with its button's right edge.
    g.panel.classList.remove("filterbar-panel-end");
    if (g.panel.getBoundingClientRect().right > document.documentElement.clientWidth - 8) {
      g.panel.classList.add("filterbar-panel-end");
    }
    g.panel.scrollIntoView({ block: "nearest" });
  }

  function closePanel(ui, focusButton) {
    const g = ui.open && ui.groups.get(ui.open);
    ui.open = "";
    if (!g) return;
    g.panel.hidden = true;
    g.toggle.setAttribute("aria-expanded", "false");
    if (focusButton) g.toggle.focus();
  }

  function viewRecords(route, main) {
    setTitle("Records");
    const f = recordFilters(route.params);
    const page = pageParam(route.params, "page");
    const active = Boolean(f.kind || f.protocol || f.judgement || f.honeytoken || f.src || f.country || f.q ||
      BAR_PARAMS.some((p) => f[p]));

    const select = (name, label, options) => {
      const s = el("select", { attrs: { name: name } },
        options.map(([value, text]) => el("option", { attrs: { value: value }, text: text })));
      s.value = f[name];
      s.addEventListener("change", apply);
      return el("label", "field", el("span", { text: label }), s);
    };
    const input = (name, label, placeholder, wide) => {
      const i = el("input", { cls: wide ? "wide" : "", attrs: { type: "text", name: name, placeholder: placeholder,
        autocomplete: "off", spellcheck: "false" } });
      i.value = f[name];
      return el("label", "field", el("span", { text: label }), i);
    };

    const form = el("form", { cls: "filters", attrs: { role: "search" } },
      input("q", "Search", "id, source, user, command, IOC", true),
      select("kind", "Kind", [["", "Any"], ["session", "Session"], ["campaign", "Campaign"]]),
      input("protocol", "Protocol", "ssh, ftp, sip"),
      select("judgement", "Judgement", [["", "Any"]].concat(JUDGEMENTS.map((j) => [j, j]))),
      select("honeytoken", "Honeytoken", [["", "Any"], ["1", "Used one"], ["0", "Did not"]]),
      input("src", "Source", "exact address"),
      input("country", "Country", "code, e.g. DE"),
      select("sort", "Sort", [["", "Newest"], ["rank", "Rank"]]),
      el("button", { cls: "btn btn-primary", attrs: { type: "submit" }, text: "Apply" }),
      active ? link("#/records", "Clear filters") : null);
    form.elements.namedItem("q").setAttribute("data-search", "");
    const protocolInput = form.elements.namedItem("protocol");
    protocolInput.addEventListener("input", () => protocolInput.setCustomValidity(""));
    const countryInput = form.elements.namedItem("country");
    countryInput.addEventListener("input", () => countryInput.setCustomValidity(""));
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      apply();
    });

    function apply() {
      const data = new FormData(form);
      const next = {};
      for (const key of ["q", "kind", "protocol", "judgement", "honeytoken", "src", "country", "sort"]) {
        next[key] = String(data.get(key) || "").trim();
      }
      next.protocol = next.protocol.toLowerCase();
      next.country = next.country.toUpperCase();
      for (const p of BAR_PARAMS) next[p] = f[p];
      if (next.country && !COUNTRY_RE.test(next.country)) {
        countryInput.setCustomValidity("Two letters, the country's ISO code (DE, US, ...).");
        form.reportValidity();
        return;
      }
      if (next.protocol && !PROTOCOL_RE.test(next.protocol)) {
        form.elements.namedItem("protocol").setCustomValidity("Letters and digits only, up to 16.");
        form.reportValidity();
        return;
      }
      location.hash = hashFor("/records", next);
    }

    const bar = el("div", { cls: "filterbar", attrs: { role: "group", "aria-label": "Record filters" } });
    bar.hidden = true;
    const ui = { key: "", open: "", refs: new Map(), groups: new Map() };
    // A click anywhere outside the bar closes its open panel.
    const onDown = (ev) => {
      if (ui.open && !(ev.target instanceof Node && bar.contains(ev.target))) closePanel(ui, false);
    };
    document.addEventListener("pointerdown", onDown);
    const filterSection = el("section", "section", form, knownControl(), bar);
    const results = section("Records", { flush: true });
    main.append(pageHead("Records"),
      intro("Triaged sessions and campaigns: what each source did and how serious it looks. Open one for the detail."),
      filterSection, results.node);

    const query = Object.assign({}, f, { page: page, per: PER_PAGE, sort: f.sort || "newest" });
    return {
      refresh: (kind) => fill(results.body, () => apiGet(API.records, query), (data) => {
        drawSignals(bar, obj(data).facets, f, ui);
        return drawRecordTable(obj(data), active, (p) => hashFor("/records", Object.assign({}, f, { page: p })));
      }, kind !== "initial"),
      stop: () => document.removeEventListener("pointerdown", onDown),
    };
  }

  function drawRecordTable(data, filtered, hrefFor) {
    const items = arr(data.items).map((it) => obj(it));
    if (!items.length) {
      if (data.total) return [empty("No records on this page."), pager(data, hrefFor)];
      return empty(filtered ? "No records match these filters."
        : "No triage records yet. They appear after the first triage run.");
    }
    const rows = items.map((r) => {
      const href = recordHref(r.id);
      const when = timeNode(r.last_seen || r.first_seen);
      return {
        href: href,
        cells: [
          href ? link(href, when) : when,
          el("span", "judged", judgementBadge(r.judgement), frameworkBadges(obj(r.signals).frameworks),
            identityNode(obj(r.signals).identity)),
          mono(r.protocol),
          str(r.kind),
          el("span", null, addressNode(r.src_ip, r.geo), knownTag(r), actorNode(r.actor)),
          clip(r.username),
          num(r.commands),
          num(r.auth_successes) + "/" + num(r.auth_attempts),
          tags(r.honeytokens),
          el("span", { cls: "clip clip-wide", text: str(obj(r.layout).headline) || str(r.narrative) }),
        ],
      };
    });
    return [table([
      { label: "Last seen" }, { label: "Judgement" }, { label: "Protocol" }, { label: "Kind" },
      { label: "Source" }, { label: "User" }, { label: "Commands", num: true },
      { label: "Logins", num: true }, { label: "Honeytokens" }, { label: "Narrative" },
    ], rows), pager(data, hrefFor)];
  }

  // ---- screen: record detail ------------------------------------------------------------

  function viewRecord(route, main) {
    setTitle("Record");
    const id = route.parts[1];
    main.append(el("p", null, link("#/records", "Back to records")));
    if (!RECORD_ID_RE.test(id || "")) {
      main.append(empty("That is not a record id."));
      return {};
    }
    const body = el("div");
    main.append(body);
    return {
      // A record rarely changes once written; background polls leave the page (and any
      // transcript pages already loaded) alone. The Refresh control reloads it.
      refresh: (kind) => kind === "poll" ? Promise.resolve(true)
        : fill(body, () => apiGet(API.record(id)), (data) => drawRecord(obj(data), id), kind !== "initial"),
    };
  }

  // The record's source's actor assessment in the standard format (agents/actor.py): label,
  // confidence and basis, the six categories in order, each with its rows or "none", then
  // the rows against. Rows the assessment rests on are marked. Text nodes only.
  function actorAssessment(value) {
    const a = obj(value);
    if (!ACTOR_KEYS.includes(a.key)) return null;
    const s = section("Actor assessment");
    const cats = arr(a.categories).map(obj);
    const rowList = (rows, mark) => {
      const list = arr(rows).map(obj).filter((r) => str(r.text));
      if (!list.length) return el("span", { cls: "faint", text: "none" });
      return el("ul", "actor-rows", list.map((r) => {
        const cited = mark && r.cited === true;
        return el("li", cited ? "actor-cited" : null,
          cited ? el("span", { cls: "actor-mark", attrs: { "aria-hidden": "true" }, text: "● " }) : null,
          cited ? el("span", { cls: "visually-hidden", text: "Cited: " }) : null,
          str(r.text), el("span", { cls: "muted", text: " (" + str(r.origin).slice(0, 64) + ")" }));
      }));
    };
    const confidence = ["low", "medium", "high"].includes(a.confidence) ? a.confidence : "-";
    const basis = a.basis === "model" ? "analyst model, checked against the rows" : "rules";
    const records = typeof a.records === "number" ? num(a.records) + " records of " + str(a.source).slice(0, 64) : "";
    s.body.append(
      el("p", { cls: "muted", text: "What kind of actor this source looks like, across all of its records. " +
        "An assessment, not an attribution: nothing acts on it. Rows marked ● are the ones it rests on." }),
      kv([
        ["Assessment", el("strong", { text: actorName(a.key) })],
        ["Confidence", confidence],
        ["Basis", basis],
        records ? ["Covers", records] : null,
        ...ACTOR_CATEGORIES.map(([k, label]) => {
          const c = cats.find((x) => x.key === k);
          return [label, rowList(c ? c.rows : [], true)];
        }),
        ["Against", rowList(a.against, false)],
      ]));
    return s.node;
  }

  function drawRecord(data, id) {
    const r = obj(data.record);
    const out = [];

    out.push(el("div", "detail-head",
      el("h1", { text: str(r.id) || id }),
      judgementBadge(r.judgement),
      r.upstream_judgement ? el("span", { cls: "muted", text: "upstream: " + str(r.upstream_judgement) }) : null,
      el("span", { cls: "tag", text: str(r.protocol) }),
      el("span", { cls: "muted", text: str(r.kind) }),
      el("span", { cls: "muted", text: r.llm_used === true ? "model-assisted triage"
        : r.analysis_reused === true ? "model-assisted triage (stored analysis)" : "rule-based triage" })));

    out.push(el("section", "section", el("div", "section-body", el("div", "facts",
      fact("Source", el("span", null, mono(r.src_ip),
        r.unverified_source === true ? el("span", { cls: "muted", text: " (may be forged)" }) : null,
        knownTag(data))),
      data.geo && str(obj(data.geo).short) ? fact("Where", el("span", "wrap", str(obj(data.geo).short),
        el("span", { cls: "muted", text: data.geo_stored === true ? " (when recorded)" : " (looked up now)" }))) : null,
      data.geo && obj(data.geo).netclass ? fact("Network", el("span", "wrap", netNode(obj(data.geo).netclass, true),
        str(obj(obj(data.geo).netclass).source) ? el("span", { cls: "muted", text: " (" + str(obj(obj(data.geo).netclass).source).slice(0, 120) + ")" }) : null)) : null,
      data.geo && str(obj(data.geo).rdns) ? fact("Host name", el("span", "wrap", mono(str(obj(data.geo).rdns)),
        el("span", { cls: "muted", text: " (reverse DNS, forward-confirmed)" }))) : null,
      data.shodan ? fact("Shodan", shodanNode(data.shodan,
        { note: data.shodan_stored === true ? " (when recorded)" : " (latest lookup)" })) : null,
      sourceHistoryFact(data.source_history),
      fact("First seen", timeNode(r.first_seen)),
      fact("Last seen", timeNode(r.last_seen)),
      fact("Username", clip(r.username)),
      arr(r.sites).length ? fact("Sites", tags(r.sites)) : null,
      fact("Logins", num(r.auth_successes) + " of " + num(r.auth_attempts)),
      fact("Connections", num(r.connections)),
      fact("Commands", num(r.commands))))));

    const narrative = section("Narrative");
    narrative.body.append(narrativeView(data.layout, r.narrative, true));
    const signals = obj(r.high_signal);
    const assess = section("Assessment");
    assess.body.append(kv([
      ["Intent", str(r.intent) || "-"],
      ["Stage", str(r.stage) || "-"],
      ["Skill", str(r.skill) || "-"],
      ["High-signal", Object.keys(signals).length
        ? tags(Object.keys(signals).map((k) => k + ": " + fmtValue(signals[k]))) : "none"],
    ]));
    out.push(el("div", "grid-2", narrative.node, assess.node));
    const actorSection = actorAssessment(data.actor);
    if (actorSection) out.push(actorSection);

    const techniques = arr(r.techniques).map(obj);
    const tech = section("Techniques", { flush: true });
    tech.body.append(techniques.length
      ? table([{ label: "Id" }, { label: "Name" }], techniques.map((t) => ({ cells: [mono(t.id), str(t.name)] })), { short: true })
      : empty("None identified."));
    const iocs = arr(r.iocs).map(obj);
    const iocSection = section("Indicators", { flush: true });
    iocSection.body.append(iocs.length
      ? table([{ label: "Type" }, { label: "Value (not a link)" }],
        iocs.map((i) => ({ cells: [str(i.type), el("span", { cls: "mono wrap", text: str(i.value) })] })), { short: true })
      : empty("None extracted."));
    out.push(el("div", "grid-2", tech.node, iocSection.node));
    const engageSection = engageView(data.engage);
    if (engageSection) out.push(engageSection);

    const creds = section("Credentials tried");
    creds.body.append(credentials(obj(r.credentials)));
    const sample = arr(r.command_sample).map(str);
    // An SSH session's commands are shown with what the decoy answered to each; a campaign
    // keeps its sample (commands from many connections, with no single sequence).
    const replies = r.kind === "session" && r.protocol === "ssh" && data.transcript_available === true && sample.length;
    const commands = section(replies ? "Commands and replies" : "Command sample");
    commands.body.append(replies ? commandReplies(id) : sample.length ? textBlock(sample.join("\n")) : empty("No commands recorded."));
    commands.body.append(el("p", null, rawActivityLink(r, id)));
    out.push(el("div", "grid-2", creds.node, commands.node));

    const findings = findingsSection(data.findings);
    if (findings) out.push(findings);
    const sequence = arr(r.request_sequence).map(obj);
    if (sequence.length) out.push(requestSequence(r, id, sequence));
    const fileRows = arr(r.files).map(obj);
    if (fileRows.length) out.push(fileOps(fileRows));

    const tokens = section("Honeytokens");
    const tokenSources = arr(r.honeytoken_sources);
    tokens.body.append(arr(r.honeytokens).length || tokenSources.length
      ? kv([["Used", tags(r.honeytokens)], tokenSources.length ? ["Used from", tags(tokenSources)] : null])
      : empty("No honeytoken was used."));
    const related = section("Related approvals");
    const approvals = arr(data.approvals).filter((a) => typeof a === "string");
    related.body.append(approvals.length
      ? el("ul", null, approvals.map((a) => el("li", null,
        approvalHref(a) ? link(approvalHref(a), mono(a)) : mono(a))))
      : empty("No approvals were queued for this record."));
    out.push(el("div", "grid-2", tokens.node, related.node));

    const addresses = arr(r.src_addresses);
    if (addresses.length || (typeof r.src_address_count === "number" && r.src_address_count > 0)) {
      const sources = section("Source addresses (" + num(r.src_address_count || addresses.length) + ")");
      const places = obj(data.address_geo);
      sources.body.append(Object.keys(places).length
        ? el("ul", null, addresses.map((a) => el("li", null, addressNode(a, places[a]))))
        : tags(addresses));
      out.push(sources.node);
    }

    if (r.kind === "session" && r.protocol === "ssh") {
      const transcript = section("Transcript");
      // A session too large to replay is said up front, with the server's fixed text naming
      // the command that reads it from the log, instead of a transcript that answers 422.
      transcript.body.append(typeof data.transcript_withheld === "string"
        ? notice("warn", el("span", { cls: "wrap", text: data.transcript_withheld }))
        : data.transcript_available === true
          ? transcriptView(id)
          : empty("Transcript not available: the session's lines are no longer in the current event log."));
      out.push(transcript.node);
    }
    return out;
  }

  // One family of a client mix match in plain words: "sqlmap: on ssh, sip". The name comes
  // from an indicator file and is set as text.
  function familyText(f) {
    const services = arr(f.services).map(str).filter(Boolean);
    return str(f.name) + (services.length ? ": on " + services.join(", ") : "");
  }

  // What a regular interval match measured in plain words: "37 user names over 14 min on
  // ssh: median gap 1.02 s, 94% of gaps within 0.51 s of it".
  function intervalText(v) {
    const secs = (ms) => (typeof ms === "number" ? (ms / 1000).toFixed(2) : "?") + " s";
    const minutes = typeof v.span_seconds === "number" ? Math.max(1, Math.floor(v.span_seconds / 60)) : 0;
    return num(v.users) + " user name" + (v.users === 1 ? "" : "s") + " over " + num(minutes) +
      " min on " + str(v.service) + ": median gap " + secs(v.median_gap_ms) + ", " +
      num(v.regular_percent) + "% of gaps within " + secs(v.tolerance_ms) + " of it";
  }

  // One stage of a chain match in plain words: "sweep: 11:57:02 to 12:04:31 UTC, count 5,
  // on ssh, ftp, http".
  function stageText(st) {
    const first = parseTime(st.first);
    const last = parseTime(st.last);
    const when = first && last
      ? (clockUtc(first) === clockUtc(last) ? clockUtc(first) : clockUtc(first) + " to " + clockUtc(last)) + " UTC"
      : "time unknown";
    const services = arr(st.services).map(str).filter(Boolean);
    return str(st.name) + ": " + when + ", count " + num(st.count) +
      (services.length ? ", on " + services.join(", ") : "");
  }

  // The MITRE Engage activities the sensor carried out for a record (agents/engage.py):
  // activity, approaches, goals and the record's ATT&CK techniques MITRE maps to it.
  // Nothing when the server sends no list (the labels are off).
  function engageView(list) {
    if (!Array.isArray(list)) return null;
    const names = (xs) => arr(xs).map(obj).map((x) => (str(x.id) + " " + str(x.name)).trim()).join(", ");
    const techniques = (xs) => {
      const ids = arr(xs).map(obj).map((t) => str(t.id)).filter((t) => TECHNIQUE_RE.test(t));
      return ids.length ? el("span", { cls: "mono wrap", text: ids.join(", ") }) : "-";
    };
    const rows = list.map(obj).filter((a) => ENGAGE_RE.test(str(a.id))).slice(0, 60).map((a) => ({ cells: [
      el("span", null, mono(str(a.id)), " " + str(a.name)),
      names(a.approaches) || "-",
      names(a.goals) || "-",
      techniques(a.techniques),
      arr(a.features).map(obj).map((f) => str(f.label)).filter(Boolean).join(", ") || "-",
    ] }));
    const box = section("Engage", { flush: true });
    box.body.append(rows.length
      ? table([{ label: "Activity" }, { label: "Approach" }, { label: "Goal" }, { label: "ATT&CK techniques" },
        { label: "Carried out by" }], rows, { short: true })
      : empty("No MITRE Engage activity."));
    return box.node;
  }

  // From a record to its raw events: a session's own view, or a campaign's source and
  // service over its time span.
  // A record's behaviour, indicator and feed matches from the server's "findings" object,
  // each behaviour and indicator with its confidence; an indicator match also shows where
  // its fact comes from, and a feed match the feed's name, the matched entry and the feed's
  // date. A Sigma rule match shows the rule's title, level, author (the Detection Rule
  // License asks that the author goes wherever the title does) and ATT&CK techniques.
  // Source URLs, feed names and rule titles are shown as text, not links. Nothing when the
  // record matched nothing.
  function findingsSection(findings) {
    const f = obj(findings);
    const behaviours = arr(f.behaviours).map(obj);
    const indicators = arr(f.indicators).map(obj);
    const feeds = arr(f.feeds).map(obj);
    const rules = arr(f.rules).map(obj);
    if (!behaviours.length && !indicators.length && !feeds.length && !rules.length) return null;
    const like = arr(f.like).map(str).filter(Boolean);
    const s = section(rules.length ? "Behaviours, indicators, feeds and rules"
      : feeds.length ? "Behaviours, indicators and feeds" : "Behaviours and indicators");
    const what = identityNode(f.identity, "identity-line");
    if (what) s.body.append(el("p", null, el("strong", { text: "What this is: " }), what));
    s.body.append(el("p", { cls: "muted",
      text: "Pattern and list matches: shown for context, never used for the judgement or the blocklist." }));
    if (behaviours.length) {
      s.body.append(el("ul", "nl-list", behaviours.map((b) => {
        const span = typeof b.first_seq === "number" && typeof b.last_seq === "number"
          ? ", requests #" + num(b.first_seq) + " to #" + num(b.last_seq) : "";
        const stages = arr(b.stages).map(obj);
        const families = arr(b.families).map(obj);
        const names = arr(b.names).map(str).filter(Boolean);
        const more = typeof b.count === "number" ? b.count - families.length : 0;
        const interval = b.interval && typeof b.interval === "object" ? obj(b.interval) : null;
        const moreNames = typeof b.count === "number" ? b.count - names.length : 0;
        return el("li", null, el("strong", { text: str(b.label) }),
          like.length ? el("span", { text: " (" + like.map((x) => x + "-like").join(", ") + ")" }) : null,
          el("span", { cls: "muted", text: " · " + str(b.confidence) + " confidence · " +
            (stages.length ? num(stages.length) + " stage" + (stages.length === 1 ? "" : "s")
              : families.length ? num(b.count) + " client famil" + (b.count === 1 ? "y" : "ies")
                : interval ? num(b.count) + " attempt" + (b.count === 1 ? "" : "s")
                  : names.length ? num(b.count) + " file" + (b.count === 1 ? "" : "s")
                    : "count " + num(b.count)) + span }),
          interval ? el("ul", { cls: "nl-list", attrs: { "aria-label": "Attempt interval" } },
            [el("li", { cls: "faint wrap", text: intervalText(interval) })]) : null,
          stages.length ? el("ul", "nl-list", stages.map((st) => el("li", { cls: "faint wrap",
            text: stageText(st) }))) : null,
          families.length ? el("ul", { cls: "nl-list", attrs: { "aria-label": "Client families" } },
            families.map((f) => el("li", { cls: "faint wrap", text: familyText(f) }))
              .concat(more > 0 ? [el("li", { cls: "faint", text: num(more) + " more" })] : []))
            : null,
          // File names the source chose, shown as text.
          names.length ? el("ul", { cls: "nl-list", attrs: { "aria-label": "File names" } },
            names.map((n) => el("li", { cls: "faint wrap", text: n }))
              .concat(moreNames > 0 ? [el("li", { cls: "faint", text: num(moreNames) + " more" })]
                : []))
            : null);
      })));
    }
    if (indicators.length) {
      s.body.append(el("ul", "nl-list", indicators.map((m) => {
        const p = obj(m.provenance);
        const reported = str(p.reported);
        return el("li", null,
          el("strong", { text: str(m.label) }),
          el("span", { cls: "muted", text: " · " + str(m.confidence) + " confidence · " + num(m.count) + " hit" + (m.count === 1 ? "" : "s") }),
          m.provenance ? el("div", { cls: "faint wrap",
            text: "Reported " + (reported || "-") + " by " + arr(p.sources).map(str).join(", ") }) : null,
          str(p.notes) ? el("div", { cls: "faint wrap", text: str(p.notes) }) : null);
      })));
    }
    if (feeds.length) {
      s.body.append(el("ul", { cls: "nl-list", attrs: { "aria-label": "Feed matches" } }, feeds.map((m) => {
        const date = parseTime(m.feed_date);
        return el("li", null,
          el("strong", { cls: "wrap", text: str(m.feed_name) }),
          el("span", { cls: "muted", text: " · feed match · " }),
          el("span", { cls: "mono", text: str(m.value) }),
          el("span", { cls: "faint", text: date ? " · feed of " + str(m.feed_date).slice(0, 10) : "" }));
      })));
    }
    if (rules.length) {
      s.body.append(el("ul", { cls: "nl-list", attrs: { "aria-label": "Rule matches" } }, rules.map((m) => {
        const techniques = arr(m.techniques).map(str).filter((t) => TECHNIQUE_RE.test(t));
        const count = typeof m.count === "number" ? m.count : 1;
        // A Suricata signature is third-party text: shown as what the rule source says.
        const alert = m.format === "suricata";
        return el("li", null,
          alert ? el("span", { cls: "muted rule-says", text: "rule source says: " }) : null,
          el("strong", { cls: "wrap", text: str(m.title) }),
          el("span", { cls: "muted", text: " · " + (alert ? "Suricata alert " + str(m.rule_id) : m.kind === "correlation" ? "correlation rule" : "rule") +
            (str(m.level) ? " · " + str(m.level) : "") + " · " + num(count) + (alert ? " alert" : " event") + (count === 1 ? "" : "s") }),
          alert ? null : el("div", { cls: "faint wrap", text: "Author: " + (str(m.author) || "not given") + " · source " + str(m.source_id) }),
          techniques.length ? el("div", { cls: "faint wrap", text: "ATT&CK: " + techniques.join(", ") }) : null);
      })));
    }
    return s.node;
  }

  // An HTTP campaign's requests in order, with seconds since the first one. Every cell is
  // attacker or scenario text, set as text.
  function requestSequence(r, id, rows) {
    const total = typeof r.commands === "number" ? r.commands : rows.length;
    const s = section("Request sequence" + (total > rows.length ? " (first " + num(rows.length) + " of " + num(total) + ")" : ""), { flush: true });
    const target = (e) => str(e.path) + (str(e.query) ? "?" + str(e.query) : "");
    s.body.append(table([
      { label: "#", num: true }, { label: "+s", num: true }, { label: "Request" },
      { label: "Status", num: true }, { label: "Route" }, { label: "Found in" }, { label: "Flow" },
      { label: "Marker" }, { label: "Client" }],
    rows.map((e) => ({ cells: [
      typeof e.seq === "number" ? num(e.seq) : "-",
      typeof e.offset === "number" ? num(e.offset) : "-",
      el("span", { cls: "mono wrap", text: str(e.method) + " " + target(e) }),
      typeof e.status === "number" ? num(e.status) : "-",
      mono(e.route || e.lure || "-"),
      mono(e.discovered_via || "-"),
      mono(e.flow ? str(e.flow) + (e.flow_step ? " / " + str(e.flow_step) : "") : "-"),
      mono(e.marker ? str(e.marker) + (e.marker_src === true ? " (other source)" : "") : "-"),
      clip(e.client || "-")] }))));
    s.body.append(el("p", null, rawActivityLink(r, id)));
    return s.node;
  }

  // The files and objects a campaign's source wrote or deleted, in log order. Names are
  // attacker text, set as text. A captured upload's SHA-256 shows as its first 12
  // characters with the full value in the title; a value of any other shape shows "-".
  // The threat feeds that held the hash, the malware family MalwareBazaar knew it as, and
  // the YARA rules that matched the bytes are named beside it, as text.
  function fileOps(rows) {
    // A record keeps at most FILES_KEPT (100) entries; a full list may have had more.
    const s = section("Files (" + (rows.length >= 100 ? "first " : "") + num(rows.length) + ")", { flush: true });
    const isHash = (v) => /^[0-9a-f]{64}$/.test(str(v));
    const hash = (v) => {
      const full = str(v);
      return isHash(full)
        ? el("span", { cls: "mono", text: full.slice(0, 12) + "…", attrs: { title: full, "aria-label": "SHA-256 " + full } })
        : el("span", { cls: "faint", text: "-" });
    };
    // Only matches of the entry's own hash, each feed once.
    const feedNames = (f) => isHash(f.sha256)
      ? [...new Set(arr(f.feed_matches).map(obj)
        .filter((m) => m.kind === "hash" && str(m.value) === str(f.sha256))
        .map((m) => str(m.feed_name)).filter(Boolean))]
      : [];
    // MalwareBazaar's answer: the family, when it first saw the file and the file type.
    const malware = (f) => {
      if (!isHash(f.sha256)) return [];
      const family = str(f.family), seen = str(f.first_seen), type = str(f.file_type);
      if (!family && !seen && !type) return [];
      const detail = [seen ? "first seen " + seen : "", type ? "type " + type : ""].filter(Boolean).join(", ");
      return [el("span", { cls: "muted", text: " · MalwareBazaar: " }),
        el("strong", { cls: "wrap", text: family || "known", attrs: { title: "MalwareBazaar" + (family ? " family " + family : "") + (detail ? ", " + detail : "") } }),
        detail ? el("span", { cls: "faint", text: " (" + detail + ")" }) : ""];
    };
    // The YARA rules that matched the captured bytes, each as its title with its author (the
    // rule's licence may ask for it), and a note when the scan did not finish.
    const yaraNames = (f) => isHash(f.sha256)
      ? [...new Set(arr(f.rule_matches).map(obj)
        .filter((m) => m.format === "yara" && (m.kind === "file" || m.kind === "incomplete"))
        .map((m) => m.kind === "incomplete" ? "scan did not finish"
          : str(m.title) + (str(m.author) ? " (by " + str(m.author) + ")" : ""))
        .filter(Boolean))]
      : [];
    const hashCell = (f) => {
      const names = feedNames(f);
      const known = malware(f);
      const rules = yaraNames(f);
      if (!names.length && !known.length && !rules.length) return hash(f.sha256);
      return el("span", "wrap", hash(f.sha256), ...known,
        ...(names.length ? [el("span", { cls: "muted", text: " · in feed: " }),
          el("strong", { cls: "wrap", text: names.join(", "), attrs: { "aria-label": "Hash feed matches: " + names.join(", ") } })] : []),
        ...(rules.length ? [el("span", { cls: "muted", text: " · YARA: " }),
          el("strong", { cls: "wrap", text: rules.join(", "), attrs: { "aria-label": "YARA rule matches: " + rules.join(", ") } })] : []));
    };
    s.body.append(table([
      { label: "Time" }, { label: "Action" }, { label: "Name" }, { label: "Bytes", num: true },
      { label: "Service" }, { label: "SHA-256" }],
    rows.map((f) => ({ cells: [
      timeNode(f.at),
      f.op === "delete" ? "delete" : f.form === true ? "upload (form)" : "write",
      el("span", { cls: "mono wrap", text: str(f.name) }),
      typeof f.size === "number" ? num(f.size) : "-",
      str(f.service) || "-",
      hashCell(f)] }))));
    return s.node;
  }

  // When this record's source was first seen in the records kept, and a link to the Records
  // view of that source when earlier records exist. Nothing for an answer of the wrong shape.
  function sourceHistoryFact(value) {
    const h = obj(value);
    const first = parseTime(h.first_seen);
    const source = str(h.source);
    const earlier = h.earlier;
    if (!first || !source || !(ADDRESS_RE.test(source) || SOURCE_NET_RE.test(source)) ||
        !Number.isInteger(earlier) || earlier < 0) return null;
    const when = el("time", { text: absUtc(first) });
    when.dateTime = first.toISOString();
    const count = earlier === 1 ? "1 earlier record" : num(earlier) + " earlier records";
    return fact("Source history", el("span", "wrap", "First seen in the records kept ", when, " · ",
      earlier > 0 ? link(hashFor("/records", { src: source }), count)
        : el("span", { cls: "muted", text: "no earlier records" })));
  }

  function rawActivityLink(r, id) {
    if (r.kind === "session") {
      const href = sessionHref(id);
      return href ? link(href, "Raw activity for this session") : null;
    }
    const params = { win: "custom", from: str(r.first_seen).slice(0, 40), to: str(r.last_seen).slice(0, 40),
      service: PROTOCOL_RE.test(str(r.protocol)) ? r.protocol : "" };
    if (!parseTime(params.from) || !parseTime(params.to)) {
      params.win = "all";
      params.from = params.to = "";
    }
    if (typeof r.src_ip === "string" && ADDRESS_RE.test(r.src_ip)) params.src = r.src_ip;
    return link(activityHref(params), "Raw activity for this source");
  }

  function fact(label, value) {
    return el("div", "fact", el("div", { cls: "label", text: label }), el("div", "fact-value", value));
  }

  function credentials(c) {
    const parts = [];
    const pairs = (title, list) => {
      const rows = arr(list).filter(Array.isArray);
      if (!rows.length) return;
      parts.push(el("div", null, el("div", { cls: "label", text: title }),
        table([{ label: "Value" }, { label: "Count", num: true }],
          rows.map((p) => ({ cells: [el("span", { cls: "mono wrap", text: str(p[0]) }), num(p[1])] })), { short: true })));
    };
    pairs("Usernames", c.top_usernames);
    pairs("Passwords", c.top_passwords);
    const pairRows = arr(c.top_pairs).filter(Array.isArray);
    if (pairRows.length) {
      parts.push(el("div", null, el("div", { cls: "label", text: "Pairs" }),
        table([{ label: "User" }, { label: "Password" }, { label: "Count", num: true }],
          pairRows.map((p) => ({ cells: [el("span", { cls: "mono wrap", text: str(p[0]) }),
            el("span", { cls: "mono wrap", text: str(p[1]) }), num(p[2])] })), { short: true })));
    }
    pairs("SIP extensions", c.sip_extensions);
    pairs("Dialed numbers", c.dialed_numbers);
    return parts.length ? el("div", "stack", parts) : empty("None recorded.");
  }

  // Terminal-like transcript: time gutter, a role marker, then the text. Attacker input is
  // bold in the input colour; decoy output is plain. Loaded one page at a time.
  function transcriptView(id) {
    const info = el("div");
    const term = el("div", { cls: "terminal", attrs: { tabindex: "0", role: "log", "aria-label": "Session transcript" } });
    term.hidden = true;
    const foot = el("div", { cls: "terminal-foot", attrs: { "aria-live": "polite" } });
    const gen = state.gen;
    let page = 0;
    let shown = 0;

    async function loadNext() {
      const timer = setTimeout(() => foot.replaceChildren(el("span", { text: "Loading transcript..." })), LOADING_DELAY_MS);
      let data;
      try {
        data = obj(await apiGet(API.transcript(id), { page: page + 1, per: TRANSCRIPT_PER }));
      } catch (err) {
        clearTimeout(timer);
        if (gen !== state.gen || err.status === 401) return;
        const text = err.status === 404 ? "Transcript not available (" + err.message + ")."
          : err.status === 422 ? "This transcript is too large to show (" + err.message + ")."
            : errorMessage(err);
        setKids(foot, el("span", { cls: "state-error", text: text }),
          err.status === 404 || err.status === 422 ? null : button("Retry", loadNext, "btn-small"));
        return;
      }
      clearTimeout(timer);
      if (gen !== state.gen) return;
      page += 1;
      if (page === 1) info.replaceChildren(transcriptInfo(data));
      const turns = obj(data.turns);
      const items = arr(turns.items).map(obj);
      for (const t of items) term.append(turnNode(t));
      shown += items.length;
      term.hidden = shown === 0;
      const total = typeof turns.total === "number" ? turns.total : shown;
      setKids(foot, el("span", { text: shown ? num(shown) + " of " + plural(total, "turn", "turns") : "No turns in this session." }),
        shown < total && items.length ? button("Load more", loadNext, "btn-small") : null);
    }

    loadNext();
    return el("div", "stack", info, term, foot);
  }

  function transcriptInfo(d) {
    const attempts = arr(d.auth_attempts).map(obj);
    return el("div", "stack",
      kv([
        ["Started", timeNode(d.start)],
        ["Ended", d.closed === true ? timeNode(d.end) : el("span", { cls: "muted", text: "still open" })],
        ["Username", clip(d.username)],
      ]),
      attempts.length ? el("div", null, el("div", { cls: "label", text: "Login attempts" }),
        table([{ label: "Time" }, { label: "Username" }, { label: "Password" }, { label: "Result" }],
          attempts.map((a) => ({ cells: [turnTime(a.ts), el("span", { cls: "mono wrap", text: str(a.username) }),
            el("span", { cls: "mono wrap", text: str(a.password) }),
            a.success === true ? badge("accepted", "st-bad") : statusBadgeText("refused")] })), { short: true }))
        : null);
  }

  function statusBadgeText(text) {
    const b = badge(text, "st-neutral");
    b.classList.add("plain");
    return b;
  }

  function turnTime(value) {
    const d = parseTime(value);
    if (!d) return el("span", { cls: "turn-time", text: "--:--:--" });
    const t = el("time", { cls: "turn-time", text: clockUtc(d) });
    t.dateTime = d.toISOString();
    t.title = absUtc(d);
    return t;
  }

  function turnNode(t) {
    const row = el("div", lookup(ROLE_CLASS, t.role, "turn t-other"));
    const who = lookup(ROLE_LABEL, t.role, "other");
    row.append(turnTime(t.ts),
      el("span", { cls: "visually-hidden", text: who }),
      el("span", { cls: "turn-mark", text: t.role === "input" ? ">" : "", attrs: { "aria-hidden": "true" } }),
      el("pre", { cls: "turn-text", text: str(t.text) }));
    const notes = [];
    if (t.interactive === null) notes.push("exec request");
    if (t.truncated === true) notes.push("cut at 4,000 characters");
    if (notes.length) row.append(el("div", { cls: "turn-note", text: notes.join(", ") }));
    return row;
  }

  // ---- screen: activity -----------------------------------------------------------------

  // Every event-log line, raw and newest first. Filters live in the hash like Records.
  // Background polls only count newer events and offer them; rows the operator is reading
  // never move under them.
  function activityFilters(params) {
    const pick = (name, allowed) => {
      const v = params.get(name);
      return v && allowed.includes(v) ? v : "";
    };
    const service = (params.get("service") || "").toLowerCase();
    const win = params.get("win") || "";
    return {
      win: ["1h", "24h", "7d", "all", "custom"].includes(win) ? win : "24h",
      from: (params.get("from") || "").trim().slice(0, 40),
      to: (params.get("to") || "").trim().slice(0, 40),
      service: PROTOCOL_RE.test(service) ? service : "",
      kind: pick("kind", ACTIVITY_KINDS.map((k) => k[0])),
      outcome: pick("outcome", ["success", "failure"]),
      src: (params.get("src") || "").trim().slice(0, 64),
      user: (params.get("user") || "").slice(0, 64),
      q: (params.get("q") || "").slice(0, 200),
    };
  }

  // "2026-11-18 09:00", "2026-11-18T09:00:00Z" or a date alone; no zone means UTC.
  function parseUserTime(value) {
    const t = str(value).trim().replace(" ", "T");
    if (!USER_TIME_RE.test(t)) return null;
    const full = t.length === 10 ? t + "T00:00" : t;
    const d = new Date(/(Z|[+-]\d{2}:\d{2})$/.test(full) ? full : full + "Z");
    return isNaN(d.getTime()) ? null : d;
  }

  function activityQuery(f) {
    const q = { service: f.service, kind: f.kind, outcome: f.outcome, src: f.src, user: f.user, q: f.q };
    if (f.win === "custom") {
      const from = parseUserTime(f.from);
      const to = parseUserTime(f.to);
      if (from) q.from = from.toISOString();
      if (to) q.to = to.toISOString();
    } else if (f.win !== "all") {
      q.from = new Date(Date.now() - ACTIVITY_WINDOWS[f.win]).toISOString();
    }
    return q;
  }

  function activityHref(params) {
    return hashFor("/activity", params);
  }

  function sessionHref(id) {
    return typeof id === "string" && SESSION_ID_RE.test(id) ? "#/activity/session/" + enc(id) : null;
  }

  // A source address from the log becomes a filter link only when it is plainly an address.
  function sourceLink(src) {
    if (typeof src !== "string" || !src) return el("span", { cls: "faint", text: "-" });
    return ADDRESS_RE.test(src) ? link(activityHref({ src: src }), mono(src)) : mono(src);
  }

  function kindLabel(kind) {
    return lookup(ACTIVITY_KIND_LABEL, kind, str(kind) || "-");
  }

  function outcomeBadge(outcome) {
    if (outcome === "success") return badge("success", "st-bad");
    if (outcome === "failure") return statusBadgeText("failure");
    return el("span", { cls: "faint", text: "-" });
  }

  function viewActivity(route, main) {
    setTitle("Activity");
    const f = activityFilters(route.params);
    const active = Boolean(f.service || f.kind || f.outcome || f.src || f.user || f.q || f.win !== "24h");

    const select = (name, label, options) => {
      const s = el("select", { attrs: { name: name } },
        options.map(([value, text]) => el("option", { attrs: { value: value }, text: text })));
      s.value = f[name];
      return el("label", "field", el("span", { text: label }), s);
    };
    const input = (name, label, placeholder, wide) => {
      const i = el("input", { cls: wide ? "wide" : "", attrs: { type: "text", name: name, placeholder: placeholder,
        autocomplete: "off", spellcheck: "false" } });
      i.value = f[name];
      return el("label", "field", el("span", { text: label }), i);
    };
    // Services come from the indexed window once it has loaded; a chosen one stays listed.
    const serviceField = select("service", "Service", [["", "Any"]].concat(f.service ? [[f.service, f.service]] : []));
    const fromField = input("from", "From (UTC)", "2026-11-18 09:00");
    const toField = input("to", "To (UTC)", "now");
    const form = el("form", { cls: "filters", attrs: { role: "search", "aria-label": "Activity filters" } },
      input("q", "Search", "what was sent or answered", true),
      select("win", "Time", [["1h", "Last hour"], ["24h", "Last 24 hours"], ["7d", "Last 7 days"],
        ["all", "Everything indexed"], ["custom", "Custom"]]),
      fromField, toField, serviceField,
      select("kind", "Event", [["", "Any"]].concat(ACTIVITY_KINDS)),
      select("outcome", "Outcome", [["", "Any"], ["success", "Success"], ["failure", "Failure"]]),
      input("src", "Source", "address or network"),
      input("user", "User", "exact username"),
      el("button", { cls: "btn btn-primary", attrs: { type: "submit" }, text: "Apply" }),
      active ? link("#/activity", "Clear filters") : null);
    form.elements.namedItem("q").setAttribute("data-search", "");
    const winSelect = form.elements.namedItem("win");
    const showCustom = () => {
      fromField.hidden = toField.hidden = winSelect.value !== "custom";
    };
    showCustom();
    winSelect.addEventListener("change", showCustom);
    for (const name of ["win", "service", "kind", "outcome"]) {
      form.elements.namedItem(name).addEventListener("change", () => {
        if (name !== "win" || winSelect.value !== "custom") apply();
      });
    }
    for (const name of ["from", "to"]) {
      const i = form.elements.namedItem(name);
      i.addEventListener("input", () => i.setCustomValidity(""));
    }
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      apply();
    });

    function apply() {
      const data = new FormData(form);
      const next = {};
      for (const key of ["q", "win", "from", "to", "service", "kind", "outcome", "src", "user"]) {
        next[key] = String(data.get(key) || "").trim();
      }
      if (next.win === "24h") next.win = "";
      if (next.win !== "custom") {
        next.from = "";
        next.to = "";
      } else {
        for (const key of ["from", "to"]) {
          if (next[key] && !parseUserTime(next[key])) {
            const i = form.elements.namedItem(key);
            i.setCustomValidity("A time like 2026-11-18 09:00 (UTC).");
            form.reportValidity();
            return;
          }
        }
      }
      location.hash = activityHref(next);
    }

    const lead = intro("Every event in the log, raw: who tried what, on which service, " +
      "what they sent and what the honeypot answered. Newest first; open a row for the details.");
    const notices = el("div", { cls: "stack", attrs: { "aria-live": "polite" } });
    const results = section("Events", { flush: true });
    main.append(pageHead("Activity"), lead, el("section", "section", form, knownControl()), notices,
      results.node);

    const ctx = { f: f, query: activityQuery(f), newest: null, logId: null, logNotice: null,
      serviceField: serviceField, notices: notices };
    return {
      refresh: (kind) => kind === "poll" ? checkNewActivity(ctx)
        : fill(results.body, () => {
          ctx.query = activityQuery(f);
          return apiGet(API.activity, ctx.query);
        }, (data) => drawActivity(obj(data), ctx, active), kind !== "initial"),
    };
  }

  async function checkNewActivity(ctx) {
    if (ctx.newest === null) return true;
    const gen = state.gen;
    let data;
    try {
      data = obj(await apiGet(API.activity, Object.assign({}, ctx.query, { after: ctx.newest, log_id: ctx.logId })));
    } catch (err) {
      if (gen === state.gen && err.status === 409) {
        logChanged(ctx);
        return true;
      }
      return false;
    }
    if (gen !== state.gen) return true;
    const n = typeof data.new === "number" ? data.new : 0;
    if (n > 0) {
      setKids(ctx.notices, notice("ok",
        plural(n, "new event", "new events") + (data.approximate === true ? " match the filters before the search. " : ". "),
        button("Show", manualRefresh, "btn-small")));
    }
    return true;
  }

  // Cursors are byte offsets into one log. When the server says the log changed (rotated,
  // truncated, or the console restarted), the list is reloaded from the top with a notice
  // instead of mixing rows from two logs.
  function logChanged(ctx) {
    ctx.logNotice = "The event log was rotated or replaced (or the console restarted), so the list was reloaded from the newest events.";
    ctx.newest = null;
    manualRefresh();
  }

  function fillServices(ctx, facets) {
    const s = ctx.serviceField.querySelector("select");
    const services = Object.keys(obj(facets.services)).filter((k) => PROTOCOL_RE.test(k)).sort();
    const keep = s.value;
    const names = services.includes(keep) || !keep ? services : services.concat([keep]);
    setKids(s, el("option", { attrs: { value: "" }, text: "Any" }),
      names.map((k) => el("option", { attrs: { value: k },
        text: k + (typeof facets.services[k] === "number" ? " (" + num(facets.services[k]) + ")" : "") })));
    s.value = keep;
  }

  function drawActivity(data, ctx, filtered) {
    ctx.newest = typeof data.newest === "number" ? data.newest : null;
    ctx.logId = typeof data.log_id === "string" ? data.log_id : null;
    ctx.notices.replaceChildren();
    if (ctx.logNotice) {
      ctx.notices.append(notice("warn", ctx.logNotice));
      ctx.logNotice = null;
    }
    const facets = obj(data.facets);
    fillServices(ctx, facets);
    const win = obj(data.window);
    const search = data.search ? obj(data.search) : null;
    const notes = [];
    if (win.caught_up === false) {
      notes.push(notice("warn", "Still reading a backlog of the log; the newest events may be missing for a minute."));
    }
    if (win.older_outside === true) {
      notes.push(notice("warn", "Older lines exist outside the indexed window. It holds the newest " +
        plural(win.entries || 0, "event", "events") + (win.oldest ? ", back to " : "."),
      win.oldest ? timeNode(win.oldest) : null, win.oldest ? "." : null,
      " Read older lines on the host."));
    }
    const items = arr(data.items).map(obj);
    const out = [];
    if (notes.length) out.push(el("div", "stack pad", notes));
    if (!items.length) {
      const why = search && search.complete === false ? null
        : (win.entries || 0) === 0 ? "No events in the indexed window yet. They appear as the services log them."
          : filtered ? "No events match these filters." : "No events in the last 24 hours.";
      if (why) out.push(empty(why));
    }
    const tbody = el("tbody");
    for (const it of items) addActivityRows(tbody, it);
    // Always in the page, hidden while empty: a search whose first page ran out of its read
    // budget has no rows yet, and "Search further back" adds them to this same table.
    const head = el("tr", null, ["", "Time", "Source", "Service", "Event", "User", "Outcome", "Summary"].map((c) =>
      el("th", { attrs: { scope: "col" }, text: c })));
    head.firstChild.append(el("span", { cls: "visually-hidden", text: "Details" }));
    const wrap = el("div", "table-wrap", el("table", { cls: "activity", attrs: { "aria-label": "Events, newest first" } },
      el("thead", null, head), tbody));
    wrap.hidden = !items.length;
    out.push(wrap);
    out.push(activityFoot(data, ctx, tbody, search, wrap));
    return out;
  }

  // "Load older" by cursor; for a search that ran out of its byte budget, "Search further".
  function activityFoot(data, ctx, tbody, search, wrap) {
    const foot = el("div", { cls: "pager", attrs: { "aria-live": "polite" } });
    const gen = state.gen;
    let cursor = typeof data.next_before === "number" ? data.next_before : null;
    let shown = tbody.childElementCount / 2;

    function draw(s, readCut) {
      const parts = [el("span", { text: plural(shown, "event", "events") + " shown" })];
      if (s) {
        parts.push(el("span", null, s.complete === true ? " - searched the whole indexed window"
          : s.searched_back_to ? [" - searched back to ", timeNode(s.searched_back_to)] : " - search stopped at its read limit"));
      } else if (readCut === true) {
        parts.push(el("span", { text: " - this page stopped at the server's read limit (very long log lines); Load older continues" }));
      }
      parts.push(el("span", "spacer"));
      if (cursor !== null) {
        parts.push(button(s && s.complete === false ? "Search further back" : "Load older", more, "btn-small"));
      }
      setKids(foot, parts);
    }

    async function more() {
      const b = foot.querySelector("button");
      if (b) b.disabled = true;
      let next;
      try {
        next = obj(await apiGet(API.activity, Object.assign({}, ctx.query, { before: cursor, log_id: ctx.logId })));
      } catch (err) {
        if (gen !== state.gen || err.status === 401) return;
        if (err.status === 409) {
          logChanged(ctx);
          return;
        }
        setKids(foot, el("span", { cls: "state-error", text: errorMessage(err) }), el("span", "spacer"),
          button("Retry", more, "btn-small"));
        return;
      }
      if (gen !== state.gen) return;
      const items = arr(next.items).map(obj);
      for (const it of items) addActivityRows(tbody, it);
      if (items.length) wrap.hidden = false;
      shown += items.length;
      cursor = typeof next.next_before === "number" ? next.next_before : null;
      draw(next.search ? obj(next.search) : null, next.read_cut);
    }

    draw(search, data.read_cut);
    return foot;
  }

  // One event: a summary row and a details row below it, built when first opened.
  function addActivityRows(tbody, it) {
    const toggle = el("button", { cls: "row-toggle", text: "+",
      attrs: { type: "button", "aria-expanded": "false", "aria-label": "Show details" } });
    const detailCell = el("td", { attrs: { colspan: "8" } });
    const detail = el("tr", "row-detail", detailCell);
    detail.hidden = true;
    let built = false;
    const flip = () => {
      const open = detail.hidden;
      if (open && !built) {
        detailCell.append(eventDetail(it));
        built = true;
      }
      detail.hidden = !open;
      toggle.textContent = open ? "-" : "+";
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      toggle.setAttribute("aria-label", open ? "Hide details" : "Show details");
    };
    toggle.addEventListener("click", flip);
    const row = el("tr", "nav-row",
      el("td", null, toggle),
      el("td", null, timeNode(it.time)),
      el("td", null, sourceLink(it.src), geoText(it.geo), knownTag(it),
        frameworkBadges(it.frameworks, "This source's latest record matched")),
      el("td", null, mono(it.service), siteText(it.site)),
      el("td", null, kindLabel(it.kind)),
      el("td", null, clip(it.username)),
      el("td", null, outcomeBadge(it.outcome)),
      el("td", null, el("span", { cls: "clip clip-wide mono", text: str(it.summary) })));
    row.addEventListener("click", (ev) => {
      if (ev.target.closest("a, button") || String(window.getSelection())) return;
      flip();
    });
    tbody.append(row, detail);
  }

  function eventDetail(it) {
    const blocks = [];
    if (it.unreadable === true) {
      blocks.push(notice("warn", "This line is no longer in the event log (it was rotated or cut), so its content cannot be shown."));
    }
    if (typeof it.sent === "string" && it.sent) {
      blocks.push(el("div", null, el("div", { cls: "label", text: "Sent" }), moreBlock(it.sent, it.sent_truncated, "attacker")));
    } else if (typeof it.sent === "string" && it.kind === "input") {
      blocks.push(el("div", null, el("div", { cls: "label", text: "Sent" }), el("p", { cls: "muted", text: "(empty line)" })));
    }
    // A reply field that is present but empty is a real answer of nothing; a missing one
    // means the log holds no reply for this event.
    if (typeof it.answered === "string" && it.answered) {
      blocks.push(el("div", null, el("div", { cls: "label", text: "Answered" }), moreBlock(it.answered, it.answered_truncated)));
    } else if (typeof it.answered === "string") {
      blocks.push(el("div", null, el("div", { cls: "label", text: "Answered" }), el("p", { cls: "muted", text: "Answered with nothing." })));
    } else if (it.kind === "input" || it.kind === "request") {
      blocks.push(el("p", { cls: "muted", text: "No reply is recorded in the log for this event." }));
    }
    const sid = sessionHref(it.session);
    blocks.push(kv([
      it.result ? ["Result", el("span", { cls: "mono wrap", text: str(it.result) })] : null,
      it.kind === "login" && it.password !== undefined ? ["Password", el("span", { cls: "mono wrap", text: str(it.password) })] : null,
      it.message ? ["Logged as", el("span", { cls: "wrap", text: str(it.message) })] : null,
      ["Session", sid ? link(sid, mono(it.session)) : el("span", { cls: "faint", text: "-" })],
      ["Source", el("span", null, sourceLink(it.src), geoText(it.geo), knownTag(it))],
    ]));
    return el("div", "stack pad", blocks);
  }

  // Long attacker text collapsed to its first lines, with "Show more".
  function moreBlock(text, truncated, who) {
    const full = str(text);
    const lines = full.split("\n");
    const long = lines.length > MORE_LINES || full.length > MORE_CHARS;
    const short = long ? lines.slice(0, MORE_LINES).join("\n").slice(0, MORE_CHARS) : full;
    const pre = textBlock(short, who === "attacker" ? "attacker" : "");
    const out = el("div", "more", pre);
    if (long) {
      let open = false;
      const b = button("Show more", () => {
        open = !open;
        pre.textContent = open ? full : short;
        b.textContent = open ? "Show less" : "Show more";
        b.setAttribute("aria-expanded", open ? "true" : "false");
      }, "btn-small");
      b.setAttribute("aria-expanded", "false");
      out.append(b);
    }
    if (truncated === true) out.append(el("div", { cls: "note-faint", text: "Cut at 4,000 characters by the server." }));
    return out;
  }

  // ---- screen: one session's activity ---------------------------------------------------

  function viewActivitySession(route, main) {
    setTitle("Session");
    const id = route.parts[2];
    main.append(el("p", null, link("#/activity", "Back to activity")));
    if (!SESSION_ID_RE.test(id || "")) {
      main.append(empty("That is not a session id."));
      return {};
    }
    const body = el("div");
    main.append(body);
    return {
      // Like a record, a session is reloaded only by the Refresh control.
      refresh: (kind) => kind === "poll" ? Promise.resolve(true)
        : fill(body, () => apiGet(API.activitySession(id)), (data) => drawActivitySession(obj(data), id),
          kind !== "initial"),
    };
  }

  function drawActivitySession(data, id) {
    const events = arr(data.events).map(obj);
    const record = recordHref(data.record_id);
    const head = el("div", "detail-head",
      el("h1", { text: id }),
      el("span", { cls: "tag", text: str(data.service) }),
      record ? link(record, "Open the triage record") : el("span", { cls: "muted", text: "No triage record for this session yet." }));
    const facts = el("section", "section", el("div", "section-body", el("div", "facts",
      fact("Source", el("span", null, sourceLink(data.src), geoText(data.geo))),
      fact("Started", timeNode(data.start)),
      fact("Ended", timeNode(data.end)),
      fact("Events", num(events.length)))));
    // For SSH, logins and commands come from the transcript; connection, close and error
    // lines only when the indexed window still holds them, and the heading says which.
    const partial = data.from === "transcript" && data.connection_lines !== true;
    const s = section(partial ? "Logins and commands in this session, in order" : "Everything in this session, in order");
    const term = el("div", { cls: "terminal", attrs: { tabindex: "0", role: "log", "aria-label": "Session events" } });
    for (const ev of events) {
      const sent = typeof ev.sent === "string" && ev.sent;
      const answered = typeof ev.answered === "string" && ev.answered;
      if (sent) term.append(turnNode({ ts: ev.time, role: "input", text: ev.sent, truncated: ev.sent_truncated }));
      if (answered) term.append(turnNode({ ts: ev.time, role: "response", text: ev.answered, truncated: ev.answered_truncated }));
      if (!sent && !answered) {
        // The summary of an event with nothing sent or answered is already its result.
        term.append(turnNode({ ts: ev.time, role: "other", text: kindLabel(ev.kind) + ": " + str(ev.summary) }));
      } else if (ev.result) {
        term.append(turnNode({ ts: ev.time, role: "other", text: "result: " + str(ev.result) }));
      } else if (sent && !answered && data.from === "index" && ev.kind === "input") {
        term.append(turnNode({ ts: ev.time, role: "other", text: "no reply recorded" }));
      }
    }
    append(s.body, [events.length ? term : empty("No events recorded for this session."),
      data.events_cut === true ? el("p", { cls: "muted", text: "Only the first " + num(events.length) + " events are shown" +
        (data.read_cut === true ? ": the view stopped at the server's read limit for one request (very long log lines)." : ".") }) : null,
      el("p", { cls: "muted", text: data.from !== "transcript"
        ? "Read from the event log's indexed window. Where a service logs only a status or result, that is shown; no reply is made up."
        : partial ? "Logins and commands replayed from the SSH transcript, as on the record page. Its connection and close lines are not in the indexed window."
          : "Logins and commands replayed from the SSH transcript, as on the record page, with the connection, close and error lines from the indexed window." })]);
    return [head, facts, s.node];
  }

  // Under each command of an SSH session record: what the decoy answered, paired by place
  // in the session (the server does the pairing), collapsed to its first lines.
  function commandReplies(id) {
    const box = el("div", { cls: "stack", attrs: { "aria-live": "polite" } }, el("div", { cls: "muted", text: "Loading replies..." }));
    const gen = state.gen;
    apiGet(API.replies(id)).then((data) => {
      if (gen !== state.gen) return;
      const items = arr(obj(data).items).map(obj);
      if (!items.length) {
        box.replaceChildren(empty("No commands recorded."));
        return;
      }
      box.replaceChildren(el("ol", { cls: "commands", attrs: { "aria-label": "Commands and replies" } },
        items.map((it) => el("li", "command-item",
          el("pre", { cls: "command-text", text: str(it.command) }),
          it.recorded === true
            ? moreBlock(it.reply, it.truncated)
            : el("div", { cls: "note-faint", text: replyNote(it.status) })))));
      if (obj(data).read_cut === true) {
        box.append(el("p", { cls: "muted", text: "This session is longer than the server reads for one request; replies past that point are not shown." }));
      }
    }).catch((err) => {
      if (gen !== state.gen || err.status === 401) return;
      box.replaceChildren(el("div", { cls: "muted", text: "Replies not available (" + err.message + ")." }));
    });
    return box;
  }

  // Why a command has no reply shown. The server checks each pairing: the paired input must
  // start with the command, or it is not shown as its reply.
  function replyNote(status) {
    if (status === "unmatched") return "reply could not be matched to this command";
    if (status === "not_read") return "not read (past the server's read limit for one request)";
    return "no reply recorded";
  }

  // ---- digest Markdown ------------------------------------------------------------------
  //
  // A small line-based reader for the Markdown the digest step writes (agents/triage.py):
  // headings, paragraphs, bulleted and numbered lists (nested by indent), pipe tables,
  // bold, italic and code spans; also fenced code, block quotes, horizontal rules and links.
  // Anything else stays text, and raw HTML is text like any other. It builds a plain tree
  // first (counting nodes, depth and table size), then DOM through el() and text nodes.
  // A link becomes a link only when its target is a console route this file builds itself;
  // other targets and image syntax are shown as the text they were written as, the same
  // rule Records follows for addresses from attacker or model text. Past any limit below
  // the whole digest is shown as plain text instead.

  const MD_MAX_CHARS = 200000;      // the server's cap on one digest's text
  const MD_MAX_LINE = 20000;        // characters in one line
  const MD_MAX_NODES = 20000;       // tree nodes in all: blocks, list items, cells, inline runs
  const MD_MAX_DEPTH = 8;           // nested lists and quotes; nested bold, italic and links
  const MD_MAX_TABLE_ROWS = 500;
  const MD_MAX_TABLE_COLS = 20;
  const MD_MAX_TARGET = 600;        // characters in a link target

  const MD_HEADING_RE = /^ {0,3}(#{1,6})(?=[ \t]|$)/;
  const MD_HR_RE = /^ {0,3}([-*_])(?:[ \t]*\1){2,}[ \t]*$/;
  const MD_FENCE_RE = /^ {0,3}(`{3,}|~{3,})/;
  const MD_QUOTE_RE = /^ {0,3}> ?/;
  const MD_ITEM_RE = /^( *)([-*+]|\d{1,9}[.)])(?:([ \t]+)|$)/;
  const MD_DELIM_CELL_RE = /^:?-+:?$/;
  const MD_PUNCT_RE = /^[!-\/:-@[-`{-~]$/;
  const MD_SPACE_RE = /^\s$/;
  const MD_WORD_RE = /^[\p{L}\p{N}]$/u;
  const MD_ALIGN_CLASS = { left: "md-left", center: "md-center", right: "md-right" };

  class MdLimit extends Error {}

  function mdCount(ctx, n) {
    ctx.nodes += n || 1;
    if (ctx.nodes > MD_MAX_NODES) throw new MdLimit("nodes");
  }

  // The digest's text as a list of block nodes. Throws MdLimit past any limit.
  function mdParse(text) {
    if (text.length > MD_MAX_CHARS) throw new MdLimit("chars");
    const lines = text.split("\n").map((line) => {
      if (line.length > MD_MAX_LINE) throw new MdLimit("line");
      const l = line.endsWith("\r") ? line.slice(0, -1) : line;
      // Leading tabs count as four spaces each.
      let i = 0;
      while (i < l.length && l[i] === "\t") i++;
      return i ? "    ".repeat(i) + l.slice(i) : l;
    });
    return mdBlocks(lines, { nodes: 0 }, 0);
  }

  function mdBlank(line) {
    return line.trim() === "";
  }

  function mdIndent(line) {
    let n = 0;
    while (n < line.length && line[n] === " ") n++;
    return n;
  }

  // Splits a table row on its pipes. A pipe right after a backslash is part of the cell,
  // as the digest writer escapes the pipes in its values.
  function mdCells(line) {
    let s = line.trim();
    if (s.startsWith("|")) s = s.slice(1);
    if (s.endsWith("|") && !s.endsWith("\\|")) s = s.slice(0, -1);
    const cells = [];
    let start = 0;
    for (let i = 0; i < s.length; i++) {
      if (s[i] === "|" && s[i - 1] !== "\\") {
        cells.push(s.slice(start, i).trim());
        start = i + 1;
      }
    }
    cells.push(s.slice(start).trim());
    return cells;
  }

  // The alignments of a table delimiter row ("|---|:-:|"), or null when the line is not one.
  function mdDelimiter(line) {
    if (!line.includes("-")) return null;
    const cells = mdCells(line);
    if (!cells.every((c) => MD_DELIM_CELL_RE.test(c))) return null;
    return cells.map((c) => c.endsWith(":") ? (c.startsWith(":") ? "center" : "right")
      : c.startsWith(":") ? "left" : "");
  }

  function mdTableStart(lines, i) {
    if (!lines[i].includes("|") || i + 1 >= lines.length) return null;
    const align = mdDelimiter(lines[i + 1]);
    if (!align || mdCells(lines[i]).length !== align.length) return null;
    if (align.length > MD_MAX_TABLE_COLS) throw new MdLimit("columns");
    return align;
  }

  function mdStartsBlock(lines, i) {
    const line = lines[i];
    return MD_HEADING_RE.test(line) || MD_HR_RE.test(line) || MD_FENCE_RE.test(line) ||
      MD_QUOTE_RE.test(line) || MD_ITEM_RE.test(line) || mdTableStart(lines, i) !== null;
  }

  function mdBlocks(lines, ctx, depth) {
    if (depth > MD_MAX_DEPTH) throw new MdLimit("depth");
    const out = [];
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      if (mdBlank(line)) { i++; continue; }
      mdCount(ctx);
      let m = MD_HEADING_RE.exec(line);
      if (m) {
        let rest = line.slice(m[0].length).trim();
        // An optional closing run of #s, when a space sets it apart.
        let end = rest.length;
        while (end > 0 && rest[end - 1] === "#") end--;
        if (end === 0) rest = "";
        else if (end < rest.length && (rest[end - 1] === " " || rest[end - 1] === "\t")) rest = rest.slice(0, end).trim();
        out.push({ t: "heading", level: m[1].length, kids: mdInline(rest, ctx, depth) });
        i++;
        continue;
      }
      if (MD_HR_RE.test(line)) {
        out.push({ t: "hr" });
        i++;
        continue;
      }
      m = MD_FENCE_RE.exec(line);
      if (m && !(m[1][0] === "`" && line.slice(m[0].length).includes("`"))) {
        const fence = m[1];
        const body = [];
        i++;
        while (i < lines.length) {
          const close = MD_FENCE_RE.exec(lines[i]);
          if (close && close[1][0] === fence[0] && close[1].length >= fence.length &&
              mdBlank(lines[i].slice(close[0].length))) { i++; break; }
          body.push(lines[i]);
          i++;
        }
        out.push({ t: "pre", text: body.join("\n") });
        continue;
      }
      if (MD_QUOTE_RE.test(line)) {
        const inner = [];
        while (i < lines.length && MD_QUOTE_RE.test(lines[i])) {
          inner.push(lines[i].replace(MD_QUOTE_RE, ""));
          i++;
        }
        out.push({ t: "quote", kids: mdBlocks(inner, ctx, depth + 1) });
        continue;
      }
      if (MD_ITEM_RE.test(line)) {
        const got = mdList(lines, i, ctx, depth);
        out.push(got.node);
        i = got.next;
        continue;
      }
      const align = mdTableStart(lines, i);
      if (align) {
        const got = mdTable(lines, i, align, ctx, depth);
        out.push(got.node);
        i = got.next;
        continue;
      }
      const para = [line.trim()];
      i++;
      while (i < lines.length && !mdBlank(lines[i]) && !mdStartsBlock(lines, i)) {
        para.push(lines[i].trim());
        i++;
      }
      out.push({ t: "p", kids: mdInline(para.join("\n"), ctx, depth) });
    }
    return out;
  }

  function mdTable(lines, i, align, ctx, depth) {
    const cols = align.length;
    const row = (line) => {
      const cells = mdCells(line).slice(0, cols);
      while (cells.length < cols) cells.push("");
      mdCount(ctx, cols);
      return cells.map((c) => mdInline(c, ctx, depth));
    };
    const head = row(lines[i]);
    const rows = [];
    i += 2;
    while (i < lines.length && !mdBlank(lines[i]) && lines[i].includes("|")) {
      if (rows.length >= MD_MAX_TABLE_ROWS) throw new MdLimit("rows");
      rows.push(row(lines[i]));
      i++;
    }
    return { node: { t: "table", align: align, head: head, rows: rows }, next: i };
  }

  // A run of list items, nested by indent: an item indented to at least the text column of
  // the item above it starts a list inside that item. A line that is indented but is not an
  // item continues the deepest item it is indented under. A line at the left margin that is
  // not an item ends the list, with or without a blank line before it, and so does a
  // top-level item of the other kind (bullets after numbers, or numbers after bullets).
  function mdList(lines, i, ctx, depth) {
    const stack = [];
    let root = null;
    const open = (indent, col, ordered, start) => {
      if (depth + stack.length + 1 > MD_MAX_DEPTH) throw new MdLimit("depth");
      mdCount(ctx);
      const list = { t: "list", ordered: ordered, start: start, items: [] };
      if (stack.length) {
        const items = stack[stack.length - 1].list.items;
        items[items.length - 1].kids.push(list);
      } else {
        root = list;
      }
      stack.push({ indent: indent, col: col, ordered: ordered, list: list });
    };
    while (i < lines.length) {
      const line = lines[i];
      if (mdBlank(line)) {
        let j = i + 1;
        while (j < lines.length && mdBlank(lines[j])) j++;
        if (j >= lines.length || mdIndent(lines[j]) < stack[0].col && !MD_ITEM_RE.test(lines[j])) break;
        i = j;
        continue;
      }
      const m = MD_ITEM_RE.exec(line);
      const indent = mdIndent(line);
      if (m && !MD_HR_RE.test(line)) {
        const ordered = /\d/.test(m[2]);
        const gap = m[3] ? m[3].length : 1;
        const col = indent + m[2].length + (gap > 4 ? 1 : gap);
        while (stack.length && indent < stack[stack.length - 1].indent) stack.pop();
        const top = stack[stack.length - 1];
        if (!top || indent >= top.col) {
          open(indent, col, ordered, ordered ? Number.parseInt(m[2], 10) : 1);
        } else if (top.ordered !== ordered) {
          // A switch between bullets and numbers ends a top-level list, and mdBlocks reads
          // the new one from this line; inside an item it starts a sibling list there.
          if (stack.length === 1) break;
          stack.pop();
          open(indent, col, ordered, ordered ? Number.parseInt(m[2], 10) : 1);
        }
        const cur = stack[stack.length - 1];
        cur.col = col;
        mdCount(ctx);
        cur.list.items.push({ kids: [{ t: "text", s: line.slice(m[0].length).trim() }] });
        i++;
        continue;
      }
      if (indent === 0 || mdStartsBlock(lines, i) && indent < stack[0].col) break;
      // A continuation line: the deepest open item whose text column it reaches.
      while (stack.length > 1 && indent < stack[stack.length - 1].col) stack.pop();
      const items = stack[stack.length - 1].list.items;
      const kids = items[items.length - 1].kids;
      const last = kids[kids.length - 1];
      if (last.t === "text") last.s += "\n" + line.trim();
      else { mdCount(ctx); kids.push({ t: "text", s: line.trim() }); }
      i++;
    }
    mdListInline(root, ctx, depth);
    return { node: root, next: i };
  }

  function mdListInline(list, ctx, depth) {
    for (const item of list.items) {
      item.kids = item.kids.map((k) => k.t === "text"
        ? { t: "para", kids: mdInline(k.s, ctx, depth) }
        : (mdListInline(k, ctx, depth), k));
    }
  }

  // Inline text as nodes: text, code, strong, em and link. Code spans are read first, so
  // nothing inside one is markup; then * and _ runs pair up from the innermost out.
  function mdInline(s, ctx, depth) {
    if (depth > MD_MAX_DEPTH) throw new MdLimit("depth");
    const tokens = mdTokens(s, ctx, depth);
    const frames = [{ opener: null, kids: [] }];
    const top = () => frames[frames.length - 1].kids;
    const pushText = (kids, text) => {
      const last = kids[kids.length - 1];
      if (last && last.t === "text") last.s += text;
      else { mdCount(ctx); kids.push({ t: "text", s: text }); }
    };
    // Frames above index f become literal text inside frame f.
    const collapse = (f) => {
      while (frames.length - 1 > f) {
        const g = frames.pop();
        const kids = top();
        pushText(kids, g.opener.ch.repeat(g.opener.n));
        for (const k of g.kids) {
          if (k.t === "text") pushText(kids, k.s);
          else kids.push(k);
        }
      }
    };
    for (const tok of tokens) {
      if (tok.t !== "delim") {
        if (tok.t === "text") pushText(top(), tok.s);
        else top().push(tok);
        continue;
      }
      let f = -1;
      if (tok.close) {
        for (let k = frames.length - 1; k > 0; k--) {
          if (frames[k].opener.ch === tok.ch) { f = k; break; }
        }
      }
      if (f > 0) {
        collapse(f);
        const frame = frames.pop();
        const use = frame.opener.n >= 2 && tok.n >= 2 ? 2 : 1;
        let node = { t: use === 2 ? "strong" : "em", kids: frame.kids };
        let before = frame.opener.n - use;
        let after = tok.n - use;
        mdCount(ctx);
        if (before && after) {
          // ***text***: bold inside italic.
          mdCount(ctx);
          node = { t: "em", kids: [node] };
          before--;
          after--;
        }
        const kids = top();
        if (before) pushText(kids, tok.ch.repeat(before));
        kids.push(node);
        if (after) pushText(kids, tok.ch.repeat(after));
      } else if (tok.open && frames.length <= MD_MAX_DEPTH) {
        frames.push({ opener: tok, kids: [] });
      } else {
        pushText(top(), tok.ch.repeat(tok.n));
      }
    }
    collapse(0);
    return frames[0].kids;
  }

  // One pass over the text: code spans, backslash escapes, links, and * and _ runs marked
  // with whether they can open or close. Each search for a closing mark that fails is
  // remembered, so the pass stays linear in the text's length.
  function mdTokens(s, ctx, depth) {
    const out = [];
    let buf = "";
    const flush = () => {
      if (buf) { out.push({ t: "text", s: buf }); buf = ""; }
    };
    const noTicks = new Set();     // backtick run lengths with no closing run further on
    let bracket = -2;              // the next "]" at or after the current "[" (-1: none)
    let bracketBad = -1;           // a "]" already known not to start a link target
    let i = 0;
    while (i < s.length) {
      const c = s[i];
      if (c === "\\" && i + 1 < s.length && MD_PUNCT_RE.test(s[i + 1])) {
        buf += s[i + 1];
        i += 2;
        continue;
      }
      if (c === "`") {
        let n = 1;
        while (s[i + n] === "`") n++;
        const end = noTicks.has(n) ? -1 : mdTickClose(s, i + n, n);
        if (end < 0) {
          noTicks.add(n);
          buf += s.slice(i, i + n);
          i += n;
          continue;
        }
        let code = s.slice(i + n, end).replace(/\n/g, " ").replace(/\\\|/g, "|");
        if (code.length > 1 && code[0] === " " && code[code.length - 1] === " " && code.trim()) {
          code = code.slice(1, -1);
        }
        flush();
        mdCount(ctx);
        out.push({ t: "code", s: code });
        i = end + n;
        continue;
      }
      if (c === "[" || (c === "!" && s[i + 1] === "[")) {
        const open = c === "[" ? i : i + 1;
        if (bracket !== -1 && bracket <= open) bracket = s.indexOf("]", open + 1);
        const close = bracket;
        if (close > open && close !== bracketBad && s[close + 1] === "(") {
          let j = close + 2;
          while (j < s.length && j - close - 2 <= MD_MAX_TARGET && !/[\s()<>]/.test(s[j])) j++;
          if (s[j] === ")") {
            const source = s.slice(i, j + 1);
            const href = c === "[" ? mdHref(s.slice(close + 2, j)) : null;
            flush();
            mdCount(ctx);
            if (href) out.push({ t: "link", href: href, kids: mdInline(s.slice(open + 1, close), ctx, depth + 1) });
            else out.push({ t: "text", s: source });
            i = j + 1;
            continue;
          }
          bracketBad = close;
        }
        buf += c;
        i++;
        continue;
      }
      if (c === "*" || c === "_") {
        let n = 1;
        while (s[i + n] === c) n++;
        const before = i > 0 ? s[i - 1] : " ";
        const after = i + n < s.length ? s[i + n] : " ";
        const sb = MD_SPACE_RE.test(before);
        const sa = MD_SPACE_RE.test(after);
        let open = !sa;
        let close = !sb;
        if (c === "_") {
          open = open && !MD_WORD_RE.test(before);
          close = close && !MD_WORD_RE.test(after);
        }
        flush();
        out.push({ t: "delim", ch: c, n: n, open: open, close: close });
        i += n;
        continue;
      }
      buf += c;
      i++;
    }
    flush();
    return out;
  }

  // Index of the next run of exactly n backticks at or after `from`, or -1.
  function mdTickClose(s, from, n) {
    const run = "`".repeat(n);
    let at = s.indexOf(run, from);
    while (at >= 0) {
      let end = at;
      while (s[end] === "`") end++;
      if (end - at === n) return at;
      at = s.indexOf(run, end);
    }
    return -1;
  }

  // A link target as an in-app route this file builds, rebuilt from its checked parts, or
  // null. Every other target stays text.
  function mdHref(target) {
    for (const s of SECTIONS) {
      if (s.hash === target) return s.hash;
    }
    let m = /^#\/records\/([^/?#]{1,600})$/.exec(target);
    if (m) {
      let id;
      try { id = decodeURIComponent(m[1]); } catch (err) { return null; }
      const href = recordHref(id);
      return href === target ? href : null;
    }
    m = /^#\/digests\/([^/?#]{1,20})$/.exec(target);
    if (m) {
      const href = digestHref(m[1]);
      return href === target ? href : null;
    }
    return null;
  }

  // DOM for the parsed tree. Markdown heading levels sit below the section's h2: # is h3.
  function mdRender(blocks) {
    return blocks.map((b) => {
      switch (b.t) {
        case "heading": return el("h" + Math.min(6, b.level + 2), "md-h", mdRenderInline(b.kids));
        case "p": return el("p", null, mdRenderInline(b.kids));
        case "hr": return el("hr");
        case "pre": return el("pre", "md-pre", el("code", { text: b.text }));
        case "quote": return el("blockquote", null, mdRender(b.kids));
        case "list": return mdRenderList(b);
        case "table": return mdRenderTable(b);
        default: return null;
      }
    });
  }

  function mdRenderList(list) {
    const node = el(list.ordered ? "ol" : "ul", null, list.items.map((item) =>
      el("li", null, item.kids.map((k, n) => k.t === "list" ? mdRenderList(k)
        : n === 0 ? mdRenderInline(k.kids) : el("p", null, mdRenderInline(k.kids))))));
    if (list.ordered && list.start !== 1 && Number.isSafeInteger(list.start)) node.start = list.start;
    return node;
  }

  function mdRenderTable(t) {
    const cls = (n) => lookup(MD_ALIGN_CLASS, t.align[n], "");
    return el("div", "md-table", el("table", null,
      el("thead", null, el("tr", null, t.head.map((cell, n) =>
        el("th", { cls: cls(n), attrs: { scope: "col" } }, mdRenderInline(cell))))),
      el("tbody", null, t.rows.map((row) =>
        el("tr", null, row.map((cell, n) => el("td", cls(n), mdRenderInline(cell))))))));
  }

  function mdRenderInline(kids) {
    return kids.map((k) => {
      switch (k.t) {
        case "text": return k.s;
        case "code": return el("code", { text: k.s });
        case "strong": return el("strong", null, mdRenderInline(k.kids));
        case "em": return el("em", null, mdRenderInline(k.kids));
        case "link": return link(k.href, mdRenderInline(k.kids));
        default: return null;
      }
    });
  }

  // The digest as formatted DOM, or null when it is past the reader's limits.
  function markdownView(text) {
    try {
      return el("div", "md", mdRender(mdParse(text)));
    } catch (err) {
      if (!(err instanceof MdLimit)) console.error(err);
      return null;
    }
  }

  // Saves text the page already holds as a file. The name is built from checked values.
  function saveText(text, name, type) {
    const url = URL.createObjectURL(new Blob([text], { type: type }));
    const a = el("a", { attrs: { href: url, download: name } });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), SAVE_REVOKE_MS);
  }

  // ---- screen: digests ------------------------------------------------------------------

  function viewDigests(route, main) {
    setTitle("Digests");
    const asked = route.parts[1];
    const day = asked && DAY_RE.test(asked) ? asked : null;
    const list = section("Days", { flush: true });
    const content = el("div");
    main.append(pageHead("Daily digests"),
      intro("One summary per day of what the sensor saw, written by the pipeline's digest step."),
      el("div", "split", list.node, content));
    if (asked && !day) {
      content.append(empty("That is not a day (expected YYYY-MM-DD)."));
    }
    let days = [];
    let shownDay = null;

    return {
      refresh: async (kind) => {
        const quiet = kind !== "initial";
        const ok = await fill(list.body, () => apiGet(API.digests, { per: 200 }), (data) => {
          days = arr(obj(data).items).filter((d) => typeof d === "string" && DAY_RE.test(d));
          return days.length ? dayList(days, day || days[0]) : empty("No digests yet.");
        }, quiet);
        if (!ok || (asked && !day)) return ok;
        const chosen = day || days[0];
        if (!chosen) {
          const s = section("Digest");
          s.body.append(empty("No daily digest has been written yet. The digest step writes one per day."));
          content.replaceChildren(s.node);
          return true;
        }
        // Today's digest can change, but reloading it in the background would reset the
        // reader's scroll position; the Refresh control reloads it.
        if (kind === "poll" && shownDay === chosen) return true;
        shownDay = chosen;
        return fill(content, () => apiGet(API.digest(chosen)), (data) => drawDigest(obj(data), chosen), quiet);
      },
    };
  }

  function dayList(days, current) {
    return el("ul", "pick-list", days.map((d) => {
      const a = link(digestHref(d), d);
      if (d === current) a.setAttribute("aria-current", "true");
      return el("li", null, a);
    }));
  }

  // The day's digest formatted, with its Markdown one click away. The download is the text
  // the page already holds, offered only when the server sent the whole file; its name is
  // built from the checked day.
  function drawDigest(data, day) {
    const text = str(data.text);
    const cut = data.truncated === true;
    const formatted = markdownView(text);
    const body = el("div");
    let raw = formatted === null;
    const rawButton = formatted === null ? null : button("Raw Markdown", () => {
      raw = !raw;
      show();
    }, "btn-small");
    const show = () => {
      setKids(body, raw ? textBlock(text, "tall") : formatted);
      if (rawButton) rawButton.setAttribute("aria-pressed", raw ? "true" : "false");
    };
    const save = !cut && DAY_RE.test(day) ? button("Download Markdown",
      () => saveText(text, "digest-" + day + ".md", "text/markdown;charset=utf-8"), "btn-small") : null;
    const s = section("Digest for " + day, {
      extra: [
        cut ? el("span", { cls: "muted", text: "Cut at 200,000 characters; the full file is on the host" }) : null,
        rawButton, save,
      ],
    });
    if (formatted === null) {
      s.body.append(el("p", { cls: "muted",
        text: "Shown as plain text: this digest is past the console's limits for formatting." }));
    }
    show();
    s.body.append(body);
    return s.node;
  }

  // ---- screen: decoy --------------------------------------------------------------------

  function viewDecoy(route, main) {
    setTitle("Decoy");
    const spage = pageParam(route.params, "spage");
    const body = el("div");
    main.append(pageHead("Decoy", knownControl()),
      intro("This screen shows how the fake system is being adjusted to stay convincing to attackers. " +
        "Nothing here needs a decision."), body);
    return {
      refresh: (kind) => fill(body, () => apiGet(API.decoy, { page: spage, per: PER_PAGE }),
        (data) => drawDecoy(obj(data), (p) => hashFor("/decoy", { spage: p })), kind !== "initial"),
    };
  }

  // A heading, one sentence on what the part is and why it matters, then its content.
  function explained(title, why, opts) {
    const s = section(title, opts);
    s.node.insertBefore(el("p", { cls: "section-why", text: why }), s.body);
    return s;
  }

  // The raw value behind a plain description, for anyone who wants the exact data.
  function rawDetails(label, value) {
    return el("details", "raw", el("summary", { text: label }),
      textBlock(JSON.stringify(value, null, 2)));
  }

  function plainList(items) {
    return el("ul", "plain-list", items.map((it) => el("li", null, it)));
  }

  function drawDecoy(d, hrefFor) {
    const out = [];

    const overlay = explained("Current adjustments to the fake system",
      "What the tuner has added on top of the configured scenario: the fake logins, files and names " +
      "attackers find. Keeping these in line with what attackers look for makes the decoy look lived in.");
    if (d.overlay && typeof d.overlay === "object") {
      const o = obj(d.overlay);
      const lines = overlayLines(o);
      append(overlay.body, [lines.length ? plainList(lines)
        : empty("No adjustments: the fake system is exactly the configured scenario. The tuner adds some " +
          "when triage records show attackers trying logins, files or extensions the decoy does not have."),
      rawDetails("Show the raw adjustments file", o)]);
    } else if (d.overlay_error) {
      overlay.body.append(notice("bad", "The adjustments file cannot be read (" + str(d.overlay_error) + "). " +
        "Restore an earlier one with python -m agents tune --rollback N (the undo points are listed below)."));
    } else {
      overlay.body.append(empty("No adjustments yet: the fake system is exactly the configured scenario. " +
        "The tuner writes adjustments the first time triage records give it a reason to change something."));
    }
    out.push(overlay.node);

    const runs = explained("What the tuner changed and when",
      "Each time the tuner changed the fake system, with the reason for each change and any change its " +
      "safety checks refused. It only changes things inside fixed limits, and every change can be undone.",
      { flush: true });
    const runItems = arr(d.tuner_runs).map(obj);
    append(runs.body, [runItems.length ? tunerRunTable(runItems)
      : empty("The tuner has not changed anything yet. It runs with each pipeline pass (hourly by default) " +
        "and makes a change only when triage records show a reason, such as an account attackers keep " +
        "trying. It works without a model; a configured model only reorders its suggestions.")]);
    const snaps = arr(d.history).map(obj);
    if (snaps.length) {
      runs.body.append(el("div", "pad", el("details", "raw",
        el("summary", { text: "Undo points (" + num(snaps.length) + ")" }),
        el("p", { cls: "muted" }, "Restore the fake system as it was before an undo point with ",
          el("code", { text: "python -m agents tune --rollback N" }), "."),
        table([{ label: "N", num: true }, { label: "When" }, { label: "What happened" }],
          snaps.map((s) => ({ cells: [num(s.n), timeNode(s.timestamp), snapshotText(s)] })),
          { short: true }))));
    }
    out.push(runs.node);

    const sources = explained("What returning attackers are shown",
      "Sources a playbook singled out, and what the decoy keeps the same for them on every visit, so a " +
      "returning attacker sees a consistent system (and the same planted secret).", { flush: true });
    const ss = obj(d.source_state);
    const items = arr(ss.items).map(obj);
    append(sources.body, [items.length
      ? table([{ label: "Source" }, { label: "Last seen" }, { label: "Kept for them" }, { label: "Why" }, { label: "Until" }],
        items.map((s) => ({ cells: [el("div", null, el("span", null, sourceLink(s.key), geoText(s.geo), knownTag(s)),
          shodanNode(s.shodan, { prefix: true })),
          s.last_seen ? timeNode(s.last_seen) : el("span", { cls: "faint", text: "no stored record" }),
          treatment(s), s.reasons && arr(s.reasons).length ? "playbooks: " + arr(s.reasons).map(str).join(", ")
            : el("span", { cls: "faint", text: "-" }),
          timeNode(s.expires_at)] })))
      : empty("No attacker has been singled out yet. A source appears here when a playbook's local step " +
        "(slow it down, deepen or shorten replies, plant a token, tag it, log more) matches its activity."),
    pager(ss, hrefFor)]);
    out.push(sources.node);
    return out;
  }

  function overlayLines(o) {
    const lines = [];
    if (o.hostname) lines.push(["The fake system's host name is ", mono(o.hostname), "."]);
    const accounts = obj(o.accounts);
    for (const service of Object.keys(accounts)) {
      for (const acct of arr(accounts[service]).map(obj)) {
        lines.push(["A fake ", mono(service), " login: user ", mono(acct.username), ", password ",
          mono(acct.password), " (bait, fake by design)."]);
      }
    }
    for (const lure of arr(o.lures)) lines.push(["A bait file at ", mono(lure), "."]);
    for (const ext of arr(o.sip_extensions).map(obj)) lines.push(["A SIP phone extension ", mono(ext.extension), "."]);
    const policies = obj(o.policies);
    for (const service of Object.keys(policies)) {
      const p = obj(policies[service]);
      lines.push(["On ", mono(service), ", a login is let in after " + num(p.after_n_min) + " to " +
        num(p.after_n_max) + " tries, as a weak real system would."]);
    }
    return lines;
  }

  // One tuner change in words.
  function changeText(c) {
    const who = (u) => "“" + str(u) + "”";
    switch (c.kind) {
      case "add_account": return "Added a fake " + str(c.service) + " login " + who(c.username) + ".";
      case "remove_account": return "Removed the fake " + str(c.service) + " login " + who(c.username) + " it had added.";
      case "set_hostname": return "Changed the host name to " + str(c.value) + ".";
      case "add_lure": return "Added a bait file at " + str(c.value) + ".";
      case "add_sip_extension": return "Added the SIP extension " + str(c.username) + ".";
      case "set_after_n": return "On " + str(c.service) + ", let a login in after " + str(c.after_n_min) + " to " +
        str(c.after_n_max) + " tries.";
      default: return "A change of a kind this console does not know.";
    }
  }

  // An undo point: a tuner run (its changes as the tuner summarised them, "add_account
  // ftp:backup") or a rollback ("rollback to before 3").
  function snapshotText(s) {
    const action = str(s.action);
    const back = /^rollback to before (\d+)$/.exec(action);
    if (back) return "Rolled back to how it was before undo point " + back[1] + ".";
    const changes = arr(s.changes).map((c) => {
      const m = /^([a-z_]+) (.*)$/.exec(str(c));
      if (!m) return str(c);
      const [svc, user] = m[2].includes(":") ? m[2].split(/:(.*)/s) : ["", m[2]];
      if (m[1] === "add_account" || m[1] === "remove_account") {
        return changeText({ kind: m[1], service: svc, username: user });
      }
      if (m[1] === "set_after_n") {
        const [service, range] = m[2].split(" ");
        const [lo, hi] = str(range).split("-");
        return changeText({ kind: m[1], service: service, after_n_min: lo, after_n_max: hi });
      }
      return changeText({ kind: m[1], value: m[2], username: m[2] });
    });
    return changes.length ? changes.join(" ") : action === "tune" ? "A tuner change." : action;
  }

  // "FenceError: max accounts reached" -> the reason, said as a refusal by the safety checks.
  function rejectionText(text) {
    const value = str(text);
    const i = value.indexOf(": ");
    const reason = i > 0 ? value.slice(i + 2) : value;
    return "Refused by the safety checks: " + (reason || "no reason given") + ".";
  }

  function tunerRunTable(runs) {
    const tbody = el("tbody");
    for (const run of runs) {
      const changes = arr(run.changes).map(obj);
      const rejected = arr(run.rejected).map(str);
      const toggle = el("button", { cls: "row-toggle", text: "+",
        attrs: { type: "button", "aria-expanded": "false", "aria-label": "Show what changed" } });
      const cell = el("td", { attrs: { colspan: "5" } });
      const detail = el("tr", "row-detail", cell);
      detail.hidden = true;
      let built = false;
      const flip = () => {
        const open = detail.hidden;
        if (open && !built) {
          cell.append(el("div", "stack pad",
            changes.length ? el("div", null, el("div", { cls: "label", text: "Changes" }),
              plainList(changes.map((c) => [changeText(c), c.reason ? el("span", { cls: "muted", text: " Why: " + str(c.reason) + "." }) : null])))
              : el("p", { cls: "muted", text: "Nothing was changed in this run." }),
            rejected.length ? el("div", null, el("div", { cls: "label", text: "Refused" }),
              plainList(rejected.map(rejectionText))) : null,
            rawDetails("Show the raw run record", run)));
          built = true;
        }
        detail.hidden = !open;
        toggle.textContent = open ? "-" : "+";
        toggle.setAttribute("aria-expanded", open ? "true" : "false");
        toggle.setAttribute("aria-label", open ? "Hide what changed" : "Show what changed");
      };
      toggle.addEventListener("click", flip);
      const row = el("tr", "nav-row",
        el("td", null, toggle),
        el("td", null, timeNode(run.timestamp)),
        el("td", "num", num(changes.length)),
        el("td", "num", num(rejected.length)),
        el("td", null, run.snapshot !== null && run.snapshot !== undefined
          ? "undo point " + str(run.snapshot) : el("span", { cls: "faint", text: "-" })));
      row.addEventListener("click", (ev) => {
        if (ev.target.closest("a, button") || String(window.getSelection())) return;
        flip();
      });
      tbody.append(row, detail);
    }
    const head = el("tr", null, ["", "When", "Changes", "Refused", "Undo with"].map((c, i) =>
      el("th", { cls: i === 2 || i === 3 ? "num" : "", attrs: { scope: "col" }, text: c })));
    head.firstChild.append(el("span", { cls: "visually-hidden", text: "Details" }));
    return el("div", "table-wrap", el("table", { attrs: { "aria-label": "Tuner runs, newest first" } },
      el("thead", null, head), tbody));
  }

  // What a returning source is shown, in words.
  function treatment(s) {
    const parts = [];
    if (s.plant_token === true) parts.push("its own planted secret, the same one each visit" + untilText(s.token_until));
    if (typeof s.tarpit_ms === "number" && s.tarpit_ms > 0) parts.push("replies slowed by " + num(s.tarpit_ms) + " ms" + untilText(s.tarpit_until));
    if (s.budget_mode === "deep") parts.push("longer, model-written replies" + untilText(s.mode_until));
    if (s.budget_mode === "shallow") parts.push("short canned replies, no model" + untilText(s.mode_until));
    if (s.capture_more === true) parts.push("fuller logging of what it sends" + untilText(s.capture_until));
    const tagList = arr(s.tags).map(str);
    if (tagList.length) parts.push("labelled " + tagList.join(", "));
    return parts.length ? plainList(parts) : el("span", { cls: "faint", text: "nothing special" });
  }

  function untilText(value) {
    const d = parseTime(value);
    return d ? " (until " + absUtc(d) + ")" : "";
  }

  // ---- screen: playbooks ----------------------------------------------------------------

  function viewPlaybooks(route, main) {
    setTitle("Playbooks");
    const cpage = pageParam(route.params, "cpage");
    const tpage = pageParam(route.params, "tpage");
    const here = (extra) => hashFor("/playbooks", Object.assign(
      { cpage: cpage > 1 ? cpage : "", tpage: tpage > 1 ? tpage : "" }, extra));
    const pbBody = el("div");
    const detections = section("Detections");
    const tokens = section("Honeytokens", { flush: true });
    main.append(pageHead("Playbooks", knownControl()),
      intro("The rules that decide what happens when a record matches, with today's runs, and the " +
        "detection drafts and honeytokens they use."), pbBody, detections.node, tokens.node);

    return {
      refresh: async (kind) => {
        const quiet = kind !== "initial";
        const jobs = [fill(pbBody, () => apiGet(API.playbooks, { page: cpage, per: PER_PAGE }),
          (data) => drawPlaybooks(obj(data), (p) => here({ cpage: p })), quiet)];
        // Detections (an open file) and honeytokens (a revealed value) keep their state
        // through background polls.
        if (kind !== "poll") {
          jobs.push(fill(detections.body, () => apiGet(API.detections), (data) => drawDetections(obj(data)), quiet));
          jobs.push(fill(tokens.body, () => apiGet(API.honeytokens, { page: tpage, per: PER_PAGE }),
            (data) => drawHoneytokens(obj(data), tokens.head, (p) => here({ tpage: p })), quiet));
        }
        const results = await Promise.all(jobs);
        return results.every(Boolean);
      },
    };
  }

  function drawPlaybooks(d, hrefFor) {
    const out = [];
    const engine = obj(d.engine);
    const counts = obj(engine.counts);
    const errors = arr(d.errors).map(str);
    if (errors.length) {
      out.push(notice("bad", el("div", { text: plural(errors.length, "playbook file failed", "playbook files failed") + " validation and will not run." }),
        el("div", "stack", errors.map((e) => textBlock(e)))));
    }

    const books = arr(d.playbooks).map(obj);
    const list = section("Playbooks (" + num(books.length) + ")");
    list.body.append(books.length ? el("div", "cards", books.map((pb) => playbookCard(pb, counts)))
      : empty("No playbooks are installed."));
    out.push(list.node);

    const eng = section("Engine today" + (engine.day ? ", " + str(engine.day) : ""));
    const sent = obj(engine.notify_sent);
    const cooldowns = obj(engine.cooldowns);
    const cdItems = arr(cooldowns.items).map(obj);
    eng.body.append(el("div", "grid-2",
      el("div", null, el("div", { cls: "label", text: "Notifications sent" }),
        Object.keys(sent).length
          ? table([{ label: "Connector" }, { label: "Sent", num: true }],
            Object.keys(sent).map((k) => ({ cells: [mono(k), num(sent[k])] })), { short: true })
          : empty("None today.")),
      el("div", null, el("div", { cls: "label", text: "Active cooldowns" }),
        cdItems.length
          ? table([{ label: "Playbook" }, { label: "Source" }, { label: "Last run" }],
            cdItems.map((c) => {
              const key = str(c.key);
              const cut = key.indexOf("|");
              return { cells: [mono(cut >= 0 ? key.slice(0, cut) : key), mono(cut >= 0 ? key.slice(cut + 1) : ""), timeNode(c.at)] };
            }), { short: true })
          : empty("No cooldowns."),
        pager(cooldowns, hrefFor))));
    out.push(eng.node);
    return out;
  }

  function playbookCard(pb, counts) {
    const enabled = pb.enabled === true;
    const name = str(pb.name);
    const runs = Object.prototype.hasOwnProperty.call(counts, name) ? counts[name] : pb.runs_today;
    const steps = arr(pb.steps).map(obj);
    const when = obj(pb.when);
    const stepNodes = [];
    steps.forEach((s, i) => {
      if (i) stepNodes.push(el("span", { cls: "step-arrow", text: ">", attrs: { "aria-hidden": "true" } }));
      stepNodes.push(el("span", "step", mono(s.action), tierBadge(s.tier)));
    });
    return el("article", enabled ? "section pb-card enabled" : "section pb-card",
      el("div", "section-head",
        el("h3", { cls: "mono", text: name }),
        enabled ? badge("enabled", "st-ok") : badge("disabled", "st-neutral"),
        pb.priority === true ? el("span", { cls: "tag", text: "priority" }) : null),
      el("div", "section-body stack",
        pb.description ? el("p", { cls: "prose", text: str(pb.description) }) : null,
        kv([
          ["Runs today", num(runs) + (typeof pb.max_runs_per_day === "number" ? " of " + num(pb.max_runs_per_day) : "")],
          ["Cooldown", typeof pb.cooldown_minutes === "number" ? num(pb.cooldown_minutes) + " min" : "-"],
          ["Steps", steps.length ? el("span", "steps", stepNodes) : "none"],
          ["When", Object.keys(when).length
            ? tags(Object.keys(when).map((k) => k + ": " + fmtValue(when[k]))) : "any record"],
        ])));
  }

  function drawDetections(d) {
    const viewer = el("div", null, empty("Choose a file to read it."));
    let current = null;
    const groups = [["pending", "Pending review"], ["approved", "Approved"]].map(([kind, title]) => {
      const names = arr(d[kind]).filter((n) => typeof n === "string" && DETECTION_RE.test(n));
      return el("div", "pick-group", el("div", { cls: "label", text: title + " (" + num(names.length) + ")" }),
        names.length ? el("ul", "pick-list", names.map((name) => {
          const b = el("button", { attrs: { type: "button" }, text: name });
          b.addEventListener("click", () => {
            if (current) current.removeAttribute("aria-current");
            current = b;
            b.setAttribute("aria-current", "true");
            fill(viewer, () => apiGet(API.detection(kind, name)), (f) => {
              const file = obj(f);
              return el("div", "stack",
                el("div", "hit-line", el("strong", { cls: "mono", text: name }),
                  el("span", { cls: "muted", text: kind }),
                  file.truncated === true ? el("span", { cls: "muted", text: "(cut at 200,000 characters)" }) : null),
                textBlock(file.text, "tall"));
            }, false);
          });
          return el("li", null, b);
        })) : el("div", { cls: "state", text: "None." }));
    });
    return el("div", "split", el("div", null, groups), viewer);
  }

  function drawHoneytokens(d, head, hrefFor) {
    const tokens = obj(d.tokens);
    const items = arr(tokens.items).map(obj);
    const old = head.querySelector(".scenario");
    if (old) old.remove();
    if (d.scenario) head.append(el("span", { cls: "muted scenario", text: "scenario " + str(d.scenario) }));
    if (!items.length) return empty("No honeytokens are registered.");
    return [table([
      { label: "Name" }, { label: "Kind" }, { label: "Planted in" }, { label: "For source" },
      { label: "Legacy" }, { label: "Hits", num: true }, { label: "Value" },
    ], items.map((t) => ({
      cells: [mono(t.name), str(t.kind), tags(t.planted_in), t.planted_for ? mono(t.planted_for) : "-",
        yesNo(t.legacy), num(t.hits), secretCell(t)],
    }))), pager(tokens, hrefFor)];
  }

  // Masked value with a Reveal control. One token is revealed at a time, only after an
  // explicit click, and it is masked again after a minute or on navigation.
  function secretCell(t) {
    const name = str(t.name);
    const masked = str(t.value);
    const value = el("span", { cls: "secret", text: masked });
    if (!TOKEN_NAME_RE.test(name)) return value;
    const toggle = button("Reveal", () => {
      if (state.revealed && state.revealed.value === value) {
        hideRevealed();
      } else {
        reveal();
      }
    }, "btn-small");
    const cell = el("span", "hit-line", value, toggle);

    async function reveal() {
      hideRevealed();
      toggle.disabled = true;
      try {
        const res = obj(await apiGet(API.honeytokens, { reveal: name }));
        value.textContent = str(res.value);
        value.classList.add("revealed");
        toggle.textContent = "Hide";
        const timer = setTimeout(hideRevealed, REVEAL_MS);
        state.revealed = {
          value: value,
          hide: () => {
            clearTimeout(timer);
            value.textContent = masked;
            value.classList.remove("revealed");
            toggle.textContent = "Reveal";
          },
        };
      } catch (err) {
        if (err.status !== 401) value.textContent = masked + " (reveal failed: " + err.message + ")";
      } finally {
        toggle.disabled = false;
      }
    }
    return cell;
  }

  function hideRevealed() {
    if (!state.revealed) return;
    const r = state.revealed;
    state.revealed = null;
    r.hide();
  }

  // ---- screen: map ----------------------------------------------------------------------

  // The preview, investigation view and shared display use the same map data and marks.
  const MAP_POLL_MS = 5000;
  const MAP_FLYING = 60;
  const MAP_FEED = 80;
  const MAP_KEEP = 400;
  const MAP_REPLAY = 6;
  const REGION_NAMES = typeof Intl.DisplayNames === "function" ? new Intl.DisplayNames(undefined, { type: "region" }) : null;
  const MAP_TOP = 84;
  const MAP_BOTTOM = -58;
  const MAP_WINDOWS = [["5m", "5 min"], ["15m", "15 min"], ["1h", "1 hour"], ["1d", "Day"], ["7d", "Week"],
    ["30d", "Month"]];
  const MAP_WINDOW_TEXT = { "5m": "5 minutes", "15m": "15 minutes", "1h": "hour", "1d": "day", "7d": "week",
    "30d": "month" };
  const MAP_WINDOW_MS = { "5m": 300000, "15m": 900000, "1h": 3600000, "1d": 86400000, "7d": 604800000,
    "30d": 2592000000 };
  const MAP_AGE_MINUTES = { "5m": [1, 3], "15m": [2, 5], "1h": [10, 30], "1d": [60, 360], "7d": [1440, 4320],
    "30d": [4320, 14400] };
  // The rate tile of the investigation view: its label and the length it divides the window by.
  const MAP_RATE = { "5m": ["Per minute", 60000], "15m": ["Per minute", 60000], "1h": ["Per minute", 60000],
    "1d": ["Per hour", 3600000], "7d": ["Per day", 86400000], "30d": ["Per day", 86400000] };
  const MAP_JUDGEMENT_VAR = { BENIGN: "--benign", SUSPICIOUS: "--suspicious", MALICIOUS: "--malicious" };
  // Motion: a new event makes one distinct trip, and every event in the window then loops from
  // its source to the sensor until it leaves the window. Each source and service has a path;
  // its volume is the number of dots on it (MAP_PATH_DOTS), evenly spaced. Paths and dots take
  // the source's judgement colour; age, as a share of the window, sets speed, brightness and
  // trail.
  const MAP_FLIGHT_MS = 1800;             // a new arrival's first trip
  const MAP_LOOP_FAST_MS = 2600;          // one loop for an event that just arrived
  const MAP_LOOP_SLOW_MS = 9000;          // one loop for an event at the window's edge
  const MAP_LOOP_EASE = 0.6;              // speed curve: trip = fast + (slow - fast) * age^ease
  const MAP_LOOP_FLOOR = 0.38;            // brightness at the window's edge
  const MAP_LOOP_TRAIL = [0.135, 0.04];   // trail length as a share of the trip, newest to oldest
  const MAP_LOOP_FADE = 0.08;             // share of a trip spent fading in and fading out
  const MAP_DOT_RADIUS = [1.2, 1.9, 2.6];   // moving dot radius: Overview, Map, display mode
  const MAP_MARKER_RADIUS = [1.6, 2, 3.2];   // source marker radius, one size: Overview, Map, display mode
  const MAP_PATH_DOTS = 5;                // most dots on one path: 1 up to 3 events, then one more per doubling
  const MAP_FLYING_PREVIEW = 16;          // dots in flight on the Overview map (MAP_FLYING elsewhere)
  const MAP_EVENTS = 300;                 // events kept for looping, as many as one answer holds

  // Land outline: Natural Earth, public domain. 110m land, simplified, Antarctica left out;
  // each string is one ring of longitude,latitude pairs in tenths of a degree.
  const LAND = [
    "1070,770,1072,765,1082,767,1111,767,1133,762,1141,758,1139,753,1094,742,1121,738,1130,740,1135,733,1140,736,1156,738,1188,736,1190,731,1232,730,1233,737,1270,736,1286,730,1291,724,1285,720,1297,712,1313,708,1323,718,1339,714,1356,717,1375,713,1382,716,1399,715,1391,724,1405,728,1495,722,1504,716,1530,708,1570,710,1590,709,1598,705,1597,697,1609,694,1623,696,1659,695,1678,696,1696,687,1708,690,1700,697,1705,701,1736,698,1757,699,1786,694,1800,690,1800,650,1787,645,1774,646,1783,641,1789,633,1794,630,1795,626,1792,623,1774,625,1737,617,1707,603,1703,599,1689,606,1663,598,1658,602,1649,597,1635,599,1632,592,1620,582,1621,578,1632,576,1631,562,1621,561,1617,553,1621,549,1604,543,1600,532,1585,530,1582,519,1568,510,1564,517,1554,554,1559,568,1568,574,1568,578,1584,581,1619,603,1637,611,1645,626,1633,625,1627,616,1601,605,1593,618,1567,614,1542,598,1550,591,1513,588,1513,595,1498,597,1485,592,1455,593,1422,590,1351,547,1367,546,1372,540,1382,538,1388,543,1399,542,1413,531,1414,522,1406,512,1405,500,1401,484,1386,470,1382,463,1349,434,1335,428,1329,428,1323,433,1309,426,1308,422,1304,423,1300,419,1297,416,1297,409,1286,402,1275,398,1274,392,1283,386,1292,374,1295,368,1295,356,1291,351,1282,349,1274,345,1265,344,1264,349,1266,357,1261,367,1269,369,1262,377,1257,379,1253,377,1252,379,1247,381,1252,387,1253,396,1243,399,1229,396,1221,392,1211,389,1216,394,1214,398,1222,404,1216,409,1196,399,1190,393,1180,392,1175,387,1181,381,1189,379,1189,374,1197,372,1208,379,1217,375,1224,375,1225,369,1211,367,1206,361,1197,356,1192,349,1202,344,1206,334,1219,317,1219,309,1213,307,1215,301,1221,298,1217,282,1211,281,1187,245,1159,228,1148,227,1142,222,1138,225,1132,221,1118,216,1108,214,1104,203,1099,203,1096,210,1099,214,1085,217,1067,207,1059,198,1057,191,1074,167,1083,161,1089,153,1093,134,1092,117,1072,104,1052,86,1048,92,1051,99,1043,105,1035,106,1026,122,1017,126,1008,126,1010,134,1001,134,1000,123,992,100,992,92,999,92,1005,74,1010,69,1016,67,1030,55,1034,49,1035,28,1039,25,1042,13,1035,12,1014,28,1013,33,1007,39,1006,48,1002,53,1003,60,1001,65,997,68,995,73,985,84,983,78,982,84,986,99,985,107,988,114,984,120,985,131,981,136,976,161,972,169,954,157,942,160,945,173,943,182,935,194,937,197,931,199,924,207,918,222,914,228,905,228,906,224,903,218,898,220,897,219,890,221,889,217,870,215,870,207,865,202,851,195,839,183,822,170,822,166,803,159,800,151,803,130,799,121,799,104,793,103,789,95,792,92,783,89,779,83,775,80,766,89,757,113,749,127,744,146,735,160,728,192,726,214,712,208,705,209,692,221,696,225,693,228,682,237,674,239,671,247,664,254,615,251,574,257,570,270,565,271,547,265,535,268,525,276,515,279,501,301,496,300,489,303,486,299,480,300,488,277,502,267,501,259,508,248,507,255,510,260,513,261,516,258,514,246,516,242,518,243,518,240,526,242,540,241,564,264,565,263,563,257,564,249,568,242,574,239,587,236,595,227,598,225,598,223,585,204,580,205,578,202,577,189,572,189,566,186,563,179,557,179,553,176,553,172,548,170,542,170,524,164,522,156,496,147,487,140,479,140,474,136,456,133,450,127,435,126,432,132,433,138,426,152,428,153,426,168,412,187,409,195,402,202,398,203,391,213,391,226,385,237,375,243,369,256,351,281,346,281,349,295,342,278,339,276,331,284,324,299,323,298,327,287,341,261,357,239,355,238,355,231,369,220,372,210,370,208,371,198,375,186,384,180,393,159,412,145,433,124,433,120,427,117,435,113,441,104,446,104,466,108,484,114,493,114,511,120,510,106,495,68,477,42,466,29,431,3,416,-17,409,-21,406,-25,403,-26,396,-43,392,-47,387,-59,388,-65,394,-68,392,-85,399,-101,403,-103,405,-108,406,-142,408,-147,401,-161,395,-167,374,-176,348,-198,347,-205,352,-213,354,-221,356,-221,354,-235,356,-237,355,-241,326,-257,327,-261,329,-262,325,-283,322,-288,313,-294,301,-311,282,-328,275,-332,259,-337,258,-339,252,-338,247,-340,236,-338,226,-339,196,-348,192,-345,189,-344,184,-340,184,-341,182,-339,183,-333,179,-326,182,-324,182,-317,163,-286,156,-278,152,-271,144,-239,143,-221,134,-209,126,-190,118,-181,116,-167,118,-158,125,-135,136,-120,137,-107,129,-92,132,-86,127,-69,122,-63,123,-61,119,-50,94,-21,88,-11,95,10,93,12,98,31,94,37,89,39,85,45,85,48,67,42,59,43,50,56,43,63,19,61,-20,47,-29,50,-46,52,-58,50,-75,43,-80,44,-90,48,-114,68,-124,73,-129,78,-132,89,-141,99,-146,102,-148,109,-157,115,-161,115,-166,122,-168,132,-167,136,-171,144,-176,147,-172,149,-165,161,-165,167,-163,172,-161,181,-164,196,-163,201,-171,210,-170,219,-163,227,-163,230,-160,237,-151,245,-148,256,-144,263,-138,266,-131,276,-126,280,-117,281,-96,299,-98,312,-93,326,-87,332,-69,341,-59,358,-52,358,-46,353,-36,354,-22,352,-12,357,-1,359,15,366,48,369,53,367,63,371,84,369,95,374,102,372,102,367,110,371,111,369,106,364,106,359,109,357,108,348,101,343,103,338,109,338,111,333,115,331,127,328,139,327,152,323,157,314,180,308,191,303,201,310,198,318,201,322,209,327,215,328,229,326,232,322,249,319,252,316,265,316,289,309,301,315,310,316,317,314,320,309,322,313,338,310,346,315,350,328,360,346,359,354,361,358,358,363,362,367,356,366,347,368,340,362,325,361,317,366,306,367,304,363,297,361,287,367,276,367,270,377,263,382,268,390,262,395,273,404,288,405,292,412,311,411,323,417,335,420,352,420,383,409,404,410,416,415,417,420,415,426,367,452,374,454,382,462,377,466,391,470,391,473,374,470,368,467,358,466,350,463,350,457,355,454,365,455,363,451,352,449,339,444,333,446,335,450,325,453,336,459,333,461,317,463,317,467,307,466,296,453,296,450,291,448,288,449,286,437,280,433,277,426,281,416,290,413,288,411,276,410,264,402,261,408,249,409,237,407,244,401,239,400,233,400,228,405,226,403,228,397,234,392,230,390,240,382,240,377,231,379,234,374,228,373,232,364,225,364,217,368,211,383,202,393,200,399,194,403,193,407,195,417,189,423,160,435,152,442,154,443,149,447,149,451,143,452,140,448,137,451,137,455,139,456,131,457,123,454,123,446,126,441,135,436,140,428,151,420,159,420,162,417,159,415,175,409,185,402,183,398,177,403,169,404,164,398,172,394,171,389,166,388,161,380,157,379,159,388,161,390,154,400,136,412,129,413,121,417,105,429,102,439,89,444,65,431,46,434,31,431,30,419,21,412,8,410,-3,393,1,387,-5,383,-7,376,-14,374,-21,367,-44,367,-54,359,-59,360,-65,369,-75,371,-79,368,-84,370,-89,369,-88,383,-93,384,-95,387,-94,394,-90,398,-88,408,-90,419,-90,426,-94,430,-80,437,-43,434,-19,434,-14,440,-12,460,-30,476,-45,480,-46,487,-33,489,-16,486,-19,498,-10,493,13,501,16,509,38,516,47,531,61,535,69,535,71,537,79,537,81,535,88,540,85,550,81,555,81,565,85,571,94,572,106,577,105,572,103,569,104,566,109,565,107,561,104,562,97,555,99,546,110,544,109,540,125,545,141,538,176,549,186,547,187,544,197,544,199,549,213,552,211,568,216,574,225,578,233,570,241,570,244,584,241,583,234,586,233,592,259,596,280,595,291,600,281,605,263,604,229,598,223,604,213,607,215,617,211,626,215,632,224,638,254,651,253,655,239,660,222,657,212,650,214,644,178,627,171,613,178,606,188,601,179,590,168,587,164,570,159,561,147,562,141,554,129,554,126,563,110,589,104,595,84,583,70,581,57,586,53,597,50,620,59,626,86,635,105,645,148,678,192,698,214,703,230,702,245,710,264,710,282,712,313,705,300,702,311,696,321,699,338,693,365,691,403,679,411,675,411,668,400,663,384,660,339,668,332,666,348,659,349,644,370,638,371,643,365,648,372,651,396,645,404,648,398,655,421,665,430,664,439,661,445,668,437,674,442,680,435,686,463,683,468,677,456,676,456,670,463,667,479,669,481,675,537,689,545,688,535,682,547,681,554,684,573,685,588,689,599,683,611,689,600,695,606,699,635,695,685,681,692,686,682,691,681,694,669,695,673,699,667,710,685,719,692,728,699,730,726,728,728,722,718,714,725,711,728,704,726,690,737,684,732,677,713,663,724,662,728,665,739,668,742,673,751,678,745,683,749,690,738,691,736,696,744,706,731,714,749,721,747,728,752,729,757,723,753,713,764,712,759,719,776,723,797,723,815,718,806,726,805,736,823,739,868,739,860,745,872,751,883,751,903,756,929,758,932,760,959,761,967,759,989,764,1008,764,1010,769,1020,773,1044,777,1061,774,1047,771",
    "-905,695,-906,685,-892,693,-880,686,-883,679,-874,672,-863,679,-856,688,-855,699,-826,697,-813,692,-812,687,-820,681,-813,676,-814,671,-833,664,-847,663,-858,666,-873,648,-885,641,-899,640,-907,636,-908,630,-919,628,-932,620,-942,609,-946,601,-947,589,-932,588,-923,571,-909,573,-890,569,-873,560,-850,553,-823,551,-824,543,-821,533,-814,522,-799,512,-791,515,-786,526,-791,541,-798,547,-782,551,-771,558,-765,565,-766,572,-773,581,-785,588,-773,599,-778,608,-781,623,-774,626,-747,622,-738,624,-717,615,-714,611,-696,611,-696,602,-693,590,-684,588,-676,582,-662,588,-652,599,-646,603,-614,570,-618,563,-596,552,-580,549,-573,546,-569,538,-562,536,-558,533,-557,521,-571,514,-588,511,-600,502,-617,501,-639,503,-664,502,-672,495,-685,491,-711,468,-703,470,-687,483,-666,491,-651,492,-642,487,-651,481,-645,462,-632,457,-615,459,-605,470,-604,463,-598,459,-610,453,-642,443,-654,435,-661,436,-662,445,-644,453,-671,451,-670,448,-701,437,-707,430,-708,423,-705,418,-701,418,-702,421,-699,419,-700,416,-729,412,-737,409,-722,411,-719,409,-733,406,-740,406,-740,408,-743,405,-740,404,-742,397,-749,389,-750,392,-755,395,-751,388,-751,384,-759,372,-757,379,-762,383,-763,392,-765,387,-763,381,-770,382,-763,379,-763,370,-760,369,-757,356,-764,348,-774,345,-781,339,-786,339,-791,335,-792,332,-803,325,-813,314,-815,307,-813,300,-805,285,-801,269,-801,258,-804,252,-807,251,-812,252,-813,256,-817,259,-829,279,-827,286,-829,291,-837,299,-841,301,-851,296,-864,304,-892,303,-896,302,-892,293,-902,291,-909,291,-916,297,-925,296,-932,298,-938,297,-947,295,-956,287,-966,283,-974,274,-973,262,-971,259,-977,243,-979,224,-972,206,-965,199,-963,193,-959,188,-948,186,-944,181,-920,187,-908,193,-903,210,-885,215,-871,215,-868,213,-868,208,-874,203,-876,196,-874,195,-878,183,-883,185,-881,183,-884,165,-889,159,-881,157,-879,159,-869,158,-860,160,-850,160,-834,153,-831,150,-833,147,-832,143,-835,136,-835,124,-836,123,-838,111,-834,104,-822,92,-822,90,-817,90,-814,88,-799,93,-796,96,-785,94,-774,87,-768,86,-761,93,-757,94,-755,106,-749,111,-743,111,-742,113,-734,112,-718,124,-711,121,-714,115,-719,114,-716,110,-716,104,-721,99,-717,91,-713,91,-710,99,-714,102,-714,110,-702,114,-703,118,-699,122,-696,115,-689,114,-682,109,-682,106,-662,106,-657,102,-649,101,-643,104,-643,106,-619,107,-627,104,-624,99,-616,99,-608,94,-607,86,-602,86,-591,80,-585,73,-585,68,-581,68,-571,60,-559,58,-558,60,-550,60,-540,58,-529,54,-518,46,-517,42,-513,42,-505,19,-500,17,-499,10,-507,2,-504,-1,-486,-2,-486,-12,-478,-6,-449,-16,-444,-21,-446,-27,-434,-24,-415,-29,-400,-29,-385,-37,-372,-48,-365,-51,-356,-51,-352,-55,-347,-73,-351,-90,-370,-110,-384,-130,-387,-131,-390,-138,-389,-157,-393,-179,-396,-183,-398,-196,-408,-209,-409,-219,-418,-224,-420,-230,-431,-230,-446,-234,-454,-238,-465,-241,-476,-249,-485,-259,-486,-266,-485,-272,-489,-287,-496,-292,-507,-310,-523,-322,-527,-332,-538,-344,-549,-350,-557,-348,-562,-349,-571,-344,-578,-345,-584,-339,-585,-344,-572,-353,-574,-360,-567,-364,-568,-369,-577,-382,-592,-387,-612,-389,-623,-388,-621,-394,-623,-402,-621,-407,-627,-410,-638,-412,-647,-408,-651,-411,-650,-421,-643,-424,-638,-420,-635,-426,-644,-429,-652,-435,-656,-450,-665,-450,-673,-456,-676,-463,-666,-470,-656,-472,-660,-481,-672,-487,-678,-499,-687,-503,-691,-507,-688,-518,-682,-523,-695,-523,-708,-529,-710,-538,-714,-539,-726,-535,-749,-523,-753,-516,-750,-510,-755,-504,-756,-487,-752,-477,-741,-469,-756,-466,-747,-458,-744,-441,-732,-445,-727,-424,-734,-421,-737,-434,-743,-432,-737,-399,-732,-393,-736,-372,-732,-371,-714,-324,-717,-309,-714,-301,-715,-289,-709,-276,-701,-214,-702,-198,-704,-183,-714,-178,-715,-174,-734,-164,-760,-146,-764,-138,-763,-135,-798,-72,-812,-61,-809,-57,-814,-47,-811,-40,-803,-34,-798,-27,-800,-22,-804,-27,-810,-22,-808,-20,-809,-11,-806,-9,-800,4,-801,8,-789,14,-790,17,-786,18,-787,23,-784,26,-779,27,-771,38,-775,41,-773,47,-775,56,-773,58,-775,67,-782,75,-784,81,-782,83,-791,90,-796,89,-798,86,-805,81,-800,75,-809,72,-811,78,-812,76,-815,77,-817,81,-828,83,-829,81,-835,84,-837,87,-836,91,-846,96,-850,101,-849,98,-851,96,-857,99,-858,101,-857,108,-859,109,-857,111,-877,129,-876,131,-873,130,-875,133,-878,134,-879,131,-885,132,-906,139,-912,139,-922,145,-934,156,-947,162,-966,157,-1008,172,-1019,179,-1035,183,-1039,187,-1050,193,-1055,199,-1057,204,-1054,205,-1055,208,-1053,211,-1053,214,-1060,228,-1084,252,-1093,256,-1094,258,-1093,264,-1104,272,-1106,279,-1112,279,-1122,290,-1132,308,-1131,312,-1139,316,-1142,315,-1148,318,-1149,314,-1147,302,-1133,288,-1131,284,-1130,284,-1128,278,-1116,267,-1107,248,-1107,243,-1102,243,-1094,234,-1100,228,-1103,234,-1122,247,-1123,260,-1135,268,-1136,266,-1145,271,-1151,277,-1146,277,-1142,281,-1142,286,-1149,293,-1155,296,-1167,316,-1173,330,-1179,336,-1184,337,-1185,340,-1206,346,-1207,352,-1217,362,-1225,376,-1225,378,-1237,390,-1239,398,-1244,403,-1242,411,-1242,420,-1245,428,-1241,437,-1239,455,-1241,469,-1247,482,-1246,484,-1231,480,-1226,471,-1223,474,-1228,490,-1256,504,-1274,508,-1280,517,-1279,523,-1291,528,-1293,536,-1305,543,-1305,548,-1320,555,-1322,564,-1335,572,-1341,581,-1366,582,-1378,585,-1399,595,-1426,601,-1440,600,-1471,609,-1482,607,-1480,600,-1517,592,-1519,597,-1514,607,-1503,610,-1506,613,-1519,607,-1526,601,-1540,594,-1533,589,-1542,581,-1563,574,-1566,570,-1581,565,-1584,560,-1596,556,-1603,556,-1631,547,-1648,544,-1649,546,-1618,559,-1606,560,-1601,564,-1577,576,-1576,583,-1570,589,-1582,586,-1585,588,-1591,584,-1597,589,-1600,586,-1604,591,-1614,587,-1620,587,-1621,593,-1619,596,-1625,600,-1638,598,-1653,605,-1654,611,-1661,615,-1646,631,-1631,631,-1623,635,-1615,635,-1608,638,-1610,642,-1615,644,-1608,648,-1625,646,-1628,643,-1635,646,-1650,644,-1664,647,-1668,651,-1681,657,-1645,666,-1637,666,-1638,661,-1617,661,-1625,667,-1637,671,-1654,680,-1668,684,-1662,689,-1644,689,-1632,694,-1629,699,-1619,703,-1590,709,-1581,708,-1566,714,-1551,711,-1543,707,-1539,709,-1522,708,-1523,706,-1507,704,-1497,705,-1449,700,-1436,702,-1365,689,-1344,696,-1329,695,-1298,702,-1291,698,-1284,700,-1281,705,-1274,704,-1258,695,-1244,702,-1243,694,-1231,696,-1227,699,-1215,698,-1176,690,-1152,689,-1139,684,-1153,679,-1135,677,-1099,680,-1089,674,-1078,679,-1088,683,-1082,687,-1062,688,-1043,680,-1032,681,-1015,676,-984,678,-986,684,-977,686,-961,682,-961,673,-955,681,-947,681,-942,691,-965,701,-964,712,-952,719,-939,718,-929,713,-915,702,-924,697",
    "1436,-138,1439,-145,1446,-142,1454,-150,1453,-154,1455,-163,1456,-168,1459,-169,1462,-178,1461,-183,1464,-190,1488,-204,1487,-206,1493,-213,1497,-223,1501,-221,1505,-226,1507,-224,1509,-235,1529,-253,1531,-261,1531,-273,1536,-281,1529,-316,1525,-326,1517,-330,1503,-357,1500,-374,1494,-378,1483,-378,1474,-382,1463,-390,1449,-384,1450,-379,1445,-381,1436,-388,1406,-380,1400,-374,1396,-361,1391,-357,1381,-356,1384,-351,1382,-344,1377,-351,1368,-353,1374,-347,1375,-341,1379,-336,1378,-329,1370,-338,1364,-341,1360,-349,1352,-345,1352,-339,1341,-328,1343,-326,1313,-315,1295,-316,1271,-323,1261,-322,1242,-330,1237,-339,1222,-340,1213,-338,1199,-340,1193,-345,1190,-345,1180,-351,1166,-350,1150,-342,1150,-336,1157,-333,1158,-322,1150,-300,1150,-295,1146,-285,1142,-281,1140,-273,1133,-261,1138,-265,1134,-256,1142,-263,1142,-258,1134,-244,1138,-231,1137,-225,1141,-218,1142,-225,1146,-218,1167,-207,1174,-207,1193,-200,1209,-197,1222,-182,1223,-173,1230,-164,1234,-173,1239,-171,1235,-166,1238,-161,1243,-163,1244,-156,1252,-147,1257,-145,1257,-142,1261,-143,1261,-141,1271,-138,1284,-149,1296,-150,1294,-144,1299,-136,1303,-134,1302,-131,1306,-125,1312,-122,1317,-123,1326,-121,1326,-116,1318,-113,1324,-111,1336,-118,1344,-120,1347,-119,1353,-122,1365,-119,1370,-124,1363,-133,1360,-133,1361,-137,1354,-147,1355,-150,1383,-168,1391,-171,1393,-174,1402,-177,1409,-174,1417,-150,1415,-137,1418,-127,1417,-124,1421,-110,1425,-107,1428,-112,1429,-118,1431,-119,1432,-123,1435,-128,1436,-134",
    "-271,835,-208,827,-227,823,-319,822,-314,820,-279,821,-248,818,-229,821,-221,817,-232,812,-158,819,-128,817,-122,813,-168,804,-200,802,-177,801,-197,788,-197,776,-185,770,-200,769,-217,766,-198,761,-196,752,-207,752,-194,743,-216,742,-204,738,-208,735,-236,733,-223,726,-223,722,-243,726,-248,723,-234,721,-221,715,-218,707,-235,705,-255,714,-252,708,-264,702,-223,701,-277,685,-318,681,-328,677,-342,667,-364,660,-398,655,-407,648,-407,641,-412,635,-428,627,-424,619,-434,601,-448,600,-463,609,-483,609,-492,614,-499,624,-516,636,-521,643,-523,652,-537,661,-533,668,-540,672,-530,684,-515,687,-511,691,-509,699,-535,693,-547,696,-548,703,-544,708,-514,706,-540,715,-550,714,-558,717,-547,726,-573,747,-586,751,-586,755,-613,761,-685,761,-714,770,-668,774,-710,776,-733,780,-732,784,-657,794,-653,798,-680,801,-672,805,-637,812,-622,813,-627,818,-572,822,-541,822,-530,819,-504,824,-445,817,-469,822,-468,826,-434,832,-399,832,-386,835,-351,836",
    "-866,732,-858,725,-849,733,-823,738,-806,727,-807,721,-788,724,-778,727,-742,718,-741,713,-722,716,-712,709,-688,705,-679,701,-670,692,-688,687,-664,681,-649,678,-634,669,-619,669,-622,662,-639,650,-651,654,-667,664,-680,663,-681,657,-653,644,-647,634,-650,627,-688,637,-663,623,-662,619,-689,623,-710,629,-722,634,-719,637,-748,647,-748,644,-777,642,-786,646,-779,653,-740,655,-743,658,-739,663,-727,673,-729,677,-733,681,-748,686,-769,689,-762,691,-773,698,-782,698,-790,702,-795,699,-813,697,-887,704,-895,708,-885,712,-899,712,-902,722,-894,731,-884,735,-858,738",
    "1341,-12,1344,-28,1355,-34,1363,-23,1374,-17,1383,-17,1399,-24,1410,-26,1446,-39,1458,-49,1460,-55,1476,-61,1479,-66,1470,-67,1472,-74,1481,-80,1487,-91,1493,-91,1493,-95,1500,-97,1497,-99,1508,-103,1507,-106,1500,-107,1498,-104,1479,-101,1466,-89,1460,-81,1447,-76,1433,-82,1434,-90,1426,-93,1410,-91,1401,-83,1391,-81,1389,-84,1376,-84,1380,-76,1387,-73,1384,-62,1379,-54,1360,-45,1352,-45,1337,-35,1334,-40,1330,-41,1328,-33,1320,-28,1331,-25,1338,-25,1337,-22,1322,-22,1318,-16,1309,-14,1305,-9,1319,-7,1324,-4,1340,-8",
    "-685,831,-637,829,-618,826,-619,824,-677,815,-655,815,-695,806,-712,798,-739,794,-769,793,-755,792,-762,790,-754,785,-779,779,-784,775,-798,772,-796,770,-779,770,-779,768,-806,762,-832,765,-861,763,-895,765,-896,770,-878,772,-883,779,-876,780,-850,775,-863,782,-880,784,-872,788,-854,790,-851,793,-865,797,-869,803,-834,801,-818,805,-876,805,-894,809,-914,816,-916,819,-870,823,-855,827,-843,826,-832,823,-824,829,-793,831,-707,832",
    "-30,586,-41,576,-20,577,-22,569,-31,560,-21,559,-11,546,-4,545,5,529,17,527,16,521,11,518,14,513,6,508,-8,508,-25,505,-30,507,-36,502,-45,503,-52,500,-58,502,-43,512,-34,514,-50,516,-53,520,-42,523,-48,528,-46,535,-31,534,-29,540,-36,546,-48,548,-51,551,-47,555,-50,558,-56,553,-56,563,-61,568,-58,578,-50,586,-42,586",
    "1252,14,1244,4,1237,2,1227,4,1202,2,1200,-5,1209,-14,1215,-10,1233,-6,1233,-11,1228,-9,1224,-15,1215,-19,1225,-32,1223,-35,1232,-47,1232,-53,1226,-56,1222,-53,1227,-45,1217,-49,1215,-46,1216,-42,1209,-36,1210,-26,1203,-29,1204,-55,1198,-57,1194,-54,1197,-45,1195,-35,1191,-35,1188,-28,1192,-21,1200,6,1209,13,1217,10,1241,9,1251,16",
    "1179,18,1190,9,1178,8,1175,1,1175,-8,1166,-15,1165,-25,1161,-40,1160,-37,1149,-41,1145,-35,1138,-34,1133,-31,1121,-35,1117,-30,1102,-29,1101,-16,1096,-13,1091,-5,1090,4,1091,13,1097,20,1104,17,1112,19,1114,27,1130,31,1146,49,1162,61,1167,69,1171,69,1176,64,1177,60,1192,54,1191,50,1184,50,1186,45,1179,41,1173,32,1180,23",
    "1410,371,1406,363,1408,358,1403,351,1390,347,1372,346,1358,335,1351,338,1351,346,1333,344,1322,339,1310,339,1320,331,1313,315,1307,310,1302,314,1304,323,1298,326,1294,333,1304,336,1309,342,1319,347,1326,354,1346,357,1357,355,1367,373,1374,368,1394,382,1401,394,1399,406,1403,412,1414,414,1419,400,1419,392,1410,382",
    "-1142,731,-1147,727,-1124,730,-1111,725,-1099,730,-1090,726,-1082,717,-1077,721,-1084,731,-1075,732,-1065,731,-1054,727,-1045,710,-1010,700,-1011,696,-1027,695,-1021,691,-1024,688,-1060,692,-1090,688,-1133,685,-1139,690,-1152,693,-1161,692,-1173,700,-1124,704,-1144,706,-1179,705,-1184,709,-1161,713,-1177,713,-1194,716,-1179,727,-1152,733",
    "501,-136,502,-148,505,-152,504,-157,502,-160,499,-154,497,-157,499,-165,498,-169,495,-171,494,-180,471,-249,454,-256,440,-250,438,-245,433,-221,434,-213,439,-212,439,-208,444,-201,445,-194,440,-183,440,-174,444,-162,463,-158,477,-146,480,-141,479,-137,483,-138,488,-131,489,-125,492,-120,498,-129",
    "-797,228,-793,224,-783,225,-765,212,-756,210,-757,207,-749,207,-742,203,-743,201,-750,199,-778,199,-771,204,-775,207,-781,207,-785,210,-787,216,-793,216,-805,220,-818,222,-822,224,-818,226,-828,227,-835,222,-839,222,-841,219,-850,219,-844,222,-842,226,-833,230,-823,232,-806,231",
    "-726,199,-717,197,-716,199,-708,199,-700,196,-698,193,-692,193,-693,190,-688,190,-683,186,-687,182,-692,184,-700,184,-705,182,-707,184,-710,183,-714,176,-717,178,-717,180,-724,182,-735,182,-739,180,-745,183,-744,187,-727,184,-723,187,-728,191,-728,195,-734,196,-732,199",
    "1213,185,1219,182,1222,185,1222,178,1225,171,1223,163,1217,159,1215,151,1217,143,1227,143,1240,138,1239,132,1242,130,1241,125,1233,130,1229,136,1227,132,1220,138,1211,136,1206,139,1207,143,1210,145,1207,148,1206,144,1201,150,1199,164,1203,160,1204,176,1207,185",
    "-561,507,-568,498,-561,502,-555,499,-558,496,-549,493,-545,496,-535,492,-538,485,-531,487,-526,475,-531,467,-542,468,-540,476,-542,478,-554,469,-560,469,-553,474,-563,476,-593,476,-594,479,-588,483,-592,485,-584,491,-574,507,-567,513,-559,516,-554,516,-556,513",
    "1746,-362,1753,-372,1754,-365,1758,-368,1760,-376,1768,-379,1774,-380,1780,-376,1785,-377,1780,-392,1772,-391,1769,-394,1770,-399,1760,-413,1752,-417,1747,-413,1752,-405,1749,-399,1738,-395,1739,-391,1746,-388,1747,-374,1743,-365,1731,-352,1726,-345,1730,-345,1736,-350,1743,-353",
    "1058,-59,1047,-59,1039,-50,1026,-42,1014,-28,1001,-7,993,2,986,18,977,25,972,33,954,50,953,55,975,52,1006,21,1017,21,1025,14,1031,6,1038,1,1034,-7,1044,-11,1049,-23,1056,-24,1061,-31,1059,-43",
    "1264,84,1265,72,1262,63,1258,73,1254,68,1257,60,1254,56,1242,62,1239,69,1242,74,1236,78,1233,74,1228,75,1221,69,1219,72,1223,80,1235,87,1238,82,1246,85,1248,90,1255,90,1254,98,1262,93,1263,88",
    "1730,-409,1732,-413,1740,-409,1742,-413,1742,-418,1727,-434,1731,-439,1723,-439,1715,-442,1706,-459,1693,-466,1684,-466,1678,-463,1667,-462,1665,-459,1670,-451,1683,-441,1705,-430,1719,-415,1721,-410,1728,-405",
    "-1750,666,-1743,663,-1746,671,-1719,669,-1699,660,-1709,655,-1725,654,-1726,645,-1730,643,-1739,643,-1760,649,-1762,654,-1772,655,-1784,654,-1789,657,-1787,661,-1799,659,-1794,654,-1800,650,-1800,690,-1749,672",
    "575,707,537,708,534,712,516,715,515,720,525,722,524,728,544,736,535,737,559,746,556,751,612,763,645,764,662,768,682,769,689,765,682,762,616,753,585,743,554,724,556,715",
    "-947,771,-936,768,-916,768,-907,764,-910,761,-892,756,-864,755,-828,758,-811,757,-801,753,-798,749,-805,747,-819,744,-832,746,-882,744,-924,748,-929,759,-939,763,-960,764,-971,768,-967,772",
    "-1082,762,-1078,758,-1059,760,-1057,755,-1063,750,-1097,748,-1122,744,-1137,744,-1139,747,-1118,752,-1163,750,-1177,752,-1163,762,-1154,765,-1126,761,-1108,755,-1091,755,-1105,764,-1096,768,-1085,767",
    "-678,-538,-664,-544,-650,-547,-655,-552,-664,-552,-670,-549,-673,-553,-681,-556,-692,-555,-710,-551,-723,-545,-733,-540,-747,-528,-711,-541,-706,-536,-703,-529,-693,-525,-686,-526,-682,-531",
    "1436,507,1447,490,1432,493,1426,479,1435,468,1435,461,1427,467,1421,460,1419,468,1419,489,1421,496,1422,510,1416,519,1417,533,1426,538,1422,542,1427,544,1433,527,1432,518",
    "1086,-68,1105,-69,1108,-65,1126,-69,1130,-76,1145,-78,1157,-84,1146,-88,1135,-83,1115,-83,1094,-77,1083,-78,1065,-74,1063,-69,1054,-69,1061,-59,1073,-60,1085,-64",
    "-870,797,-858,793,-872,790,-890,783,-908,782,-929,783,-940,788,-939,791,-931,794,-950,794,-961,797,-967,802,-953,809,-943,810,-947,812,-924,813,-911,807,-878,803",
    "-145,665,-147,658,-136,651,-149,644,-187,635,-228,640,-218,644,-240,649,-222,651,-222,654,-243,656,-237,663,-221,664,-206,657,-191,663,-178,660,-162,665",
    "183,797,215,790,190,786,185,778,176,776,171,768,159,768,138,774,147,777,132,780,112,789,104,797,132,800,137,797,151,797,155,800,170,801",
    "1520,-55,1515,-56,1513,-58,1502,-63,1497,-63,1483,-57,1484,-54,1498,-55,1501,-50,1502,-55,1508,-55,1516,-48,1515,-42,1521,-41,1523,-43,1523,-49",
    "-852,657,-850,652,-845,654,-816,645,-816,640,-808,641,-801,637,-810,634,-825,637,-831,641,-855,631,-859,636,-872,635,-864,640,-859,657",
    "1454,-408,1464,-411,1477,-408,1483,-409,1484,-421,1480,-424,1479,-432,1476,-429,1469,-436,1460,-435,1454,-427,1453,-420,1447,-412,1447,-407",
    "1439,442,1446,440,1453,444,1455,433,1441,430,1432,420,1416,427,1411,416,1400,416,1398,426,1403,433,1414,434,1420,456,1431,445",
    "-1004,738,-992,736,-974,738,-971,735,-981,730,-965,726,-967,717,-984,713,-993,714,-1000,717,-1025,725,-1025,728,-1004,727,-1015,734",
    "1287,11,1286,3,1281,4,1280,-3,1284,-8,1281,-9,1277,-3,1274,10,1276,18,1279,22,1280,16,1286,15",
    "1255,122,1258,110,1250,113,1253,104,1248,101,1248,108,1245,109,1243,115,1249,114,1249,118,1243,126,1252,125",
    "-1235,485,-1240,484,-1257,488,-1260,492,-1269,495,-1270,498,-1281,500,-1284,505,-1284,508,-1258,503,-1249,495,-1239,491",
    "-985,767,-977,763,-977,757,-982,750,-998,749,-1009,751,-1009,756,-1025,756,-1026,763,-1015,763,-1000,766,-986,766",
    "1346,341,1348,338,1342,332,1338,335,1333,333,1330,327,1324,330,1324,335,1329,341,1335,339,1339,344",
    "-1205,714,-1231,709,-1236,713,-1259,719,-1239,737,-1249,743,-1215,744,-1176,742,-1155,735,-1192,725,-1205,718",
    "254,804,274,801,259,795,230,794,201,796,199,798,185,799,174,803,205,806,219,804,229,807",
    "511,805,489,803,488,802,476,800,465,802,471,806,448,806,483,808,485,805,500,809,515,807",
    "-68,523,-86,517,-100,518,-92,529,-97,539,-76,551,-67,552,-57,546,-62,539,-60,532",
    "999,789,978,788,950,790,933,794,925,801,912,803,938,810,959,813,979,807,1002,798",
    "-586,-511,-578,-516,-580,-519,-594,-522,-598,-518,-607,-523,-612,-518,-600,-512,-592,-515",
    "1244,-101,1236,-104,1235,-102,1240,-93,1250,-89,1251,-87,1270,-83,1273,-84,1251,-94",
    "346,357,339,352,340,350,330,346,325,347,323,351,328,351,329,354,337,354",
    "237,357,242,354,258,354,257,352,263,353,262,350,247,349,247,351,235,353",
    "92,412,98,405,97,392,92,392,88,389,84,392,84,404,82,410,87,409",
    "-932,728,-943,720,-954,721,-960,729,-960,734,-955,739,-945,741,-905,739,-920,730",
    "1784,-173,1787,-176,1786,-182,1779,-183,1774,-182,1773,-177,1777,-174,1781,-175",
    "1229,-81,1228,-86,1213,-89,1199,-88,1199,-84,1207,-82,1213,-85,1220,-85",
    "1559,-68,1556,-69,1552,-65,1547,-59,1545,-51,1547,-50,1548,-53,1560,-65",
    "1531,-45,1528,-48,1524,-38,1514,-30,1507,-27,1509,-25,1515,-28,1530,-40",
    "812,62,803,60,799,68,797,82,801,98,808,93,818,75,816,65",
    "1240,103,1230,90,1224,97,1228,103,1229,109,1235,109,1233,103,1241,112",
    "-769,179,-772,177,-783,182,-782,185,-778,185,-769,184,-764,182,-762,179",
    "1103,187,1095,182,1087,185,1086,194,1091,198,1108,201,1110,197,1106,193",
    "-1555,191,-1557,189,-1559,191,-1561,197,-1559,203,-1552,200,-1548,195,-1552,192",
    "1212,228,1207,220,1202,228,1201,236,1207,245,1215,253,1220,250,1218,244",
    "1451,756,1443,748,1406,748,1390,746,1370,753,1375,759,1388,761,1415,761",
    "-1162,776,-1163,769,-1171,765,-1199,761,-1215,759,-1229,761,-1191,775,-1176,775",
    "-1001,783,-997,779,-1029,783,-1052,784,-1042,787,-1054,789,-1055,793,-1008,788",
    "1179,-81,1183,-84,1189,-83,1191,-87,1167,-90,1171,-85,1176,-84",
    "1185,93,1172,84,1177,91,1190,104,1195,114,1197,106,1190,100",
    "-775,238,-778,237,-780,243,-784,246,-782,252,-779,252,-775,243",
    "155,382,152,374,153,371,151,366,124,376,126,381,148,381",
    "-637,466,-620,464,-625,460,-629,460,-641,464,-644,467,-640,470",
    "-1327,540,-1317,541,-1320,530,-1312,522,-1316,522,-1331,534,-1332,542",
    "-1530,571,-1540,567,-1545,570,-1547,575,-1532,580,-1526,579,-1521,576",
    "-759,671,-770,671,-772,676,-768,681,-759,683,-751,680,-752,674",
    "-956,691,-963,688,-976,691,-984,690,-998,694,-982,701,-963,695",
    "247,779,225,774,207,777,214,779,208,783,229,785,233,781",
    "-958,781,-973,779,-981,781,-986,785,-986,789,-968,788,-956,784",
    "703,-497,687,-498,689,-486,696,-489,705,-491,706,-493",
    "1671,-222,1667,-224,1648,-211,1640,-201,1645,-201,1666,-217",
    "1599,-83,1599,-85,1591,-81,1582,-74,1584,-73,1596,-80",
    "1305,-31,1308,-39,1300,-34,1279,-34,1281,-28,1294,-28",
    "1219,119,1225,116,1231,116,1231,112,1220,104,1220,114",
    "96,422,92,414,88,416,85,423,87,426,94,430",
    "-793,622,-797,616,-801,617,-803,621,-799,624,-795,624",
    "-819,627,-831,622,-838,622,-840,625,-833,629,-819,629",
    "-1787,709,-1800,708,-1799,716,-1790,716,-1776,713,-1777,711",
    "-763,731,-763,728,-798,728,-809,733,-808,737,-781,737",
    "1507,751,1496,747,1480,748,1461,752,1464,755,1482,753",
    "-936,750,-942,746,-968,749,-963,754,-949,756,-940,753",
    "-1102,777,-1121,774,-1135,777,-1127,781,-1113,782,-1099,780",
    "1794,-168,1787,-170,1786,-166,1800,-161,1800,-166",
    "1207,-102,1203,-103,1190,-96,1199,-94,1208,-100",
    "1347,-62,1342,-69,1341,-61,1345,-54,1347,-57",
    "1272,-35,1269,-38,1262,-36,1260,-32,1270,-31",
    "-609,101,-620,101,-617,104,-617,108,-609,109",
    "-656,182,-658,180,-672,179,-671,185,-658,184",
    "-618,491,-636,494,-645,499,-629,497,-618,493",
    "127,556,121,548,110,554,109,558,124,561",
    "-1656,599,-1662,598,-1675,602,-1665,604,-1657,603",
    "-1717,638,-1687,633,-1695,630,-1707,634,-1718,634",
    "1436,732,1399,734,1408,738,1421,739,1435,735",
    "-938,775,-962,776,-964,778,-944,778,-937,776",
    "-1097,786,-1125,784,-1125,786,-1115,788,-1110,788",
    "1051,783,994,779,1013,792,1021,793,1054,787",
    "1215,131,1213,122,1203,135,1212,134",
    "1800,708,1789,708,1787,711,1800,715",
    "-1045,734,-1054,728,-1069,735,-1053,736",
  ];
  let landRings = null;

  function mapState(mode, win = "15m") {
    const m = {
      mode, win, gen: state.gen, cursor: null, logId: null, req: 0, loading: false, busy: false,
      timer: 0, staleTimer: 0, raf: 0, zoom: 1, center: [0.5, 0.5], w: 0, h: 0, dpr: 1,
      land: null, colors: {}, lastOK: 0, paused: false, still: false, hide: mode !== "full",
      off: new Set(), services: [], sources: new Map(), feed: [], flights: [], rows: new Map(),
      events: new Map(), loops: [], laps: new Map(), paths: [], lastTs: 0, unlocated: false,
      sensor: null, hover: null, selected: null, onlyFw: false, frameworks: null, identity: "",
      status: el("span", { cls: "map-status", text: "Connecting" }),
      note: el("div", { cls: "stack", attrs: { "aria-live": "polite" } }),
      canvas: el("canvas", { cls: "map-canvas", attrs: { role: "img", "aria-label": "World map of recent activity" } }),
    };
    m.wrap = el("div", "map-wrap", m.canvas);
    return m;
  }

  function createMapPreview() {
    const m = mapState("preview");
    m.previewCount = el("span");
    const target = link("#/map", m.wrap, el("div", "map-preview-footer", m.previewCount,
      el("span", { text: "Open full map →" })));
    target.className = "map-preview-link";
    target.setAttribute("aria-label", "Open full map, last 15 minutes");
    const node = el("section", "map-preview",
      el("div", "section-head", el("h2", { text: "Live map" }), m.status),
      el("p", { cls: "muted", text: "Last 15 minutes · Color shows severity. Brighter marks are newer." }),
      target, m.note);
    return Object.assign({ node }, watchMap(m));
  }

  function mapHref(m, display) {
    const params = new URLSearchParams({ window: m.win });
    if (display) params.set("display", "1");
    if (m.privateView) params.set("hide", "1");
    if (m.off.size) params.set("off", [...m.off].join(","));
    if (m.onlyFw) params.set("frameworks", "1");
    if (m.identity) params.set("identity", m.identity);
    if (m.net) params.set("net", m.net);
    return "#/map?" + params.toString();
  }

  function viewMap(route, main) {
    const wall = route.params.get("display") === "1";
    const win = route.params.get("window");
    const m = mapState(wall ? "wall" : "full", MAP_WINDOWS.some(([key]) => key === win) ? win : "15m");
    m.privateView = route.params.get("hide") === "1";
    m.hide = wall || m.privateView;
    m.off = new Set((route.params.get("off") || "").split(",").filter((s) => PROTOCOL_RE.test(s)).slice(0, 20));
    m.onlyFw = route.params.get("frameworks") === "1";
    const ident = route.params.get("identity") || "";
    m.identity = IDENTITY_CLASSES.includes(ident) ? ident : "";
    const net = route.params.get("net") || "";
    m.net = NETCLASS_KEYS.includes(net) ? net : "";
    setTitle(wall ? "Live activity" : "Map");
    m.counters = el("div", "map-counters");
    m.list = el("ol", { cls: "map-feed-list", attrs: { "aria-label": "Events, newest first" } });
    m.feedNote = el("p", "map-feed-note muted");
    const feed = el("section", { cls: "map-feed", attrs: { "aria-label": "Live events" } },
      el("div", "section-head", el("h2", { text: wall ? "Recent activity" : "Live events" })), m.feedNote, m.list);
    const stage = el("div", "map-stage", m.wrap);
    const layout = el("div", "map-layout", stage, feed);
    m.key = el("div", "map-reading-key");
    drawReadingKey(m);

    if (wall) {
      document.body.classList.add("map-display");
      const exitDisplay = link(mapHref(m, false), "Exit display");
      exitDisplay.className = "btn btn-small";
      m.exitDisplay = exitDisplay;
      main.append(el("section", "map-wall",
        el("div", "map-display-head", el("div", null, el("span", { cls: "brand", text: "Winnie the Agent" }),
          el("h1", { text: "Live activity" })), m.status, exitDisplay),
        m.note, m.counters, layout, m.key, el("div", "map-display-footer", "Addresses hidden",
          state.session.attribution ? el("span", { text: str(state.session.attribution) }) : null)));
      exitDisplay.focus();
    } else {
      const pause = button("Pause motion", () => {
        m.paused = !m.paused;
        m.flights = [];
        pause.textContent = m.paused ? "Resume motion" : "Pause motion";
        pause.setAttribute("aria-pressed", String(m.paused));
        kick(m);
      }, "btn-small");
      pause.setAttribute("aria-pressed", "false");
      const restart = () => {
        m.cursor = null;
        m.logId = null;
        m.selected = null;
        m.sources.clear();
        m.feed = [];
        m.flights = [];
        m.events.clear();
        indexMap(m);
        m.counters.replaceChildren();
        drawFeed(m);
        drawDetail(m);
        drawReadingKey(m);
        kick(m);
        loadMap(m);
      };
      // What the sources are (their latest record's identity): the server narrows the
      // feed and the sources; the counters still count every event.
      m.idSelect = el("select", { attrs: { name: "identity" } },
        [["", "Any"]].concat(IDENTITIES).map(([value, text]) => el("option", { attrs: { value: value }, text: text })));
      m.idSelect.value = m.identity;
      m.idSelect.addEventListener("change", () => {
        m.identity = IDENTITY_CLASSES.includes(m.idSelect.value) ? m.idSelect.value : "";
        restart();
      });
      const idField = el("label", "field map-field", el("span", { text: "What this is" }), m.idSelect);
      // What kind of network the sources are on: narrows the feed and the sources too.
      m.netSelect = el("select", { attrs: { name: "net" } },
        [["", "Any"]].concat(NETCLASSES.map(([key, words, glyph]) => [key, glyph + " " + words]))
          .map(([value, text]) => el("option", { attrs: { value: value }, text: text })));
      m.netSelect.value = m.net;
      m.netSelect.addEventListener("change", () => {
        m.net = NETCLASS_KEYS.includes(m.netSelect.value) ? m.netSelect.value : "";
        restart();
      });
      const netField = el("label", "field map-field", el("span", { text: "Network" }), m.netSelect);
      const winGroup = segmented(MAP_WINDOWS, m.win, (value) => {
        m.win = value;
        [...winGroup.children].forEach((b, i) => b.setAttribute("aria-pressed", String(MAP_WINDOWS[i][0] === value)));
        restart();
      });
      winGroup.setAttribute("aria-label", "Time window");
      const hideBox = el("input", { attrs: { type: "checkbox" } });
      hideBox.checked = m.hide;
      hideBox.addEventListener("change", () => {
        m.hide = m.privateView = hideBox.checked;
        m.detail.replaceChildren();
        drawFeed(m);
        drawDetail(m);
        kick(m);
      });
      const hideField = el("label", "map-check", hideBox, "Hide addresses");
      m.legend = el("div", { cls: "map-legend", attrs: { role: "group", "aria-label": "Services shown" } });
      m.detail = el("div", { cls: "map-detail", attrs: { "aria-live": "polite" } });
      m.detail.hidden = true;
      const display = button("Display mode", () => { location.hash = mapHref(m, true); }, "btn-small");
      // Shown only while a source on the map matched a framework indicator.
      m.fwToggle = button("", () => {
        m.onlyFw = !m.onlyFw;
        m.flights = [];
        m.fwToggle.setAttribute("aria-pressed", String(m.onlyFw));
        refreshShown(m);
      }, "btn-small chip chip-fw");
      m.fwToggle.setAttribute("aria-pressed", String(m.onlyFw));
      m.fwToggle.hidden = true;
      main.append(pageHead("Map", display), intro("Explore recent activity by source and service."),
        el("div", "map-tools", m.status, winGroup, idField, netField, hideField, knownControl(), pause,
          m.fwToggle), m.note, m.counters, layout);
      addMapControls(m);
      m.breakdown = el("div", "stack");
      stage.append(m.detail, m.key, m.legend, el("details", "map-breakdown",
        el("summary", { text: "Countries and services" }), m.breakdown), m.help);
    }
    return watchMap(m);
  }

  function watchMap(m) {
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    m.still = motion.matches;
    const onMotion = () => {
      m.still = motion.matches;
      m.flights = [];
      kick(m);
    };
    const scheme = window.matchMedia("(prefers-color-scheme: dark)");
    const onTheme = () => {
      m.colors = {};
      m.land = null;
      kick(m);
    };
    const onVisible = () => {
      if (document.hidden) {
        clearTimeout(m.timer);
        clearTimeout(m.staleTimer);
        m.flights = [];
      } else if (alive(m)) {
        if (Date.now() - m.lastOK > MAP_POLL_MS * 2) setMapStatus(m, "Delayed");
        schedule(m, 0);
        kick(m);
      }
    };
    const onKey = (ev) => {
      if (ev.key === "Escape" && m.exitDisplay) {
        ev.preventDefault();
        m.exitDisplay.click();
      }
    };
    const resize = new ResizeObserver(() => sizeCanvas(m));
    resize.observe(m.wrap);
    scheme.addEventListener("change", onTheme);
    motion.addEventListener("change", onMotion);
    document.addEventListener("visibilitychange", onVisible);
    if (m.exitDisplay) document.addEventListener("keydown", onKey);
    return {
      managesStatus: true,
      refresh: (kind) => kind === "poll" ? Promise.resolve(true) : loadMap(m),
      stop: () => {
        m.gen = -1;
        resize.disconnect();
        scheme.removeEventListener("change", onTheme);
        motion.removeEventListener("change", onMotion);
        document.removeEventListener("visibilitychange", onVisible);
        document.removeEventListener("keydown", onKey);
        if (m.mode === "wall") document.body.classList.remove("map-display");
        clearTimeout(m.staleTimer);
        clearTimeout(m.timer);
        cancelAnimationFrame(m.raf);
      },
    };
  }

  function alive(m) {
    return m.gen === state.gen && !state.signedOut;
  }

  function schedule(m, delay) {
    clearTimeout(m.timer);
    if (alive(m) && !document.hidden) m.timer = setTimeout(() => pollMap(m), delay);
  }

  function setMapStatus(m, status) {
    const stamp = m.lastOK ? clockUtc(new Date(m.lastOK)) + " UTC" : "";
    m.status.textContent = status + (stamp ? " · " + stamp : "");
    m.status.classList.toggle("live", status === "Live");
    if (m.mode === "full") {
      shell.updated.textContent = stamp ? "Updated " + stamp : status;
      shell.updated.classList.toggle("updated-failed", status === "Reconnecting" || status === "Delayed");
    }
    clearTimeout(m.staleTimer);
    if (status === "Live" || status === "Connecting") {
      m.staleTimer = setTimeout(() => {
        if (alive(m)) setMapStatus(m, "Delayed");
      }, 2 * MAP_POLL_MS);
    }
  }

  async function loadMap(m) {
    clearTimeout(m.timer);
    const req = ++m.req;
    m.loading = true;
    m.busy = false;
    m.cursor = null;
    setMapStatus(m, "Connecting");
    try {
      const d = obj(await apiGet(API.map, mapQuery(m, { window: m.win })));
      if (!alive(m) || req !== m.req) return false;
      ingest(m, d, true);
      return true;
    } catch (err) {
      if (!alive(m) || req !== m.req) return false;
      setMapStatus(m, "Reconnecting");
      setKids(m.note, m.mode === "wall" ? notice("warn", "Waiting for the console connection.") :
        errorState(err, () => loadMap(m)));
      return false;
    } finally {
      if (alive(m) && m.req === req) {
        m.loading = false;
        schedule(m, MAP_POLL_MS);
      }
    }
  }

  async function pollMap(m) {
    if (!alive(m) || m.busy || m.loading || document.hidden) return;
    if (m.cursor === null) {
      await loadMap(m);
      return;
    }
    const req = ++m.req;
    m.busy = true;
    try {
      const d = obj(await apiGet(API.map, mapQuery(m, { window: m.win, after: m.cursor, log_id: m.logId })));
      if (!alive(m) || req !== m.req) return;
      ingest(m, d, false);
    } catch (err) {
      if (!alive(m) || req !== m.req) return;
      if (err.status === 409) {
        await loadMap(m);
      } else {
        setMapStatus(m, "Reconnecting");
      }
    } finally {
      if (alive(m) && m.req === req) {
        m.busy = false;
        schedule(m, MAP_POLL_MS);
      }
    }
  }

  function mapQuery(m, params) {
    if (m.identity) Object.assign(params, { identity: m.identity });
    return m.net ? Object.assign(params, { net: m.net }) : params;
  }

  // The network options with the number of sources of each class in the window.
  function syncNetworks(m, list) {
    if (!m.netSelect) return;
    const counts = new Map(arr(list).map(obj).filter((x) => NETCLASS_KEYS.includes(x.class))
      .map((x) => [x.class, Number(x.sources) || 0]));
    for (const opt of m.netSelect.options) {
      if (!opt.value) continue;
      const hit = NETCLASSES.find(([k]) => k === opt.value);
      const n = counts.get(opt.value);
      opt.textContent = hit[2] + " " + hit[1] + (n ? " (" + num(n) + ")" : "");
    }
  }

  // The identity options with the number of sources of each class in the window.
  function syncIdentities(m, list) {
    if (!m.idSelect) return;
    const counts = new Map(arr(list).map(obj).filter((x) => IDENTITY_CLASSES.includes(x.class))
      .map((x) => [x.class, Number(x.sources) || 0]));
    for (const opt of m.idSelect.options) {
      if (!opt.value) continue;
      const n = counts.get(opt.value);
      opt.textContent = identityName(opt.value) + (n ? " (" + num(n) + ")" : "");
    }
  }

  function mapSource(o) {
    const p = arr(o.point);
    const id = obj(o.identity);
    return { src: str(o.src), events: Number(o.events) || 1, place: str(o.place), country: str(o.country),
      judgement: str(o.judgement), service: str(o.service), last: parseTime(o.last || o.time),
      identity: IDENTITY_CLASSES.includes(id.class) && id.class !== "unidentified" ? str(id.label).slice(0, 60) : "",
      frameworks: arr(o.frameworks).filter((f) => typeof f === "string" && FRAMEWORK_RE.test(f)).slice(0, 3),
      net: NETCLASS_KEYS.includes(obj(o.net).class) ? obj(o.net) : null,
      known: typeof o.known_source === "string" ? o.known_source.slice(0, 32) : "",
      lat: p.length === 2 && p.every(Number.isFinite) ? p[0] : null,
      lon: p.length === 2 && p.every(Number.isFinite) ? p[1] : null };
  }

  function ingest(m, d, fresh) {
    m.lastOK = Date.now();
    setMapStatus(m, "Live");
    m.cursor = Number.isSafeInteger(d.newest) ? d.newest : null;
    m.logId = str(d.log_id);
    syncIdentities(m, d.identities);
    syncNetworks(m, d.networks);
    const sensor = obj(d.sensor);
    const at = arr(sensor.point);
    m.sensor = at.length === 2 && at.every(Number.isFinite) ? {
      lat: at[0], lon: at[1], placed: sensor.placed === true, label: str(sensor.label).slice(0, 80),
    } : null;
    const items = arr(d.items).filter((it) => Number.isSafeInteger(obj(it).offset));
    if (fresh) m.events.clear();
    for (const it of items) {
      const t = parseTime(it.time);
      if (it.src && t) m.events.set(it.offset, { src: str(it.src), service: str(it.service), t: t.getTime() });
    }
    const since = m.lastOK - MAP_WINDOW_MS[m.win];
    for (const [offset, e] of m.events) {
      if (e.t < since || m.events.size > MAP_EVENTS) m.events.delete(offset);
    }
    const previous = m.sources;
    m.sources = new Map();
    for (const item of arr(d.sources)) {
      const s = mapSource(obj(item));
      if (s.src) m.sources.set(s.src, s);
    }
    // The bounded API lists top sources separately from its newest events.
    // Add recent event-only sources without letting them outlive the selected window.
    for (const it of items.slice().reverse()) {
      if (it.src && !m.sources.has(it.src) && m.sources.size < MAP_KEEP) m.sources.set(it.src, mapSource(it));
    }
    if (fresh) {
      m.flights = [];
      m.rows.clear();
      if (m.list) m.list.replaceChildren();
    } else if ((m.identity || m.net) && d.sources_complete === true) {
      // A filtered answer that lists every source of the class: one it leaves out has
      // changed class, and its events, trips and feed rows go with it. A list cut at its
      // cap says nothing about the sources it leaves out, so those are kept as below.
      const gone = new Set([...previous.keys()].filter((key) => !m.sources.has(key)));
      if (gone.size) {
        for (const [offset, e] of m.events) if (gone.has(e.src)) m.events.delete(offset);
        m.flights = m.flights.filter((f) => !gone.has(f.src));
        m.feed = m.feed.filter((it) => !gone.has(str(it.src)));
      }
    } else {
      // A moving dot keeps its source while the source has events in the window or a trip
      // to finish, even after the source leaves the server's top list.
      const busy = new Set(m.flights.map((f) => f.src));
      for (const e of m.events.values()) busy.add(e.src);
      for (const [key, source] of previous) {
        if (busy.has(key) && !m.sources.has(key) && m.sources.size < MAP_KEEP) m.sources.set(key, source);
      }
    }
    const totals = obj(d.totals);
    const services = Object.keys(obj(totals.services)).filter((name) => PROTOCOL_RE.test(name));
    if (m.legend && (services.join(",") !== m.services.join(",") || !m.legend.childNodes.length)) {
      m.services = services;
      drawServices(m);
    }
    if (fresh) m.feed = [];
    const minTime = m.lastOK - MAP_WINDOW_MS[m.win];
    // Use the API window to admit events. Remove expired rows on later idle polls.
    m.feed = m.feed.filter((it) => {
      const t = parseTime(it.time);
      return !t || t.getTime() >= minTime;
    });
    const freshOffsets = new Set(m.feed.map((it) => it.offset));
    const added = items.filter((it) => !freshOffsets.has(it.offset));
    m.feed = [...added].reverse().concat(m.feed).slice(0, MAP_FEED);
    if (!m.still && !m.paused) {
      const start = performance.now();
      const flights = fresh ? added.slice(-MAP_REPLAY) : added.slice(-flyingCap(m));
      flights.forEach((it, i) => {
        if (m.sources.has(it.src) && !m.off.has(str(it.service))) {
          m.flights.push({ src: it.src, service: str(it.service), key: loopKey(it.src, str(it.service)),
            start: start + i * (fresh ? 150 : 24) });
        }
      });
      m.flights = m.flights.slice(-flyingCap(m));
    }
    syncFrameworks(m);
    indexMap(m);
    setKids(m.note);
    if (d.located === false) {
      setKids(m.note, el("p", { cls: "muted", text: "Location data unavailable. Sources appear in the unlocated lane." }));
    }
    // The counts hold every event from history.covered_since to the end of the window; the
    // rate divides by that span.
    const history = obj(d.history), opens = parseTime(d.since), covered = parseTime(history.covered_since);
    const windowMs = MAP_WINDOW_MS[m.win];
    m.span = opens && covered ? windowMs - Math.max(0, covered.getTime() - opens.getTime()) : windowMs;
    if (covered && m.mode !== "preview") {
      if (history.loading === true) {
        m.note.append(el("p", "muted", "History is loading. Counts are complete since ",
          timeNode(history.covered_since), "."));
      } else if (history.record_start === true && opens && covered > opens) {
        m.note.append(el("p", "muted", "Events on record start ", timeNode(history.covered_since),
          ", inside the last " + MAP_WINDOW_TEXT[m.win] + "."));
      }
    }
    m.totals = totals;
    const total = Number(totals.events) || 0;
    const located = [...m.sources.values()].filter((s) => s.lat !== null).length;
    m.canvas.setAttribute("aria-label", "World map: " + plural(m.sources.size, "source", "sources") + ", " +
      num(located) + " placed, " + plural(total, "event", "events") + " in the last " + MAP_WINDOW_TEXT[m.win] + ".");
    if (m.previewCount) {
      m.previewCount.textContent = plural(total, "event", "events");
    } else {
      drawCounters(m, totals);
      syncFeed(m);
      const skipped = Number(d.skipped) || 0;
      m.feedNote.textContent = skipped ? num(skipped) + " additional events counted." :
        m.list.childElementCount ? "" : "No events to show in this window.";
      m.feedNote.hidden = !m.feedNote.textContent;
      drawDetail(m);
    }
    kick(m);
  }

  function flyingCap(m) {
    return m.mode === "preview" ? MAP_FLYING_PREVIEW : MAP_FLYING;
  }

  function loopKey(src, service) {
    return src + " " + service;
  }

  function stableHash(text) {
    let hash = 7;
    for (const c of text) hash = (hash * 33 + c.charCodeAt(0)) % 10007;
    return hash;
  }

  // Precompute what each frame draws: source paths and one loop per source and service.
  function indexMap(m) {
    const groups = new Map();
    for (const e of m.events.values()) {
      const key = loopKey(e.src, e.service);
      const group = groups.get(key);
      if (!group) groups.set(key, { key, src: e.src, service: e.service, t: e.t, count: 1 });
      else {
        group.count += 1;
        group.t = Math.max(group.t, e.t);
      }
    }
    // A source of the window whose events are older than the newest ones kept still loops,
    // at the age of its last event.
    const looping = new Set([...groups.values()].map((group) => group.src));
    for (const s of m.sources.values()) {
      if (!s.last || !s.service || looping.has(s.src)) continue;
      const key = loopKey(s.src, s.service);
      groups.set(key, { key, src: s.src, service: s.service, t: s.last.getTime(), count: s.events });
    }
    m.loops = [...groups.values()].sort((a, b) => b.t - a.t);
    for (const key of m.laps.keys()) {
      if (!groups.has(key)) m.laps.delete(key);
    }
    const sources = [...m.sources.values()].filter((s) => shownSource(m, s));
    m.unlocated = sources.some((s) => s.lat === null);
    m.paths = sources.filter((s) => s.lat !== null).sort((a, b) => (b.last || 0) - (a.last || 0))
      .slice(0, m.mode === "preview" ? 6 : 20);
  }

  function ageText(minutes) {
    return minutes < 60 ? minutes + "m" : minutes < 1440 ? minutes / 60 + "h" : minutes / 1440 + "d";
  }

  // Which sources the map shows: all, or with "ARTEX only" on, those whose latest record
  // matched a framework indicator.
  function shownSource(m, s) {
    return !m.onlyFw || Boolean(s && s.frameworks.length);
  }

  // The framework names on the map now; the toggle and the reading key follow them. With
  // none left the toggle hides and turns off, so the map is never left empty by it.
  function syncFrameworks(m) {
    // A source that gained or lost a match gets its feed rows drawn again.
    const marked = [...m.sources.values()].filter((s) => s.frameworks.length)
      .map((s) => s.src + " " + s.frameworks.join(",")).sort().join("|");
    if (m.fwMarked !== undefined && marked !== m.fwMarked && m.list) drawFeed(m);
    m.fwMarked = marked;
    const names = [...new Set([...m.sources.values()].flatMap((s) => s.frameworks))].sort();
    const key = names.join(",");
    if (m.frameworks !== null && key === m.frameworks.join(",")) return;
    m.frameworks = names;
    if (!names.length && m.onlyFw) {
      m.onlyFw = false;
      if (m.fwToggle) m.fwToggle.setAttribute("aria-pressed", "false");
      if (m.list) drawFeed(m);
    }
    if (m.fwToggle) {
      m.fwToggle.hidden = !names.length;
      m.fwToggle.textContent = names.length === 1 ? names[0] + " only" : "Frameworks only";
      m.fwToggle.setAttribute("title", "Show only sources whose latest record matched " +
        (names.length === 1 ? "an " + names[0] : "a framework") + " indicator");
    }
    if (m.key) drawReadingKey(m);
  }

  function refreshShown(m) {
    if (m.sources.has(m.selected) && !shownSource(m, m.sources.get(m.selected))) {
      m.selected = null;
      if (m.detail) m.detail.replaceChildren();
    }
    indexMap(m);
    if (m.totals) drawCounters(m, m.totals);
    drawFeed(m);
    drawDetail(m);
    kick(m);
  }

  function drawReadingKey(m) {
    const [first, second] = MAP_AGE_MINUTES[m.win];
    const names = m.frameworks || [];
    setKids(m.key, el("span", { cls: "map-key-malicious", text: "▲ Malicious" }),
      el("span", { cls: "map-key-suspicious", text: "◆ Suspicious" }),
      el("span", { cls: "map-key-benign", text: "● Benign" }),
      el("span", { cls: "map-key-unknown", text: "□ Untriaged" }),
      names.length ? el("span", { cls: "map-key-fw", text: "◌ Ring · matched " +
        (names.length === 1 ? "an " + names[0] : "a framework") + " indicator" }) : null,
      el("span", { cls: "muted", text: "Lines and dots share the marker color · More dots, more events" }),
      el("span", { cls: "muted", text: "Age · Bright < " + ageText(first) + " · Medium < " + ageText(second) +
        " · Faded thereafter" }));
  }

  function drawServices(m) {
    setKids(m.legend, m.services.map((service) => {
      const b = button(service, () => {
        if (m.off.has(service)) m.off.delete(service);
        else m.off.add(service);
        b.setAttribute("aria-pressed", String(!m.off.has(service)));
        if (m.totals) drawCounters(m, m.totals);
        drawFeed(m);
        drawDetail(m);
        kick(m);
      }, "btn-small map-key");
      b.setAttribute("aria-pressed", String(!m.off.has(service)));
      return b;
    }));
  }

  function drawCounters(m, totals) {
    const total = Number(totals.events) || 0;
    const services = Object.entries(obj(totals.services));
    const nServices = services.filter(([name]) => !m.off.has(name)).length;
    if (m.breakdown) {
      const list = (name, entries) => el("div", null, el("strong", { text: name }), " · ",
        entries.map(([key, count]) => key + " (" + num(count) + ")").join(", ") || "None");
      const countries = Object.entries(obj(totals.countries)).map(([key, count]) =>
        [key === "unknown" ? "Unlocated" : countryName(key), count]);
      setKids(m.breakdown, list("Top countries", countries), list("Top services", services));
    }
    // Both the service and source lists can be capped by the server.
    const metrics = [tile("Events in the last " + MAP_WINDOW_TEXT[m.win], num(total)),
      tile("Sources shown", num([...m.sources.values()].filter((s) => shownSource(m, s)).length)),
      tile("Services shown", num(nServices))];
    if (m.mode === "full") {
      const [rate, unit] = MAP_RATE[m.win];
      const span = Math.max(60000, Number.isFinite(m.span) ? m.span : MAP_WINDOW_MS[m.win]);
      metrics.splice(1, 0, tile(rate, (total / (span / unit)).toFixed(1)));
      m.flyingNode = el("div", { cls: "tile-value", text: "0" });
      metrics.push(el("div", "tile", el("div", { cls: "tile-label", text: "In flight" }), m.flyingNode));
    }
    setKids(m.counters, metrics);
  }

  function drawFeed(m) {
    m.rows.clear();
    m.list.replaceChildren();
    syncFeed(m);
  }

  function syncFeed(m) {
    // Insert deltas before existing rows so keyboard focus survives a poll.
    const visible = m.feed.filter((it) => !m.off.has(str(it.service)) && (!m.onlyFw || feedFrameworks(m, it).length))
      .slice(0, m.mode === "wall" ? 4 : MAP_FEED);
    const keys = new Set(visible.map((it) => it.offset));
    for (const [id, row] of m.rows) {
      if (!keys.has(id)) {
        row.remove();
        m.rows.delete(id);
      }
    }
    for (const it of visible.slice().reverse()) {
      if (!m.rows.has(it.offset)) {
        const row = mapFeedRow(m, it);
        m.rows.set(it.offset, row);
        m.list.prepend(row);
      }
    }
  }

  function countryName(code) {
    if (typeof code !== "string" || !/^[A-Z]{2}$/.test(code)) return "Unlocated";
    return REGION_NAMES?.of(code) || code;
  }

  // The frameworks of an event's source: from its source on the map, which every poll
  // refreshes, or from the event while the source is not listed.
  function feedFrameworks(m, it) {
    const source = m.sources.get(str(it.src));
    if (source) return source.frameworks;
    return arr(it.frameworks).filter((f) => typeof f === "string" && FRAMEWORK_RE.test(f)).slice(0, 3);
  }

  function mapFeedRow(m, it) {
    const src = str(it.src);
    const when = parseTime(it.time);
    const region = m.sources.get(src)?.country;
    const wall = m.mode === "wall";
    const service = str(it.service);
    const place = wall ? countryName(region) : str(it.place) || "Unlocated";
    const shownService = wall && !PROTOCOL_RE.test(service) ? "Other" : service;
    const port = !wall && Number.isInteger(it.dst_port) ? " " + it.dst_port : "";
    const judgement = lookup(MAP_JUDGEMENT_VAR, it.judgement, null) ? it.judgement : "Untriaged";
    const li = el("li", "map-row",
      el("div", "map-row-head", el("span", { cls: "mono faint", text: when ? clockUtc(when) : "—" }),
        judgementBadge(judgement), frameworkBadges(feedFrameworks(m, it), "This source's latest record matched"),
        el("span", { cls: "map-svc", text: shownService + port }),
        !wall ? el("span", { cls: "map-kind", text: kindLabel(it.kind) }) : null,
        !wall && it.outcome ? outcomeBadge(it.outcome) : null),
      el("div", "map-row-where", el("span", { text: place }),
        !m.hide ? el("span", { cls: "mono muted", text: src }) : null,
        !wall ? netNode(obj(it.net).class ? it.net : m.sources.get(src)?.net) : null),
      !m.hide ? el("div", { cls: "map-row-what mono", text: str(it.summary) }) : null);
    if (!m.hide && ADDRESS_RE.test(src)) {
      li.tabIndex = 0;
      const open = () => { location.hash = activityHref({ src, win: "1h" }); };
      li.addEventListener("click", open);
      li.addEventListener("keydown", (ev) => { if (ev.key === "Enter") open(); });
    }
    if (!wall) {
      for (const event of ["mouseenter", "focus"]) li.addEventListener(event, () => setHover(m, src));
      for (const event of ["mouseleave", "blur"]) li.addEventListener(event, () => setHover(m, null));
    }
    return li;
  }

  function drawDetail(m) {
    if (!m.detail) return;
    const found = m.sources.get(m.selected);
    const s = found && shownSource(m, found) ? found : null;
    if (!s) m.selected = null;
    m.detail.hidden = !s;
    if (!s) {
      m.detail.replaceChildren();
      return;
    }
    const text = [m.hide ? s.place || "Unlocated" : s.src, s.judgement || "Untriaged",
      s.last ? relative(s.last, Date.now()) : "Age unknown", s.service, plural(s.events, "event", "events"),
      ...(s.known ? ["known source: " + s.known] : []),
      ...(s.identity ? ["latest record: " + s.identity] : []),
      ...(s.net ? ["network: " + netName(s.net.class) + (str(s.net.provider) ? " (" + str(s.net.provider).slice(0, 64) + ")" : "")] : []),
      ...s.frameworks.map((f) => "latest record matched an " + f + " indicator")].join(" · ");
    if (!m.detail.firstChild) {
      m.detail.append(el("span"));
      if (!m.hide && ADDRESS_RE.test(s.src)) m.detail.append(link(activityHref({ src: s.src, win: "1h" }), "View activity →"));
      for (const f of s.frameworks) m.detail.append(link(hashFor("/records", { framework: f }), "Records with " + f + " indicators →"));
      m.detail.append(button("Close", () => {
        m.selected = null;
        drawDetail(m);
        m.canvas.focus();
        kick(m);
      }, "btn-small"));
    }
    m.detail.firstChild.textContent = text;
  }

  function setHover(m, src) {
    if (m.hover === src) return;
    m.hover = src;
    m.canvas.classList.toggle("map-canvas-hot", Boolean(src));
    kick(m);
  }

  function addMapControls(m) {
    const zoomTo = (zoom) => {
      const selected = m.sources.get(m.selected);
      if (selected && selected.lat !== null) m.center = worldPoint(selected.lat, selected.lon);
      m.zoom = Math.max(1, Math.min(4, zoom));
      if (m.zoom === 1) m.center = [0.5, 0.5];
      constrainCenter(m);
      m.land = null;
      kick(m);
    };
    const plus = button("+", () => zoomTo(m.zoom * 2), "btn-small");
    const minus = button("−", () => zoomTo(m.zoom / 2), "btn-small");
    plus.setAttribute("aria-label", "Zoom in");
    minus.setAttribute("aria-label", "Zoom out");
    m.wrap.append(el("div", "map-zoom", plus, minus, button("Reset", () => zoomTo(1), "btn-small")));
    m.canvas.tabIndex = 0;
    m.canvas.setAttribute("aria-describedby", "map-keyboard-help");
    const help = el("p", { cls: "muted", attrs: { id: "map-keyboard-help" },
      text: "Select a source on the map, or focus the map and use the arrow keys to browse sources." });
    m.help = help;
    const select = (src) => {
      m.selected = src;
      m.detail.replaceChildren();
      drawDetail(m);
      kick(m);
    };
    m.canvas.addEventListener("keydown", (ev) => {
      if (!["ArrowLeft", "ArrowRight", "ArrowDown", "ArrowUp", "Escape"].includes(ev.key)) return;
      ev.preventDefault();
      if (ev.key === "Escape") { select(null); return; }
      const sources = [...m.sources.values()].filter((s) => shownSource(m, s));
      if (!sources.length) return;
      const delta = ev.key === "ArrowLeft" || ev.key === "ArrowUp" ? -1 : 1;
      const index = sources.findIndex((s) => s.src === m.selected);
      const next = sources[(index < 0 ? 0 : index + delta + sources.length) % sources.length];
      select(next.src);
      if (m.zoom > 1 && next.lat !== null) zoomTo(m.zoom);
    });
    let drag = null;
    let moved = false;
    m.canvas.addEventListener("pointerdown", (ev) => {
      moved = false;
      if (m.zoom <= 1) return;
      drag = [ev.clientX, ev.clientY, ...m.center];
      m.canvas.setPointerCapture(ev.pointerId);
    });
    m.canvas.addEventListener("pointermove", (ev) => {
      if (drag) {
        const dx = ev.clientX - drag[0], dy = ev.clientY - drag[1];
        if (Math.abs(dx) + Math.abs(dy) > 3) moved = true;
        if (moved) {
          m.center = [drag[2] - dx / m.w / m.zoom, drag[3] - dy / m.h / m.zoom];
          constrainCenter(m);
          m.land = null;
          kick(m);
        }
        return;
      }
      setHover(m, hitSource(m, ev));
    });
    m.canvas.addEventListener("lostpointercapture", () => { drag = null; });
    m.canvas.addEventListener("pointerleave", () => setHover(m, null));
    m.canvas.addEventListener("click", (ev) => { if (!moved) select(hitSource(m, ev)); });
  }

  function constrainCenter(m) {
    const edge = 0.5 / m.zoom;
    m.center = m.center.map((v) => Math.min(1 - edge, Math.max(edge, v)));
  }

  function hitSource(m, ev) {
    const rect = m.canvas.getBoundingClientRect();
    let hit = null, nearest = 13;
    for (const s of m.sources.values()) {
      if (!shownSource(m, s)) continue;
      const [x, y] = sourcePos(m, s);
      const distance = Math.hypot(ev.clientX - rect.left - x, ev.clientY - rect.top - y);
      if (distance < nearest) { nearest = distance; hit = s.src; }
    }
    return hit;
  }

  function sizeCanvas(m) {
    const w = m.wrap.clientWidth, h = m.wrap.clientHeight, dpr = Math.min(2, window.devicePixelRatio || 1);
    if (!w || !h || (w === m.w && h === m.h && dpr === m.dpr)) return;
    m.w = w;
    m.h = h;
    m.dpr = dpr;
    m.canvas.width = Math.round(w * dpr);
    m.canvas.height = Math.round(h * dpr);
    m.land = null;
    kick(m);
  }

  function color(m, name) {
    if (!(name in m.colors)) m.colors[name] = getComputedStyle(m.canvas).getPropertyValue(name).trim() || "#888";
    return m.colors[name];
  }

  function worldPoint(lat, lon) {
    return [(lon + 180) / 360, (MAP_TOP - lat) / (MAP_TOP - MAP_BOTTOM)];
  }

  function proj(m, lat, lon) {
    const [x, y] = worldPoint(lat, lon);
    return [m.w * (0.5 + (x - m.center[0]) * m.zoom), m.h * (0.5 + (y - m.center[1]) * m.zoom)];
  }

  function sourcePos(m, s) {
    if (s.lat !== null) return proj(m, Math.max(MAP_BOTTOM, Math.min(MAP_TOP, s.lat)), s.lon);
    const hash = stableHash(s.src);
    return [12 + (hash % 97) / 96 * (m.w * 0.24), m.h - 11 - (hash % 6)];
  }
  function drawLand(m) {
    if (!landRings) landRings = LAND.map((ring) => ring.split(",").map(Number));
    const c = document.createElement("canvas");
    c.width = m.canvas.width;
    c.height = m.canvas.height;
    const g = c.getContext("2d");
    g.setTransform(m.dpr, 0, 0, m.dpr, 0, 0);
    g.globalAlpha = 0.42;
    g.strokeStyle = color(m, "--map-grid");
    g.lineWidth = 1;
    g.beginPath();
    for (let lon = -150; lon < 180; lon += 30) {
      const x = Math.round(proj(m, 0, lon)[0]) + 0.5;
      g.moveTo(x, 0);
      g.lineTo(x, m.h);
    }
    for (let lat = -30; lat <= 60; lat += 30) {
      const y = Math.round(proj(m, lat, 0)[1]) + 0.5;
      g.moveTo(0, y);
      g.lineTo(m.w, y);
    }
    g.stroke();
    g.globalAlpha = 1;
    g.beginPath();
    for (const ring of landRings) {
      for (let i = 0; i + 1 < ring.length; i += 2) {
        const [x, y] = proj(m, ring[i + 1] / 10, ring[i] / 10);
        if (i === 0) g.moveTo(x, y);
        else g.lineTo(x, y);
      }
      g.closePath();
    }
    g.fillStyle = color(m, "--map-land");
    g.fill();
    g.strokeStyle = color(m, "--map-coast");
    g.lineWidth = 0.75;
    g.lineJoin = "round";
    g.stroke();
    m.land = c;
  }

  function kick(m) {
    if (!m.raf && alive(m) && !document.hidden) m.raf = requestAnimationFrame((ts) => frame(m, ts));
  }

  function ageAlpha(m, s) {
    if (!s.last) return 0.42;
    const age = (m.lastOK - s.last.getTime()) / 60000;
    const [first, second] = MAP_AGE_MINUTES[m.win];
    return age < first ? 1 : age < second ? 0.73 : 0.45;
  }

  function traceMarker(g, s, x, y, r) {
    g.beginPath();
    if (s.judgement === "MALICIOUS") {
      g.moveTo(x, y - r);
      g.lineTo(x + r, y + r * 0.82);
      g.lineTo(x - r, y + r * 0.82);
      g.closePath();
    } else if (s.judgement === "SUSPICIOUS") {
      g.moveTo(x, y - r);
      g.lineTo(x + r, y);
      g.lineTo(x, y + r);
      g.lineTo(x - r, y);
      g.closePath();
    } else if (s.judgement === "BENIGN") {
      g.arc(x, y, r * 0.84, 0, 2 * Math.PI);
    } else {
      g.rect(x - r * 0.68, y - r * 0.68, r * 1.36, r * 1.36);
    }
  }

  // A quadratic curve from a source to the sensor, bowed upwards: [x, y, cx, cy, endX, endY].
  function pathCurve(m, s, sensor) {
    const [x, y] = sourcePos(m, s), [endX, endY] = sensor;
    return [x, y, (x + endX) / 2, (y + endY) / 2 - Math.min(m.h * 0.16, Math.hypot(endX - x, endY - y) * 0.26),
      endX, endY];
  }

  function curveAt(p, t) {
    const a = 1 - t, b = 2 * a * t;
    return [a * a * p[0] + b * p[2] + t * t * p[4], a * a * p[1] + b * p[3] + t * t * p[5]];
  }

  function drawPath(g, p) {
    g.beginPath();
    g.moveTo(p[0], p[1]);
    g.quadraticCurveTo(p[2], p[3], p[4], p[5]);
    g.stroke();
  }

  // A moving dot at share `head` of its trip, with a tapering trail `trail` long behind it.
  function drawDot(g, p, head, trail, r, alpha) {
    const tail = Math.max(0, head - trail);
    if (head - tail > 0.004) {
      for (let part = 0; part < 3; part++) {
        g.globalAlpha = alpha * (0.14 + 0.16 * part);
        g.lineWidth = r * (0.6 + 0.3 * part);
        g.beginPath();
        for (let i = 0; i <= 3; i++) {
          const [x, y] = curveAt(p, tail + (head - tail) * (part + i / 3) / 3);
          if (i === 0) g.moveTo(x, y);
          else g.lineTo(x, y);
        }
        g.stroke();
      }
    }
    const [x, y] = curveAt(p, head);
    g.globalAlpha = alpha;
    g.beginPath();
    g.arc(x, y, r, 0, 2 * Math.PI);
    g.fill();
  }

  // Brightness of a looping dot: the marker age bands (1, 0.73, 0.45) joined into one curve
  // that reaches MAP_LOOP_FLOOR at the window's edge.
  function loopAlpha(m, age) {
    const [first, second] = MAP_AGE_MINUTES[m.win].map((minutes) => minutes * 60000);
    const end = MAP_WINDOW_MS[m.win];
    if (age < first) return 1 - 0.27 * age / first;
    if (age < second) return 0.73 - 0.28 * (age - first) / (second - first);
    return Math.max(MAP_LOOP_FLOOR, 0.45 - (0.45 - MAP_LOOP_FLOOR) * (age - second) / (end - second));
  }

  // The colour of a source's marker, path and dots: its judgement, or neutral when untriaged.
  function judgedColor(m, s) {
    return color(m, lookup(MAP_JUDGEMENT_VAR, s.judgement, null) || "--unknown");
  }

  // Dots a path wants for its events in the window: 1 up to 3, 2 from 4, 3 from 8, 4 from 16,
  // and MAP_PATH_DOTS from 32.
  function pathDots(count) {
    return count < 4 ? 1 : Math.min(MAP_PATH_DOTS, Math.floor(Math.log2(count)));
  }

  // Draw arrivals and looping dots, advance each loop by the frame's elapsed time, and
  // return how many dots are in flight. Under the cap every active path keeps one dot before
  // any path gets more, newest first.
  function drawMotion(m, g, sensor, ts, dt) {
    const preview = m.mode === "preview";
    const radius = preview ? MAP_DOT_RADIUS[0] : m.mode === "wall" ? MAP_DOT_RADIUS[2] : MAP_DOT_RADIUS[1];
    const arriving = new Set();
    m.flights = m.flights.filter((f) => {
      if (ts - f.start < MAP_FLIGHT_MS) return true;
      m.laps.set(f.key, 0);
      return false;
    });
    let flying = 0;
    for (const f of m.flights) {
      arriving.add(f.key);
      const src = m.sources.get(f.src);
      if (!src || !shownSource(m, src) || m.off.has(f.service) || ts < f.start) continue;
      const head = (ts - f.start) / MAP_FLIGHT_MS;
      g.fillStyle = g.strokeStyle = judgedColor(m, src);
      drawDot(g, pathCurve(m, src, sensor), head, MAP_LOOP_TRAIL[0] * 1.4, radius * 1.3, 1);
      flying += 1;
    }
    const now = Date.now(), end = MAP_WINDOW_MS[m.win];
    const active = [];
    for (const loop of m.loops) {
      const age = Math.max(0, now - loop.t);
      const src = m.sources.get(loop.src);
      if (age > end || !src || !shownSource(m, src) || m.off.has(loop.service) || arriving.has(loop.key)) continue;
      active.push({ loop, src, age, dots: 0 });
    }
    // m.loops is newest first: one dot each while room is left, then the extras.
    let room = Math.max(0, flyingCap(m) - flying);
    for (const a of active) {
      if (!room) break;
      a.dots = 1;
      room -= 1;
    }
    for (const a of active) {
      if (!room) break;
      const extra = Math.min(room, pathDots(a.loop.count) - a.dots);
      if (extra > 0) {
        a.dots += extra;
        room -= extra;
      }
    }
    for (const { loop, src, age, dots } of active) {
      if (!dots) continue;
      const share = age / end;
      const trip = MAP_LOOP_FAST_MS + (MAP_LOOP_SLOW_MS - MAP_LOOP_FAST_MS) * share ** MAP_LOOP_EASE;
      // Progress accumulates per path, so a changing speed never moves a dot backwards.
      const lap = m.laps.has(loop.key) ? m.laps.get(loop.key) : stableHash(loop.key) / 10007;
      const lead = (lap + dt / trip) % 1;
      m.laps.set(loop.key, lead);
      const trail = MAP_LOOP_TRAIL[0] + (MAP_LOOP_TRAIL[1] - MAP_LOOP_TRAIL[0]) * share;
      const curve = pathCurve(m, src, sensor);
      g.fillStyle = g.strokeStyle = judgedColor(m, src);
      for (let k = 0; k < dots; k++) {
        const head = (lead + k / dots) % 1;
        const fade = Math.min(1, head / MAP_LOOP_FADE, (1 - head) / MAP_LOOP_FADE);
        drawDot(g, curve, head, trail, radius, loopAlpha(m, age) * fade);
      }
      flying += dots;
    }
    return flying;
  }

  function frame(m, ts) {
    m.raf = 0;
    if (!alive(m) || !m.w || document.hidden) return;
    if (!m.land) drawLand(m);
    const g = m.canvas.getContext("2d");
    g.setTransform(1, 0, 0, 1, 0, 0);
    g.clearRect(0, 0, m.canvas.width, m.canvas.height);
    g.drawImage(m.land, 0, 0);
    g.setTransform(m.dpr, 0, 0, m.dpr, 0, 0);
    const sensor = m.sensor?.placed ? proj(m, m.sensor.lat, m.sensor.lon) : [m.w - 29, m.h - 22];
    const dt = m.lastTs ? Math.min(100, Math.max(0, ts - m.lastTs)) : 0;
    m.lastTs = ts;
    if (m.unlocated) {
      g.fillStyle = color(m, "--map-water");
      g.fillRect(4, m.h - 37, m.w * 0.24 + 17, 34);
      g.strokeStyle = color(m, "--map-coast");
      g.strokeRect(4.5, m.h - 36.5, m.w * 0.24 + 17, 34);
      g.fillStyle = color(m, "--text-muted");
      g.font = "10px " + color(m, "--font-ui");
      g.fillText("Unlocated", 10, m.h - 24);
    }
    g.lineWidth = 1;
    for (const s of m.paths) {
      g.globalAlpha = ageAlpha(m, s) * 0.56;
      g.strokeStyle = judgedColor(m, s);
      drawPath(g, pathCurve(m, s, sensor));
    }
    g.lineCap = "round";
    const flying = m.paused || m.still ? 0 : drawMotion(m, g, sensor, ts, dt);
    g.lineCap = "butt";
    for (const s of m.sources.values()) {
      if (!shownSource(m, s)) continue;
      const [x, y] = sourcePos(m, s);
      const r = m.mode === "wall" ? MAP_MARKER_RADIUS[2] : m.mode === "preview" ? MAP_MARKER_RADIUS[0] : MAP_MARKER_RADIUS[1];
      const judged = lookup(MAP_JUDGEMENT_VAR, s.judgement, null);
      g.globalAlpha = ageAlpha(m, s);
      g.fillStyle = g.strokeStyle = color(m, judged || "--unknown");
      traceMarker(g, s, x, y, r);
      if (judged) g.fill();
      else { g.lineWidth = Math.min(1.8, r * 0.5); g.stroke(); }
      if (s.frameworks.length) {
        // A dashed ring, wider than the solid hover ring: a framework indicator match.
        g.globalAlpha = Math.max(0.8, ageAlpha(m, s));
        g.strokeStyle = color(m, "--signal");
        g.lineWidth = m.mode === "preview" ? 1.2 : 1.6;
        g.setLineDash(m.mode === "preview" ? [2, 2] : [3, 2.5]);
        g.beginPath();
        g.arc(x, y, r + (m.mode === "preview" ? 2.4 : m.mode === "wall" ? 4 : 3.2), 0, 2 * Math.PI);
        g.stroke();
        g.setLineDash([]);
      }
      if (s.src === m.hover || s.src === m.selected) {
        g.globalAlpha = 1;
        g.strokeStyle = color(m, "--text");
        g.lineWidth = 1.5;
        g.beginPath();
        g.arc(x, y, r + 3, 0, 2 * Math.PI);
        g.stroke();
      }
    }
    g.globalAlpha = 1;
    if (m.sensor) {
      const [x, y] = sensor;
      g.strokeStyle = g.fillStyle = color(m, "--accent");
      g.lineWidth = 1.2;
      g.beginPath();
      g.arc(x, y, 6, 0, 2 * Math.PI);
      g.stroke();
      g.beginPath();
      g.arc(x, y, 2, 0, 2 * Math.PI);
      g.fill();
      if (m.mode !== "preview") {
        g.font = "11px " + color(m, "--font-ui");
        g.textAlign = "center";
        const name = m.mode === "full" && !m.hide && m.sensor.label ? m.sensor.label : "Sensor";
        const caption = m.sensor.placed ? name : name + " · unplaced";
        const inset = Math.min(m.w / 2, g.measureText(caption).width / 2 + 4);
        g.fillText(caption, Math.min(m.w - inset, Math.max(inset, x)), Math.max(12, y - 11), m.w - 8);
        g.textAlign = "left";
      }
    }
    if (m.flyingNode) {
      const count = String(flying);
      if (m.flyingNode.textContent !== count) m.flyingNode.textContent = count;
    }
    if ((flying || m.flights.length) && !m.paused && !m.still) kick(m);
  }

  // ---- screen: rules --------------------------------------------------------------------

  const RULE_ID_RE = /^[a-z0-9][a-z0-9_.-]{1,63}$/;
  const RULE_KIND_LABEL = { indicator: "Indicator", behaviour: "Behaviour" };

  function viewRules(route, main) {
    setTitle("Rules");
    const actions = state.session.actions === true;
    const noticeBox = el("div", { attrs: { "aria-live": "polite" } });
    const lists = el("div");
    // Outside the polled part, so a refresh never clears an open preview.
    const bulkBox = section("Turn off shipped rules a rule source covers");
    main.append(pageHead("Shipped rules"),
      intro("The indicator and behaviour rules that ship with the sensor, and the indicators and behaviour " +
        "rules added in Settings (marked operator), with how many records matched each recently and which fetched rules " +
        "fired on the same records. A switch turns a rule on or off for triage and the behaviours command; " +
        "the rule file stays in place."),
      noticeBox);
    if (!actions) {
      main.append(el("p", "readonly-line",
        "Read-only. Change the switches in ", el("code", { text: "rule_choices.toml" }),
        " in the state directory, or restart the console with actions enabled."));
    }
    main.append(lists, bulkBox.node);
    const ctx = {
      actions,
      editable: false,
      sources: [],
      say: (level, ...kids) => noticeBox.replaceChildren(notice(level, ...kids)),
      reload: () => refreshView("manual"),
    };
    bulkBox.body.append(bulkForm(ctx));
    return {
      refresh: (kind) => fill(lists, () => apiGet(API.rules), (data) => drawRules(obj(data), ctx),
        kind !== "initial"),
    };
  }

  function drawRules(d, ctx) {
    ctx.editable = ctx.actions && d.writable === true;
    ctx.sources = arr(d.sources).filter((s) => typeof s === "string" && FEED_ID_RE.test(s));
    if (ctx.fillSources) ctx.fillSources(ctx.sources, ctx.editable);
    const out = [];
    if (str(d.error)) {
      out.push(notice("bad", "The rule choices file is refused (", el("span", { cls: "mono wrap", text: str(d.error) }),
        "). The shipped defaults apply and the switches are read-only until it is fixed or removed."));
    }
    const sections = obj(d.sections);
    for (const [key, label] of [["indicators", "[indicators]"], ["behaviours", "[behaviours]"]]) {
      if (sections[key] === false) {
        out.push(notice("warn", label + " is off in config.ini: these rules do not run whatever their switch says."));
      }
    }
    const items = arr(d.rules).map(obj)
      .filter((r) => (r.kind === "indicator" || r.kind === "behaviour") && typeof r.id === "string" && RULE_ID_RE.test(r.id));
    for (const kind of ["indicator", "behaviour"]) {
      const mine = items.filter((r) => r.kind === kind);
      const box = section(kind === "indicator" ? "Indicators" : "Behaviour rules", { flush: true });
      box.body.append(mine.length ? ruleTable(mine, ctx) : empty("None shipped."));
      out.push(box.node);
    }
    out.push(el("p", { cls: "muted", text: "Counts are records of the last " + num(d.days) + " days (" +
      num(d.records_read) + " read" + (d.records_cut === true ? ", cut at the reading limit" : "") + ")." }));
    return out;
  }

  function ruleDomId(r, part) {
    return "rule-" + r.kind + "-" + r.id.replace(/\./g, "_") + "-" + part;
  }

  function coveredText(r) {
    const covered = arr(r.covered_by).map(obj);
    const tech = arr(r.technique_sources).map(obj);
    if (!covered.length && !tech.length) return el("span", { cls: "faint", text: "-" });
    const box = el("div", "stack");
    for (const c of covered) {
      const author = str(c.author) ? " (by " + str(c.author) + ")" : "";
      box.append(el("span", null, mono(str(c.signal)), " ", el("span", { text: str(c.title) + author }),
        el("span", { cls: "muted", text: ", " + plural(c.records, "record", "records") })));
    }
    if (typeof r.covered_by_more === "number" && r.covered_by_more > 0) {
      box.append(el("span", { cls: "faint", text: "and " + num(r.covered_by_more) + " more" }));
    }
    for (const t of tech) {
      box.append(el("span", { cls: "muted" }, "Same technique: ", mono(str(t.technique)), " in ",
        mono(str(t.source)), ", " + plural(t.records, "record", "records")));
    }
    return box;
  }

  function ruleTable(items, ctx) {
    const columns = [{ label: "Rule" }, { label: "Kind" }, { label: "Class" }, { label: "Techniques" },
      { label: "On" }, { label: "Recent records", num: true }, { label: "Also covered by" }];
    const rows = items.map((r) => {
      const nameNode = el("strong", { text: str(r.name) || r.id, attrs: { id: ruleDomId(r, "name") } });
      // A rule from one of the operator's files (Settings, Indicators or Behaviour rules) is
      // marked as such.
      const cell = el("div", "stack", el("div", null, nameNode, " ", el("span", { cls: "muted mono", text: r.id }),
        r.origin === "operator" ? el("span", { cls: "tag tag-operator", text: "operator" }) : null),
        str(r.inactive) ? el("span", { cls: "faint", text: "Waiting for its data file: " + str(r.inactive) }) : null);
      const sw = el("input", { attrs: { type: "checkbox", role: "switch", "aria-labelledby": ruleDomId(r, "name") } });
      sw.checked = r.on === true;
      sw.disabled = !ctx.editable;
      sw.addEventListener("change", () => switchRule(r, sw, ctx));
      const changed = typeof r.chosen === "boolean" && r.chosen !== r.default_on;
      const onCell = el("label", "feed-switch", sw,
        el("span", { cls: "muted", attrs: { "aria-hidden": "true" }, text: r.on === true ? "On" : "Off" }),
        changed ? el("span", { cls: "faint", text: " (shipped " + (r.default_on === true ? "on" : "off") + ")" }) : null);
      const techniques = arr(r.techniques).filter((t) => typeof t === "string");
      return { cells: [cell, el("div", "stack", el("span", { text: lookup(RULE_KIND_LABEL, r.kind, r.kind) }),
        el("span", { cls: "faint", text: str(r.type) })),
      str(r.class) || el("span", { cls: "faint", text: "-" }),
      techniques.length ? el("span", { cls: "mono", text: techniques.join(", ") }) : el("span", { cls: "faint", text: "-" }),
      onCell, num(r.records), coveredText(r)] };
    });
    return table(columns, rows);
  }

  async function switchRule(r, sw, ctx) {
    const on = sw.checked;
    const name = str(r.name) || r.id;
    sw.disabled = true;
    try {
      await apiPost(API.rulesSwitch, { kind: r.kind, id: r.id, on: on });
      ctx.say("ok", name + (on ? " is on." : " is off.") + " Triage uses it from its next run.");
    } catch (err) {
      if (err.status === 401) return;
      sw.checked = !on;
      ctx.say("bad", "Turning " + name + (on ? " on" : " off") + " was refused: ",
        el("span", { cls: "mono wrap", text: err.message }));
    }
    await ctx.reload();
  }

  // The bulk action: choose a source and a minimum, preview the list, confirm, apply.
  function bulkForm(ctx) {
    const source = el("select", { attrs: { name: "source", id: "rules-bulk-source" } });
    const min = el("input", { attrs: { type: "number", name: "min_records", id: "rules-bulk-min", min: "1",
      max: "10000", value: "5" } });
    const days = el("input", { attrs: { type: "number", name: "days", id: "rules-bulk-days", min: "1",
      max: "30", value: "7" } });
    const go = button("Preview", () => runPreview(), "btn-small");
    const result = el("div", { attrs: { "aria-live": "polite" } });
    const node = el("div", "stack",
      el("p", { cls: "muted", text: "A shipped rule is covered when every record of the window it matched, and at " +
        "least the minimum, also has a match of a rule from the source. Each can be turned back on with its switch." }),
      el("div", "rules-bulk-fields",
        el("label", "field", el("span", { text: "Rule source" }), source),
        el("label", "field", el("span", { text: "Minimum records" }), min),
        el("label", "field", el("span", { text: "Days" }), days), go),
      result);
    ctx.fillSources = (sources, editable) => {
      const keep = source.value;
      source.replaceChildren(...sources.map((s) => el("option", { attrs: { value: s }, text: s })));
      if (sources.includes(keep)) source.value = keep;
      go.disabled = !editable || !sources.length;
    };
    go.disabled = true;

    async function runPreview() {
      const params = { source: source.value, min_records: String(min.value), days: String(days.value) };
      result.replaceChildren(el("p", { cls: "muted", text: "Reading records..." }));
      let p = null;
      try {
        p = obj(await apiGet(API.rulesCovered, params));
      } catch (err) {
        if (err.status === 401) return;
        result.replaceChildren(notice("bad", "The preview was refused: ", el("span", { cls: "mono wrap", text: err.message })));
        return;
      }
      const list = arr(p.rules).map(obj).filter((r) => typeof r.id === "string" && RULE_ID_RE.test(r.id));
      const cut = p.records_cut === true;
      const cutNote = cut ? notice("warn", "Only " + plural(p.records_read, "record", "records") +
        " of the window were read (the reading limit was reached), so this list may be incomplete " +
        "and cannot be applied. Preview with fewer days.") : null;
      if (!list.length) {
        result.replaceChildren(...[cutNote, empty("No shipped rule that is on is covered by " + str(p.source) +
          " with these settings.")].filter(Boolean));
        return;
      }
      const rows = list.map((r) => ({ cells: [el("span", null, el("strong", { text: str(r.name) || r.id }), " ",
        el("span", { cls: "muted mono", text: r.id })), lookup(RULE_KIND_LABEL, r.kind, r.kind), num(r.records)] }));
      const listTable = table([{ label: "Would turn off" }, { label: "Kind" }, { label: "Records", num: true }], rows);
      const apply = button("Turn these off", () => openConfirm(apply, {
        title: "Turn off " + plural(list.length, "shipped rule", "shipped rules") + " covered by " + str(p.source) + "?",
        rows: [["Source", mono(str(p.source))], ["Minimum records", num(p.min_records)], ["Days", num(p.days)]],
        note: "One audited change. Each rule can be turned back on with its switch; nothing is deleted.",
        confirmLabel: "Turn off",
        danger: true,
        onConfirm: async () => {
          try {
            const out = obj(await apiPost(API.rulesBulk, { source: p.source, min_records: p.min_records,
              days: p.days, preview_hash: p.preview_hash }));
            result.replaceChildren(notice("ok", "Turned off " + plural(out.turned_off, "shipped rule", "shipped rules") + "."));
          } catch (err) {
            if (err.status === 401) return;
            result.replaceChildren(notice("bad", "Turning them off was refused: ", el("span", { cls: "mono wrap", text: err.message })));
          }
          await ctx.reload();
        },
      }), "btn-small btn-danger");
      apply.disabled = !ctx.editable || cut;
      result.replaceChildren(...[cutNote, listTable, apply].filter(Boolean));
    }
    return node;
  }

  // ---- screen: feeds --------------------------------------------------------------------

  const FEED_KIND_LABEL = { address: "Addresses", hash: "File hashes", domain: "Domains", url: "URLs",
    sigma: "Sigma rules", yara: "YARA rules", stix: "STIX indicators" };
  const FEED_FORMAT_LABEL = { lines: "One per line", csv: "CSV", json: "JSON", jsonl: "JSON lines",
    file: "One rule file", archive: "Archive of rule files (zip or tar.gz)", folder: "Local folder of rule files",
    taxii: "TAXII 2.1 collection (STIX)" };
  const FEED_RULE_KINDS = ["sigma", "yara", "stix"];
  const FEED_RULE_FORMATS = ["file", "archive", "folder", "taxii"];
  const FEED_TEXT_FIELDS = ["name", "id", "url", "path", "column", "list_path", "value_path", "key_header",
    "key_prefix", "secret_env", "secret_file"];

  // What a rule source's row or test shows for the files left out: "reason: count" pairs.
  function leftOutText(left) {
    const parts = Object.entries(obj(left)).map(([reason, n]) => str(reason) + ": " + num(n));
    return parts.length ? parts.join(", ") : "none";
  }

  function viewFeeds(route, main) {
    setTitle("Feeds");
    const actions = state.session.actions === true;
    const noticeBox = el("div", { attrs: { "aria-live": "polite" } });
    const lists = el("div");
    // Outside the polled part, so a refresh never clears a test result or the form.
    const testBox = el("div", { cls: "feed-test", attrs: { "aria-live": "polite" } });
    const add = section("Add a custom feed");
    main.append(pageHead("Threat feeds"),
      intro("Lists of known-bad addresses and file hashes this sensor fetches on a schedule and checks " +
        "sources and captured files against. A match shows on the record and in the Records Feeds filter; it " +
        "changes no judgement and no blocklist. Rule sources (Sigma, YARA, STIX) bring rule files " +
        "instead of a list; they are stored on the sensor and only their counts are shown here."), noticeBox);
    if (!actions) {
      main.append(el("p", "readonly-line",
        "Read-only. Change feeds in ", el("code", { text: "feeds.toml" }), " in the state directory, " +
        "or restart the console with actions enabled."));
    }
    main.append(lists, testBox, add.node);
    // Why the form below cannot be used, from the server's add_form; empty while it can.
    const addNotice = el("div", { cls: "feed-add-notice", attrs: { "aria-live": "polite" } });
    const ctx = {
      actions,
      editable: false,
      addNotice,
      testBox,
      say: (level, ...kids) => noticeBox.replaceChildren(notice(level, ...kids)),
      reload: () => refreshView("manual"),
      form: null,
    };
    ctx.form = feedForm(ctx);
    ctx.form.setEnabled(false);       // until the first answer says the file can be changed
    add.body.append(addNotice,
      el("p", { cls: "muted", text: "Sigma, YARA and STIX rules are added here as rule sources: choose the " +
        "kind sigma, yara or stix, and a file, archive, folder or taxii format." }),
      ctx.form.node);
    return {
      refresh: (kind) => {
        // A background refresh redraws the lists; it waits while a key name is being typed.
        if (kind === "poll" && lists.querySelector("form")) return Promise.resolve(true);
        return fill(lists, () => apiGet(API.feeds), (data) => drawFeeds(obj(data), ctx), kind !== "initial");
      },
    };
  }

  // What each reason the add form cannot be used means, and what turns it on
  // (agents/ui/feedscreen.py ADD_FORM_REASONS).
  const ADD_FORM_REASON_TEXT = {
    actions_off: "This console runs read-only ([ui] actions is off). Restart it with actions on: --actions, " +
      "or docker-compose.ui-actions.yml under compose.",
    feeds_unreadable: "[feeds] in config.ini cannot be read: ",
    feeds_off: "Threat feeds are off. Set enabled = true under [feeds] in config.ini and restart the console.",
    catalog_missing: "The feed catalog file is missing. Remove [feeds] catalog from config.ini to use the catalog " +
      "that ships with Winnie, or point it at that file, and restart the console.",
    catalog_refused: "The feed catalog is refused (the reason is above). Fix the file and reload this screen.",
    feed_file_refused: "The feed file (feeds.toml in the state directory) is refused (the reason is above). " +
      "Fix it by hand and reload this screen.",
  };

  // The notice above the add form: every reason it cannot be used, or nothing.
  function addFormNotice(form, d) {
    if (form.usable === true) return null;
    const reasons = arr(form.reasons).filter((r) => lookup(ADD_FORM_REASON_TEXT, r, null));
    if (!reasons.length) return null;
    return notice("warn", el("p", { text: "Adding a feed or rule source is not available here:" }),
      el("ul", null, reasons.map((r) => el("li", null, lookup(ADD_FORM_REASON_TEXT, r, ""),
        r === "feeds_unreadable" ? str(d.error) + ". Fix it and restart the console." : null))));
  }

  // The rule the server applies to a key name set from the console (agents/ui/feedscreen.py).
  function keyRuleText(keyFiles) {
    return "A variable named WINNIE_FEED_ and capitals, digits or _" +
      (keyFiles ? ", or a file inside [feeds] secret_dir." : ". Key files need [feeds] secret_dir, which is not set.");
  }

  // The rule the server applies to a rule folder set from the console.
  function folderRuleText(folders) {
    return folders ? "An absolute path to a folder inside [feeds] rules_dir."
      : "Rule folders need [feeds] rules_dir, which is not set.";
  }

  function drawFeeds(d, ctx) {
    ctx.keyFiles = d.key_files === true;
    ctx.form.setKeyRule(keyRuleText(ctx.keyFiles));
    ctx.form.setFolderRule(folderRuleText(d.rule_folders === true));
    ctx.editable = ctx.actions && d.writable === true;
    ctx.form.setEnabled(ctx.editable);
    setKids(ctx.addNotice, addFormNotice(obj(d.add_form), d));
    const out = [];
    if (d.available === false) {
      out.push(notice("bad", "The [feeds] settings in config.ini cannot be read (" + str(d.error) +
        "). This screen is read-only until they are fixed."));
    } else if (d.enabled !== true) {
      out.push(notice("warn", "Threat feeds are off. Set enabled = true under [feeds] in config.ini " +
        "and restart; until then the catalog is shown read-only."));
    }
    if (d.available !== false && str(d.error)) {
      out.push(notice("bad", el("span", { cls: "wrap", text: str(d.error) })));
    }
    const all = arr(d.feeds).map(obj).filter((f) => typeof f.id === "string" && FEED_ID_RE.test(f.id));
    const limits = obj(d.limits);
    const catalog = section("Catalog", { flush: true });
    const catalogItems = all.filter((f) => f.custom !== true);
    append(catalog.body, [catalogItems.length ? feedTable(catalogItems, ctx, false)
      : empty("The catalog lists no feeds.")]);
    const customs = section("Custom feeds", { flush: true, extra: el("span", { cls: "muted",
      text: num(limits.custom) + " of " + num(limits.max_custom) }) });
    const customItems = all.filter((f) => f.custom === true);
    append(customs.body, [customItems.length ? feedTable(customItems, ctx, true)
      : empty("No custom feeds. Add one below with an https address the sensor can reach.")]);
    out.push(catalog.node, customs.node);
    if (typeof limits.on === "number" && typeof limits.max_on === "number") {
      out.push(el("p", { cls: "muted", text: num(limits.on) + " of at most " + num(limits.max_on) +
        " feeds are on ([feeds] max_feeds). Feeds are fetched by the scheduled run, not by this console." }));
    }
    return out;
  }

  // Element ids for one feed's labels, from an id the caller checked against FEED_ID_RE.
  function feedDomId(id, part) {
    return "feed-" + id + "-" + part;
  }

  // The terms page as a link that opens in a new tab, when the value is a plain https URL
  // with no credentials; otherwise it is shown as text.
  function termsLink(value) {
    const text = str(value);
    if (!text) return null;
    let u = null;
    try {
      u = new URL(text);
    } catch (err) {
      u = null;
    }
    if (!u || u.protocol.slice(0, -1) !== "https" || u.username || u.password) {
      return el("span", { cls: "mono wrap faint", text: text });
    }
    const a = el("a", { attrs: { href: u.href, target: "_blank", rel: "noopener noreferrer" }, text: "Terms" });
    return a;
  }

  function secretText(f) {
    if (f.needs_key !== true) return el("span", { cls: "faint", text: "Not needed" });
    if (str(f.secret_env)) return el("span", null, el("span", { cls: "muted", text: "variable " }), mono(f.secret_env));
    if (str(f.secret_file)) return el("span", null, el("span", { cls: "muted", text: "file " }), mono(f.secret_file));
    return el("span", { cls: "faint", text: "No key named" });
  }

  function feedTable(items, ctx, custom) {
    const columns = [{ label: "Feed" }, { label: "Kind" }, { label: "On" }, { label: "Key" },
      { label: "Last fetch" }, { label: "Entries or files", num: true }, { label: "Next run" },
      { label: "Last error" }, { label: "" }];
    let wrap = null;
    const rows = items.map((f) => {
      const id = f.id;
      const nameNode = el("strong", { text: str(f.name) || id, attrs: { id: feedDomId(id, "name") } });
      const credit = str(f.attribution) ? el("div", { cls: "faint", text: str(f.attribution) }) : null;
      const where = str(f.path) || str(f.url);
      const feedCell = el("div", "stack feed-name", el("div", null, nameNode, " ", el("span", { cls: "muted mono", text: id })),
        custom ? el("div", { cls: "mono wrap faint", text: where }) : null,
        credit, termsLink(f.terms_url));
      const sw = el("input", { attrs: { type: "checkbox", role: "switch", "aria-labelledby": feedDomId(id, "name") } });
      sw.checked = f.on === true;
      sw.disabled = !ctx.editable;
      sw.addEventListener("change", () => switchFeed(f, sw, ctx));
      const onCell = el("label", "feed-switch", sw,
        el("span", { cls: "muted", attrs: { "aria-hidden": "true" }, text: f.on === true ? "On" : "Off" }));
      const keyCell = el("div", "stack", secretText(f));
      if (f.needs_key === true && ctx.editable) {
        keyCell.append(button("Name the key", () => keyForm(f, keyCell, ctx), "btn-small btn-link"));
      }
      const stale = f.stale === true ? badge("stale", "st-bad") : null;
      const fetched = el("span", null, timeNode(f.last_fetch, "Never"), stale ? " " : null, stale);
      const next = f.on === true ? timeNode(f.next_run, "At the next run") : el("span", { cls: "faint", text: "-" });
      const lastError = str(f.last_error) ? el("span", { cls: "mono wrap feed-error", text: str(f.last_error) })
        : el("span", { cls: "faint", text: "-" });
      const tools = el("div", "stack");
      const test = button("Test", () => runFeedTest({ id: id }, str(f.name) || id, ctx.testBox, test, ctx),
        "btn-small");
      test.id = feedDomId(id, "test");
      test.setAttribute("aria-labelledby", feedDomId(id, "test") + " " + feedDomId(id, "name"));
      test.disabled = !ctx.editable;
      tools.append(test);
      if (custom) {
        const remove = button("Remove", () => openConfirm(wrap, {
          title: "Remove the custom feed " + (str(f.name) || id) + "?",
          rows: [["Id", mono(id)], [str(f.path) ? "Folder" : "Address", el("span", { cls: "mono wrap", text: where })]],
          note: f.rule === true ? "It is taken out of feeds.toml. The scheduled fetch then drops its stored rule files."
            : "It is taken out of feeds.toml. The scheduled fetch then drops its entries from the store.",
          confirmLabel: "Remove",
          danger: true,
          onConfirm: () => removeFeed(f, ctx),
        }), "btn-small btn-danger");
        remove.id = feedDomId(id, "remove");
        remove.setAttribute("aria-labelledby", feedDomId(id, "remove") + " " + feedDomId(id, "name"));
        remove.disabled = !ctx.editable;
        tools.append(remove);
      }
      const count = f.rule === true
        ? el("div", "stack", el("span", { text: plural(f.files, "file", "files") }),
          el("span", { cls: "faint", text: "left out: " + leftOutText(f.left_out) }))
        : num(f.entries);
      const kindCell = f.rule === true
        ? el("div", "stack", el("span", { text: str(lookup(FEED_KIND_LABEL, f.kind, f.kind)) }),
          el("span", { cls: "faint", text: str(lookup(FEED_FORMAT_LABEL, f.format, f.format)) }),
          titlesSwitch(f, ctx))
        : str(lookup(FEED_KIND_LABEL, f.kind, f.kind));
      return { cells: [feedCell, kindCell, onCell, keyCell, fetched, count, next, lastError, tools] };
    });
    wrap = table(columns, rows);
    return wrap;
  }

  // A rule source's "show titles" switch: off shows each rule's id in place of its title,
  // with no author, everywhere the sensor shows or sends a match.
  function titlesSwitch(f, ctx) {
    const box = el("input", { attrs: { type: "checkbox", id: feedDomId(f.id, "titles") } });
    box.checked = f.show_titles !== false;
    box.disabled = !ctx.editable;
    box.addEventListener("change", async () => {
      const show = box.checked;
      const name = str(f.name) || f.id;
      box.disabled = true;
      try {
        await apiPost(API.feedTitles, { id: f.id, show_titles: show });
        ctx.say("ok", show ? name + " shows its rule titles." :
          name + " shows rule ids in place of titles and no author.");
      } catch (err) {
        if (err.status === 401) return;
        box.checked = !show;
        ctx.say("bad", "Changing the titles of " + name + " was refused: ",
          el("span", { cls: "mono wrap", text: err.message }));
      }
      await ctx.reload();
    });
    return el("label", "feed-titles", box, el("span", { cls: "muted", text: " Show rule titles" }));
  }

  async function switchFeed(f, sw, ctx) {
    const on = sw.checked;
    const name = str(f.name) || f.id;
    if (on && f.needs_key === true && !str(f.secret_env) && !str(f.secret_file)) {
      sw.checked = false;
      ctx.say("warn", name + " needs a key. Name the environment variable or file that holds it first.");
      return;
    }
    sw.disabled = true;
    try {
      await apiPost(API.feedSwitch, { id: f.id, on: on });
      ctx.say("ok", name + (on ? " is on. The next scheduled fetch downloads it." :
        " is off. The next scheduled fetch drops its entries."));
    } catch (err) {
      if (err.status === 401) return;
      sw.checked = !on;
      ctx.say("bad", "Turning " + name + (on ? " on" : " off") + " was refused: ",
        el("span", { cls: "mono wrap", text: err.message }));
    }
    await ctx.reload();
  }

  // A small inline form for a keyed feed's secret: an environment variable name or a file
  // path. The key itself is never typed here.
  function keyForm(f, after, ctx) {
    if (after.querySelector("form")) return;
    const kind = el("select", { attrs: { name: "where" } },
      el("option", { attrs: { value: "secret_env" }, text: "Environment variable" }),
      el("option", { attrs: { value: "secret_file" }, text: "Secret file" }));
    const value = el("input", { attrs: { type: "text", name: "value", autocomplete: "off", spellcheck: "false",
      maxlength: "1024" } });
    const msg = el("p", { cls: "field-error", attrs: { role: "status" } });
    const rule = el("p", { cls: "faint field-hint", text: keyRuleText(ctx.keyFiles === true) });
    const form = el("form", "feed-key-form",
      el("label", "field", el("span", { text: "Where the key is" }), kind),
      el("label", "field", el("span", { text: "Name or path (not the key)" }), value),
      rule,
      el("div", "confirm-buttons",
        el("button", { cls: "btn btn-small btn-primary", attrs: { type: "submit" }, text: "Save" }),
        button("Cancel", () => form.remove(), "btn-small")), msg);
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const body = { id: f.id, on: f.on === true };
      body[kind.value === "secret_file" ? "secret_file" : "secret_env"] = value.value.trim();
      msg.textContent = "Saving...";
      try {
        await apiPost(API.feedSwitch, body);
        ctx.say("ok", "The key name for " + (str(f.name) || f.id) + " is saved.");
        await ctx.reload();
      } catch (err) {
        if (err.status === 401) return;
        msg.textContent = err.message;
      }
    });
    after.append(form);
    value.focus();
  }

  async function removeFeed(f, ctx) {
    const name = str(f.name) || f.id;
    try {
      await apiPost(API.feedRemove, { id: f.id });
      ctx.say("ok", "Removed the custom feed " + name + ".");
    } catch (err) {
      if (err.status === 401) return;
      ctx.say("bad", "Removing " + name + " was refused: ", el("span", { cls: "mono wrap", text: err.message }));
    }
    await ctx.reload();
  }

  // Runs one test (a stored feed by id, or an unsaved definition) and shows the counts and
  // the samples in `box`. The server limits how often; its refusal is shown as given.
  async function runFeedTest(body, label, box, control, ctx) {
    control.disabled = true;
    box.replaceChildren(el("p", { cls: "muted", text: "Testing " + label + "..." }));
    try {
      const res = obj(await apiPost(API.feedTest, body));
      if (res.ok === true && res.rule === true) {
        // Winnie's names for the kept files and their sizes; no rule text is sent.
        const kept = arr(res.kept).map((k) => str(obj(k).name) + " (" + plural(obj(k).bytes, "byte", "bytes") + ")");
        box.replaceChildren(notice("ok",
          el("div", { text: "Test of " + label + ": " + plural(res.files, "rule file", "rule files") +
            " kept. Left out: " + leftOutText(res.left_out) + ". Nothing was saved." }),
          kept.length ? el("div", null, el("div", { cls: "label", text: "Kept files" }),
            el("ul", "feed-samples", kept.map((s) => el("li", { cls: "mono wrap", text: s })))) : null));
      } else if (res.ok === true) {
        const samples = arr(res.samples).map(str);
        box.replaceChildren(notice("ok",
          el("div", { text: "Test of " + label + ": " + plural(res.entries, "entry", "entries") + ", " +
            num(res.dropped) + " dropped. Nothing was saved." }),
          samples.length ? el("div", null, el("div", { cls: "label", text: "Samples" }),
            el("ul", "feed-samples", samples.map((s) => el("li", { cls: "mono wrap", text: s })))) : null));
      } else {
        box.replaceChildren(notice("warn", "Test of " + label + " failed: ",
          el("span", { cls: "mono wrap", text: str(res.error) })));
      }
    } catch (err) {
      if (err.status === 401) return;
      box.replaceChildren(notice("bad", "Test of " + label + " was refused: ",
        el("span", { cls: "mono wrap", text: err.message })));
      if (err.field && ctx.form) ctx.form.showError(err.field, err.message);
    } finally {
      control.disabled = !ctx.editable;
    }
  }

  // The "Add a custom feed" form. Built once per visit, outside the polled list, so typing
  // survives a refresh. Every value is checked again by the server, whose messages are shown
  // next to the field they name.
  function feedForm(ctx) {
    const errors = {};
    const inputs = {};
    // The label names the field; the hint and the server's message describe it. Ids come
    // from the fixed field names above.
    const fieldNode = (name, label, control, hint) => {
      const base = "feed-form-" + name;
      inputs[name] = control;
      control.id = base;
      const err = el("p", { cls: "field-error", attrs: { id: base + "-error" } });
      err.hidden = true;
      errors[name] = err;
      control.setAttribute("aria-describedby", (hint ? base + "-hint " : "") + base + "-error");
      return el("div", "field", el("label", { attrs: { for: base }, text: label }), control,
        hint ? el("span", { cls: "faint field-hint", attrs: { id: base + "-hint" }, text: hint }) : null, err);
    };
    const text = (name, label, max, hint, wide) => fieldNode(name, label,
      el("input", { cls: wide ? "wide" : "", attrs: { type: "text", name: name, autocomplete: "off",
        spellcheck: "false", maxlength: String(max) } }), hint);
    const number = (name, label, value, min, max, hint) => {
      // The default is the attribute, so the form's reset puts it back.
      const i = el("input", { attrs: { type: "number", name: name, min: String(min), max: String(max), step: "1",
        value: String(value) } });
      return fieldNode(name, label, i, hint);
    };
    const select = (name, label, table) => fieldNode(name, label, el("select", { attrs: { name: name } },
      Object.keys(table).map((k) => el("option", { attrs: { value: k }, text: table[k] }))));
    const check = (name, label) => {
      const box = el("input", { attrs: { type: "checkbox", name: name } });
      inputs[name] = box;
      return el("label", "field field-check", box, el("span", { text: label }));
    };

    const keyRule = el("p", { cls: "faint field-hint feed-key-rule", text: keyRuleText(false) });
    const csvOnly = el("div", "feed-form-row",
      text("column", "Column (number from 0, or a header name)", 64),
      check("has_header", "The first row is a header"));
    const jsonOnly = el("div", "feed-form-row",
      text("list_path", "List path (JSON)", 200, "Dotted path to the list, empty for the top level"),
      text("value_path", "Value path", 200, "Dotted path to the value in each item"));
    const fieldset = el("fieldset", "feed-form-fields",
      el("legend", { cls: "visually-hidden", text: "Custom feed" }),
      el("div", "feed-form-row",
        text("name", "Name", 120),
        text("id", "Id (optional)", 48, "Lower-case letters, digits, - and _; made from the name when empty"),
        text("url", "Address", 2048, "An https address on port 443, without a query string", true),
        text("path", "Rule folder", 1024, folderRuleText(false), true)),
      el("div", "feed-form-row",
        select("format", "Format", FEED_FORMAT_LABEL),
        select("kind", "Holds", FEED_KIND_LABEL),
        number("interval_minutes", "Fetch every (minutes)", 60, 60, 10080, "At least 60"),
        number("expires_hours", "Stale after (hours)", 24, 1, 2160, "At least two fetch intervals")),
      csvOnly, jsonOnly,
      el("div", "feed-form-row",
        text("key_header", "Key header (keyed feeds only)", 64, "For example X-Api-Key"),
        text("key_prefix", "Key prefix", 16, "For example Bearer and a space"),
        text("secret_env", "Key environment variable", 128, "The variable's name, not the key"),
        text("secret_file", "or key file", 1024, "An absolute path, not the key")),
      keyRule,
      el("div", "feed-form-row", check("enabled", "Turn it on when added")));
    const status = el("div", { attrs: { "aria-live": "polite" } });
    const testBox = el("div", { cls: "feed-test", attrs: { "aria-live": "polite" } });
    const testButton = button("Test", () => {
      clearErrors();
      runFeedTest({ feed: collect() }, "the new feed", testBox, testButton, ctx);
    }, "btn-small");
    const submit = el("button", { cls: "btn btn-primary", attrs: { type: "submit" }, text: "Add feed" });
    const form = el("form", { cls: "feed-form", attrs: { "aria-label": "Add a custom feed" } },
      fieldset, el("div", "confirm-buttons", submit, testButton), status, testBox);

    // A rule format takes a rule kind and a list format a list kind; the kind list follows
    // the format, and a folder takes a path instead of an address.
    function showFormat() {
      const fmt = inputs.format.value;
      const rule = FEED_RULE_FORMATS.includes(fmt);
      csvOnly.hidden = fmt !== "csv";
      jsonOnly.hidden = fmt !== "json" && fmt !== "jsonl";
      errors.list_path.parentElement.hidden = fmt !== "json";
      errors.url.parentElement.hidden = fmt === "folder";
      errors.path.parentElement.hidden = fmt !== "folder";
      for (const opt of inputs.kind.options) {
        const fits = FEED_RULE_KINDS.includes(opt.value) === rule &&
          (fmt !== "taxii" || opt.value === "stix");
        opt.hidden = !fits;
        opt.disabled = !fits;
      }
      if (inputs.kind.selectedOptions[0] && inputs.kind.selectedOptions[0].disabled) {
        const first = Array.from(inputs.kind.options).find((o) => !o.disabled);
        if (first) inputs.kind.value = first.value;
      }
    }
    inputs.format.addEventListener("change", showFormat);
    showFormat();

    function clearErrors() {
      for (const name of Object.keys(errors)) {
        errors[name].hidden = true;
        errors[name].textContent = "";
        inputs[name].removeAttribute("aria-invalid");
      }
      status.replaceChildren();
    }

    function showError(name, message) {
      if (Object.prototype.hasOwnProperty.call(errors, name)) {
        errors[name].textContent = message;
        errors[name].hidden = false;
        inputs[name].setAttribute("aria-invalid", "true");
        if (errors[name].parentElement.parentElement.hidden) errors[name].parentElement.parentElement.hidden = false;
        inputs[name].focus();
      } else {
        status.replaceChildren(notice("bad", el("span", { cls: "wrap", text: message })));
      }
    }

    // The request body: trimmed text, whole numbers, and only the fields this format uses.
    function collect() {
      const fmt = inputs.format.value;
      const body = {};
      for (const name of FEED_TEXT_FIELDS) {
        // A key prefix keeps its trailing space ("Bearer "); everything else is trimmed.
        const raw = inputs[name].value;
        const value = name === "key_prefix" ? raw.replace(/^\s+/, "") : raw.trim();
        if (value.trim()) body[name] = value;
      }
      body.format = fmt;
      body.kind = inputs.kind.value;
      for (const name of ["interval_minutes", "expires_hours"]) {
        const n = Number.parseInt(inputs[name].value, 10);
        if (Number.isFinite(n)) body[name] = n;
      }
      if (fmt !== "csv") delete body.column;
      else if (/^\d{1,4}$/.test(body.column || "")) body.column = Number(body.column);
      if (fmt === "csv" && inputs.has_header.checked) body.has_header = true;
      if (fmt !== "json") delete body.list_path;
      if (fmt !== "json" && fmt !== "jsonl") delete body.value_path;
      if (fmt === "folder") delete body.url;
      else delete body.path;
      if (inputs.enabled.checked) body.enabled = true;
      return body;
    }

    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearErrors();
      const body = collect();
      submit.disabled = true;
      status.replaceChildren(el("p", { cls: "muted", text: "Adding..." }));
      try {
        const res = obj(await apiPost(API.feedAdd, body));
        status.replaceChildren(notice("ok", "Added " + (body.name || str(res.id)) +
          (res.on === true ? "; it is on." : "; it is off until you turn it on.")));
        form.reset();
        showFormat();
        await ctx.reload();
      } catch (err) {
        if (err.status === 401) return;
        if (err.field) showError(err.field, err.message);
        else status.replaceChildren(notice("bad", "The feed was not added: ", el("span", { cls: "wrap", text: err.message })));
      } finally {
        submit.disabled = !ctx.editable;
      }
    });

    return {
      node: form,
      showError,
      setKeyRule: (text) => {
        keyRule.textContent = text;
      },
      setFolderRule: (text) => {
        const hint = form.querySelector("#feed-form-path-hint");
        if (hint) hint.textContent = text;
      },
      setEnabled: (on) => {
        fieldset.disabled = !on;
        submit.disabled = !on;
        testButton.disabled = !on;
      },
    };
  }

  // ---- screen: settings -----------------------------------------------------------------

  // A docs page and anchor the server names from its fixed table, shown as text.
  const DOC_RE = /^[a-z]+(-[a-z]+)*\.md(#[a-z0-9-]+)?$/;
  const DOCS_HOST = "github.com";
  const DOCS_PATH = "/mgrofsky/winnie-the-agent/blob/main/docs/";
  // How the console read config.ini at start, from GET /api/settings' configuration.file.
  const CONFIG_FILE_NOTE = {
    none: ["warn", "This console was started without a config.ini; it runs on the defaults."],
    empty: ["warn", "No settings were read from config.ini (no file, or nothing in it); every section uses its defaults."],
    missing: ["bad", "The config.ini named when the console started does not exist; the console runs on the defaults."],
    unreadable: ["bad", "config.ini could not be read, so the console runs on the defaults: "],
  };

  function viewSettings(route, main) {
    setTitle("Settings");
    // One bordered section per part.
    const parts = el("div", { cls: "stack settings-parts" });
    const known = section("Known sources");
    const knownList = el("div", "known-list");
    const knownStatus = el("div", { attrs: { "aria-live": "polite" } });
    const knownForm = el("div", "known-form-slot");
    known.body.append(knownList, knownStatus, knownForm);
    // The operator's indicator and behaviour rule files, one part each.
    const files = Object.values(OPERATOR_FILES).map((spec) => {
      const part = section(spec.section);
      const info = el("div", spec.css + "-info");
      const formSlot = el("div", spec.css + "-form-slot");
      part.body.append(info, formSlot);
      const fctx = { area: null, loaded: null };
      const draw = (data) => drawOperatorFile(spec, obj(obj(data)[spec.key]), fctx, formSlot);
      fctx.reload = () => fill(info, () => apiGet(API.settings), draw, true);
      return { part, info, draw };
    });
    // The feature switches: drawn again on a refresh only while no choice is pending.
    const switchPart = section("Feature switches");
    const switchSlot = el("div", "switch-slot");
    switchPart.body.append(switchSlot);
    const sctx = { dirty: false, selects: {} };
    const drawSw = (data) => drawSwitches(obj(obj(data).switches), sctx);
    const config = section("Configuration");
    // A save redraws the switches and the Configuration part's marks from one answer.
    sctx.reload = () => {
      const load = apiGet(API.settings);
      return Promise.all([fill(switchSlot, () => load, drawSw, true),
        fill(config.body, () => load, (data) => drawConfiguration(obj(obj(data).configuration)), true)]);
    };
    parts.append(known.node, ...files.map((f) => f.part.node), switchPart.node, config.node);
    main.append(pageHead("Settings"),
      intro("How this sensor is set up. Known sources lists the addresses Winnie leaves out of judging, " +
        "responding and sharing; entries added here can be edited here. Indicators and Behaviour rules hold " +
        "the operator's own indicators and behaviour rules beside the shipped ones. Feature switches turn a short " +
        "list of features on or off over config.ini: matching, labelling and display, the actor assessment and " +
        "Suricata rule titles. Configuration lists " +
        "config.ini as this console read it when it started; a value is shown only for keys that hold no secret, " +
        "path or address."),
      el("p", { cls: "readonly-line", text: "Configuration is changed in config.ini, not here. The SSH " +
        "trap, the listeners, the match loop and this console read it when they start, so a change to " +
        "their sections needs a restart of that process; the scheduled agents run reads it again at each run. " +
        "The feature switches are the one exception: they are set here and kept in settings.toml in the " +
        "state folder." }),
      parts);
    const ctx = { formDrawn: false, list: knownList };
    ctx.say = (level, ...kids) => knownStatus.replaceChildren(notice(level, ...kids));
    ctx.reload = () => fill(knownList, () => apiGet(API.settings),
      (data) => drawKnownSources(obj(obj(data).known_sources), ctx, knownForm), true);
    return {
      refresh: (kind) => {
        // Configuration is what the console read at start and changes only with a restart;
        // the known sources and the operator files follow their files, except while an entry
        // is being edited or a confirmation is open. Text typed in an operator file is kept.
        if (kind === "poll") {
          if (knownList.querySelector("form") || state.confirm) return Promise.resolve(true);
          const load = apiGet(API.settings);
          return Promise.all([
            fill(knownList, () => load, (data) => drawKnownSources(obj(obj(data).known_sources), ctx, knownForm), true),
            ...files.map((f) => fill(f.info, () => load, f.draw, true)),
            sctx.dirty ? true : fill(switchSlot, () => load, drawSw, true),
            fill(config.body, () => load, (data) => drawConfiguration(obj(obj(data).configuration)), true),
          ]).then((done) => done.every(Boolean));
        }
        const load = apiGet(API.settings);
        return Promise.all([
          fill(knownList, () => load, (data) => drawKnownSources(obj(obj(data).known_sources), ctx, knownForm),
            kind !== "initial"),
          ...files.map((f) => fill(f.info, () => load, f.draw, kind !== "initial")),
          sctx.dirty ? true : fill(switchSlot, () => load, drawSw, kind !== "initial"),
          fill(config.body, () => load, (data) => drawConfiguration(obj(obj(data).configuration)),
            kind !== "initial")]).then((done) => done.every(Boolean));
      },
    };
  }

  // ---- settings: the operator's indicator and behaviour rule files ---------------------------

  const OPERATOR_FILE_EFFECT = "A change takes effect at the next pipeline run, for the records it writes; " +
    "existing records keep their matches.";
  // Each operator file the Settings screen edits: its part of GET /api/settings, its save
  // route, and its words.
  const OPERATOR_FILES = {
    indicators: {
      key: "indicators", save: API.indicatorsSave, section: "Indicators", css: "indicator",
      fileName: "indicators.toml", table: "[[indicators]] entries", entries: "entries", maxEntries: 200,
      readme: "Operator indicators", shipped: ["shipped indicator", "shipped indicators"],
      operator: ["operator indicator", "operator indicators"], label: "Operator indicators",
      what: "indicator file", them: "indicators", leftOut: "Entries left out of the file:",
      confirm: "New records are labelled by these indicators from the next triage run; " +
        "existing records keep their matches. A research class indicator can label a quiet source " +
        "\"Research scanner\" in the actor assessment. A playbook that uses indicator_confidence_at_least " +
        "can be triggered by them. An entry's framework or tool name joins it to the family of that name in " +
        "the chain and client-mix rules.",
    },
    behaviours: {
      key: "behaviours", save: API.behavioursSave, section: "Behaviour rules", css: "behaviour",
      fileName: "behaviours.toml", table: "[[rules]] rules", entries: "rules", maxEntries: 50,
      readme: "Operator behaviour rules", shipped: ["shipped rule", "shipped rules"],
      operator: ["operator rule", "operator rules"], label: "Operator behaviour rules",
      what: "behaviour rule file", them: "behaviour rules", leftOut: "Rules left out of the file:",
      confirm: "New records are matched by these rules from the next pipeline run; existing records keep " +
        "their matches. A rule of a narrative kind (discovery_then_use, adaptive_retries, object_enumeration, " +
        "recovery_probing, marker_reuse) can ask the analyst model about a campaign it matches, within the " +
        "existing call caps. A playbook that names the rule in behaviours_any is triggered by it.",
    },
  };

  function operatorFileNote(spec, status) {
    if (status === "refused") {
      return "The operator " + spec.what + " is refused as it is on disk, so none of its " + spec.them +
        " are used; the shipped ones are. Saving replaces it.";
    }
    if (status === "unreadable") {
      return "The operator " + spec.what + " cannot be read (a link, not a regular file, or a read error), " +
        "so none of its " + spec.them + " are used; the shipped ones are. Saving is refused until it is fixed by hand.";
    }
    return null;
  }

  // A list of problems, each drawn as text.
  function problemList(problems, css) {
    const items = arr(problems).map(str).filter(Boolean).slice(0, 60);
    if (!items.length) return null;
    return el("ul", "opfile-problems " + (css || "indicator") + "-problems",
      ...items.map((p) => el("li", { cls: "wrap", text: p })));
  }

  // The counts, the file's state and its problems, redrawn on each refresh; the text area is
  // drawn once, beside them, so typing survives a refresh.
  function drawOperatorFile(spec, p, ctx, formSlot) {
    const out = [];
    const shipped = Number.isSafeInteger(p.shipped) ? p.shipped : 0;
    const operator = Number.isSafeInteger(p.operator) ? p.operator : 0;
    out.push(el("p", { cls: spec.css + "-counts", text: p.enabled === false
      ? "[" + spec.key + "] is off in config.ini: neither the " + plural(shipped, ...spec.shipped) +
        " nor the operator's are used."
      : "Loaded: " + plural(shipped, ...spec.shipped) + " and " + plural(operator, ...spec.operator) + "." }));
    out.push(el("p", { cls: "muted known-effect", text: OPERATOR_FILE_EFFECT }));
    out.push(el("p", { cls: "muted" }, "Entries use the format of the shipped files, described in ",
      el("span", { cls: "mono", text: "detections/README.md" }), " (" + spec.readme + "). Shipped files are never changed here."));
    const note = operatorFileNote(spec, p.file);
    if (note) {
      out.push(notice("bad", note, p.file === "unreadable" && str(p.reason) ? " (" + str(p.reason) + ")" : null,
        problemList(p.problems, spec.css)));
    } else if (arr(p.problems).length) {
      out.push(notice("warn", spec.leftOut, problemList(p.problems, spec.css)));
    }
    if (str(p.over_cap)) {
      out.push(notice("warn", "More than " + num(p.max_rules || 100) + " rules in all: ",
        el("span", { cls: "wrap", text: str(p.over_cap) })));
    }
    if (p.cut === true) {
      out.push(notice("warn", "The file is larger than the console takes; only its start is shown."));
    }
    const writable = p.writable === true;
    if (!writable) {
      out.push(el("p", { cls: "readonly-line", text: state.session.actions === true
        ? "The operator " + spec.what + " cannot be changed from here until it can be read."
        : "This console is read-only ([ui] actions is off): edit " + spec.fileName + " in the state folder by hand." }));
    }
    if (!ctx.area) {
      formSlot.replaceChildren(operatorFileForm(spec, ctx, p));
    }
    // The text area follows the file unless the operator has typed in it.
    const text = str(p.text);
    if (ctx.loaded === null || ctx.area.value === ctx.loaded) {
      ctx.area.value = text;
      ctx.loaded = text;
    }
    ctx.area.readOnly = !writable;
    ctx.save.hidden = !writable;
    return out;
  }

  function operatorFileForm(spec, ctx, p) {
    const limits = obj(p.limits);
    const areaId = spec.css + "-text";
    const area = el("textarea", { attrs: { id: areaId, name: "text", rows: "16", spellcheck: "false",
      autocomplete: "off", wrap: "off" } });
    const status = el("div", { attrs: { "aria-live": "polite" } });
    const save = el("button", { cls: "btn btn-primary", attrs: { type: "submit" }, text: "Save" });
    const buttons = el("div", "confirm-buttons", save);
    const example = el("details", "opfile-example " + spec.css + "-example",
      el("summary", { text: "Example to start from" }),
      el("pre", { cls: "mono", text: str(p.example) }));
    const form = el("form", { cls: "opfile-form " + spec.css + "-form", attrs: { "aria-label": spec.label } },
      el("label", { attrs: { for: areaId }, text: spec.fileName + " in the state folder" }),
      el("span", { cls: "faint field-hint", text: "TOML " + spec.table + "; up to " +
        num(limits.entries || spec.maxEntries) + " " + spec.entries + " and " +
        num(Math.round((limits.bytes || 262144) / 1024)) + " KiB. An empty text removes the file." }),
      area, buttons, status, example);
    ctx.area = area;
    ctx.save = save;
    ctx.status = status;
    // The text is taken once, at submit: the confirmed save sends exactly the text the
    // confirmation is for, with its hash and the hash of the file it was shown against,
    // whatever the field holds by then. A file changed since is asked about again.
    const send = async (text, confirmed) => {
      try {
        const body = { text: text, confirmed: confirmed !== null };
        if (confirmed !== null) {
          body.confirm_hash = confirmed.hash;
          body.file_sha256 = confirmed.file;
        }
        const res = obj(await apiPost(spec.save, body));
        status.replaceChildren(notice("ok", res.changed === false ? "No change: the file already holds this text."
          : res.removed === true ? "Removed the operator " + spec.what + "." : "Saved the operator " + spec.them + "."));
        ctx.loaded = null;
        await ctx.reload();
      } catch (err) {
        if (err.status === 401) return;
        if (err.fileConfirmation) {
          const c = err.fileConfirmation;
          openConfirm(buttons, {
            title: c.replaces ? "Replace the refused " + spec.what + "?" : "Save the operator " + spec.them + "?",
            rows: operatorFileConfirmRows(c, spec.css),
            note: (confirmed !== null ? "The file changed since the last confirmation; these are the changes now. " : "") +
              (c.replaces ? "The file on disk is refused; this text replaces it. " : "") + spec.confirm,
            confirmLabel: "Save",
            onConfirm: () => send(text, { hash: c.hash, file: c.file }),
          });
          return;
        }
        status.replaceChildren(notice("bad", "The " + spec.them + " were not saved: ",
          el("span", { cls: "wrap", text: err.message }), problemList(err.problems, spec.css)));
      }
    };
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      status.replaceChildren();
      send(area.value, null);
    });
    return form;
  }

  // The ids a save adds, changes and removes, each list bounded, as text.
  function operatorFileConfirmRows(c, css) {
    const rows = [];
    for (const [key, label] of [["added", "Added"], ["changed", "Changed"], ["removed", "Removed"]]) {
      const ids = arr(c[key]).map(str);
      const more = obj(c.more)[key] || 0;
      if (!ids.length && !more) continue;
      rows.push([label, el("span", { cls: "mono opfile-ids " + css + "-ids",
        text: ids.join(", ") + (more ? ", and " + num(more) + " more" : "") })]);
    }
    return rows;
  }

  // ---- settings: feature switches -----------------------------------------------------------

  const SWITCH_CHOICES = [["config", "As config.ini"], ["on", "On"], ["off", "Off"]];
  const SWITCH_ORIGIN = { "settings.toml": "set here", "config.ini": "from config.ini", default: "default" };
  const SWITCH_EFFECT = "Each pipeline run reads these at its start. The match loop and this console keep the " +
    "values they started with until they are restarted. The SSH trap and the listeners never read them.";
  const SWITCH_CONFIRM = "Feature switches change what the next pipeline run matches, labels, shows and sends.";
  const SWITCH_REPLACE = "settings.toml in the state folder is refused as it is on disk, so config.ini alone " +
    "is in force; this save replaces it.";

  function switchWord(value) {
    return value === "on" || value === "off" ? value : "not valid";
  }

  // One row per switch: its label and key, what it does, its config.ini value, the override
  // and the effective value with where it comes from, and a choice of on, off or as
  // config.ini. The Save button sends only the rows whose choice changed.
  function drawSwitches(p, ctx) {
    const out = [el("p", { cls: "muted known-effect", text: SWITCH_EFFECT })];
    if (p.file === "refused") {
      out.push(notice("bad", "settings.toml in the state folder is refused (",
        el("span", { cls: "wrap", text: str(p.problem) }),
        "), so config.ini alone decides every switch. Saving replaces it."));
    } else if (p.file === "unreadable") {
      out.push(notice("bad", "settings.toml in the state folder cannot be read (a link, not a regular file, or a " +
        "read error" + (str(p.reason) ? ": " + str(p.reason) : "") + "), so config.ini alone decides every " +
        "switch. Saving is refused until it is fixed by hand."));
    }
    const configProblem = str(p.config_problem);
    if (configProblem) out.push(notice("bad", configProblem + "."));
    if (arr(p.ignored).length) {
      out.push(notice("warn", "Left out of settings.toml, so config.ini decides them; a save here drops them:",
        problemList(p.ignored, "switch")));
    }
    const writable = p.writable === true;
    const rows = arr(p.switches).map(obj).filter((r) => str(r.id));
    const list = el("div", "switch-list");
    ctx.selects = {};
    ctx.dirty = false;
    for (const r of rows) {
      const id = str(r.id);
      const selId = "switch-" + id.replace(/[^a-z0-9_]/g, "-");
      const held = str(r.held);
      // A switch config.ini keeps from applying gets no control, only the reason.
      let control;
      if (held) {
        control = el("p", { cls: "faint wrap switch-held", text: "Not applied: " + held + "." });
      } else {
        const select = el("select", { attrs: { id: selId, name: id } },
          ...SWITCH_CHOICES.map(([value, label]) => el("option", { attrs: { value: value }, text: label })));
        select.value = r.override === "on" || r.override === "off" ? r.override : "config";
        select.dataset.loaded = select.value;
        select.disabled = !writable;
        select.addEventListener("change", () => {
          ctx.dirty = Object.values(ctx.selects).some((s) => s.value !== s.dataset.loaded);
        });
        ctx.selects[id] = select;
        control = select;
      }
      const config = configProblem ? "cannot be read"
        : r.config === null || r.config === undefined
          ? "not set (default " + str(r.default) + ")"
          : str(r.config) + " (" + switchWord(r.config_effective) + ")";
      const effective = configProblem ? "not known"
        : switchWord(r.effective) + ", " + lookup(SWITCH_ORIGIN, r.origin, "from config.ini");
      const values = el("dl", "switch-values",
        el("dt", { text: "config.ini" }), el("dd", { cls: "mono", text: config }),
        el("dt", { text: "Override" }), el("dd", { cls: "mono", text: str(r.override) || "none" }),
        el("dt", { text: "Effective" }), el("dd", { cls: "switch-effective", text: effective }));
      const running = !configProblem && (r.running === "on" || r.running === "off") && r.running !== r.effective
        ? el("p", { cls: "faint switch-running", text: "This console runs with it " + r.running +
          " until it is restarted." })
        : null;
      list.append(el("div", { cls: "switch-row", attrs: { "data-switch": id } },
        el("div", "switch-head",
          held ? el("span", { cls: "switch-name", text: str(r.label) })
            : el("label", { attrs: { for: selId }, text: str(r.label) }),
          el("span", { cls: "mono faint", text: "[" + str(r.section) + "] " + str(r.key) })),
        el("p", { cls: "muted switch-effect", text: str(r.effect) }),
        str(r.context) ? el("p", { cls: "wrap switch-context", text: str(r.context) }) : null,
        values, running, el("div", "switch-control", control)));
    }
    out.push(list);
    if (!writable) {
      out.push(el("p", { cls: "readonly-line", text: state.session.actions !== true
        ? "This console is read-only ([ui] actions is off): edit settings.toml in the state folder by hand."
        : configProblem ? "The feature switches cannot be changed from here until config.ini can be read."
          : "The feature switches cannot be changed from here until settings.toml can be read." }));
      return out;
    }
    const status = el("div", { attrs: { "aria-live": "polite" } });
    const save = el("button", { cls: "btn btn-primary", attrs: { type: "submit" }, text: "Save switches" });
    const buttons = el("div", "confirm-buttons", save);
    const form = el("form", { cls: "switch-form", attrs: { "aria-label": "Feature switches" } }, buttons, status);
    // The choices are taken once, at submit: the confirmed save sends exactly the set the
    // confirmation is for, with its hash and the hash of the file it was shown against.
    const send = async (values, confirmed) => {
      try {
        const body = { values: values };
        if (confirmed) {
          body.confirmed = true;
          body.confirm_hash = confirmed.hash;
          body.file_sha256 = confirmed.file;
          body.config_sha256 = confirmed.config;
        }
        const res = obj(await apiPost(API.switchesSave, body));
        ctx.dirty = false;
        await ctx.reload();
        ctx.say("ok", res.changed === false ? "No change: settings.toml already holds these choices."
          : "Saved. The next pipeline run uses the new values.");
      } catch (err) {
        if (err.status === 401) return;
        if (err.switchConfirmation) {
          const c = err.switchConfirmation;
          openConfirm(buttons, {
            title: c.replaces ? "Replace the refused settings.toml?" : "Change the feature switches?",
            rows: switchConfirmRows(c),
            note: (confirmed ? "settings.toml or config.ini changed since the last confirmation; these are the " +
              "changes now. " : "") + (c.replaces ? SWITCH_REPLACE + " " : "") + SWITCH_CONFIRM,
            confirmLabel: "Save",
            onConfirm: () => send(values, { hash: c.hash, file: c.file, config: c.config }),
          });
          return;
        }
        status.replaceChildren(notice("bad", "The feature switches were not saved: ",
          el("span", { cls: "wrap", text: err.message })));
      }
    };
    ctx.say = (level, text) => {
      const slot = ctx.statusSlot();
      if (slot) slot.replaceChildren(notice(level, text));
    };
    ctx.statusSlot = () => (status.isConnected ? status : null);
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      status.replaceChildren();
      const values = {};
      for (const [id, select] of Object.entries(ctx.selects)) {
        if (select.value !== select.dataset.loaded) values[id] = select.value;
      }
      if (!Object.keys(values).length) {
        status.replaceChildren(notice("ok", "No change: every switch is as saved."));
        return;
      }
      send(values, null);
    });
    out.push(form);
    return out;
  }

  // Each key the save changes: its old and new effective value, the sentence for what
  // turning it on or off makes possible, and which processes pick it up, as text.
  function switchConfirmRows(c) {
    const rows = c.keys.map((k) => [k.key, el("div", "switch-change",
      el("span", { cls: "mono", text: switchWord(k.before) + " → " + switchWord(k.after) +
        " (" + lookup(SWITCH_ORIGIN, k.afterFrom, "from config.ini") + ")" }),
      k.note ? el("span", { cls: "wrap", text: k.note }) : null,
      k.context ? el("span", { cls: "wrap switch-context", text: k.context }) : null,
      k.pickup.length ? el("span", { cls: "faint wrap", text: "Picked up by " + k.pickup.join("; ") + "." }) : null)]);
    if (c.dropped.length) {
      rows.push(["Dropped", el("span", { cls: "wrap", text: c.dropped.join("; ") })]);
    }
    return rows;
  }

  // ---- settings: known sources --------------------------------------------------------------

  const KNOWN_CONFIRM_TEXT = "Winnie stops judging, responding to and sharing these addresses, and what they " +
    "send while the entry exists is never triaged, also after the entry is removed.";
  const KNOWN_REPLACE_TEXT = "The existing file could not be parsed. Saving replaces it; entries it held " +
    "are not kept.";

  // The list, each entry with its addresses and ranges; Edit and Remove for the console's own
  // entries when this console may change them. The Add form is drawn once, beside the list,
  // so typing survives a refresh.
  function drawKnownSources(k, ctx, formSlot) {
    const out = [];
    const writable = k.writable === true;
    out.push(el("p", { cls: "muted known-effect", text: k.published === true
      ? "A change takes effect at once for this console's decisions and views, within a minute for the " +
        "match loop, and at the next scheduled run for the pipeline. The traps honor it after that run."
      : "A change takes effect at once for this console's decisions and views, within a minute for the " +
        "match loop, and at the next scheduled run for the pipeline. No overlay is configured, so the " +
        "traps honor the entries in config.ini only." }));
    const entries = arr(k.entries).map(obj).filter((e) => str(e.name));
    if (str(k.problem) && k.read_failed === true) {
      // A read error that passes: the entries last read stay listed and in force.
      out.push(notice("bad", "The console's known sources file could not be read just now: ",
        el("span", { cls: "wrap", text: str(k.problem) }),
        ". The entries last read stay in force, and changes are refused until it reads again. Try again shortly."));
    } else if (str(k.problem)) {
      // A name in both lists is cleared by removing the marked console entry; a file whose
      // content is refused is replaced by a save, after its own confirmation.
      const clash = entries.some((e) => e.from !== "config" && e.clash === true);
      out.push(notice("bad", "The console's known sources file is refused: ",
        el("span", { cls: "wrap", text: str(k.problem) }),
        ". Only the entries in config.ini are in force, and the agents refuse to run until it is fixed. " +
        (clash ? "Remove the entry marked \"name also in config.ini\" to fix it."
          : "Saving an entry here replaces the file; entries it held are not kept.")));
    }
    if (!entries.length) {
      out.push(el("p", { cls: "muted", text: "No known sources." }));
    } else {
      out.push(table([{ label: "Entry" }, { label: "From" }, { label: "Addresses and ranges" }, { label: "" }],
        entries.map((e) => {
          const nets = arr(e.networks).map(str);
          const fromConfig = e.from === "config";
          // A console entry whose name config.ini also uses is not in force; Remove clears it.
          const clash = !fromConfig && e.clash === true;
          const cell = el("div", "known-cell", el("span", { cls: "mono wrap", text: nets.join(", ") }));
          const actions = !fromConfig && writable ? el("div", "known-actions",
            clash ? null : button("Edit", () => knownEditForm(e.name, nets, cell, ctx), "btn-small"),
            button("Remove", (ev) => removeKnown(e.name, nets, ev.currentTarget, ctx), "btn-small")) : null;
          return { cells: [mono(e.name),
            el("span", { cls: clash ? "tag tag-clash" : "tag",
              text: fromConfig ? "from config.ini" : clash ? "console, name also in config.ini" : "console" }),
            cell, actions] };
        }), { short: true }));
    }
    if (!writable) {
      out.push(el("p", { cls: "readonly-line", text: state.session.actions === true
        ? "The known sources file cannot be changed from here (see the console log)."
        : "This console is read-only ([ui] actions is off): entries are added in config.ini." }));
    }
    if (writable && !ctx.formDrawn) {
      formSlot.replaceChildren(knownAddForm(ctx, k.limits));
      ctx.formDrawn = true;
    } else if (!writable) {
      formSlot.replaceChildren();
      ctx.formDrawn = false;
    }
    return out;
  }

  function knownHint(limits) {
    const l = obj(limits);
    return "One per line or comma separated, up to " + num(l.networks || 256) + ". The widest range is /" +
      num(l.widest_ipv4 || 16) + " for IPv4 and /" + num(l.widest_ipv6 || 48) +
      " for IPv6; a wider range goes in [known_sources] in config.ini.";
  }

  function knownAddForm(ctx, limits) {
    const name = el("input", { attrs: { type: "text", id: "known-form-name", name: "name", autocomplete: "off",
      spellcheck: "false", maxlength: "32" } });
    const nets = el("textarea", { attrs: { id: "known-form-networks", name: "networks", rows: "3",
      spellcheck: "false", maxlength: "17000" } });
    const status = el("div", { attrs: { "aria-live": "polite" } });
    const submit = el("button", { cls: "btn btn-primary", attrs: { type: "submit" }, text: "Add entry" });
    // The confirmation opens below this row, so the button keeps its size.
    const buttons = el("div", "confirm-buttons", submit);
    const form = el("form", { cls: "known-form", attrs: { "aria-label": "Add a known source" } },
      el("h3", { text: "Add a known source" }),
      el("div", "field", el("label", { attrs: { for: "known-form-name" }, text: "Name" }), name,
        el("span", { cls: "faint field-hint", text: "Lower-case letters, digits, - and _; up to 32 characters" })),
      el("div", "field", el("label", { attrs: { for: "known-form-networks" }, text: "Addresses and ranges" }), nets,
        el("span", { cls: "faint field-hint", text: knownHint(limits) })),
      buttons, status);
    // The first request is unconfirmed: the server answers with the addresses and ranges as
    // it parsed them, which the confirmation lists before anything is saved.
    const send = async (body) => {
      try {
        await apiPost(API.knownSave, body);
        status.replaceChildren(notice("ok", "Added " + body.name + "."));
        form.reset();
        await ctx.reload();
      } catch (err) {
        if (err.status === 401) return;
        // A file whose content is refused is replaced only with its own flag, after the
        // confirmation has said so.
        const replaces = err.needsConfirmation === true && err.confirmation.replacesFile === true;
        if (err.needsConfirmation === true && (body.confirmed !== true || (replaces && body.replace_file !== true))) {
          openConfirm(buttons, {
            title: "Add the known source " + body.name + "?",
            rows: knownConfirmRows(err.confirmation),
            note: replaces ? KNOWN_REPLACE_TEXT + " " + KNOWN_CONFIRM_TEXT : KNOWN_CONFIRM_TEXT,
            confirmLabel: "Add",
            onConfirm: () => send(Object.assign({}, body, replaces ? { confirmed: true, replace_file: true }
              : { confirmed: true })),
          });
          return;
        }
        status.replaceChildren(notice("bad", "The entry was not added: ", el("span", { cls: "wrap", text: err.message })));
      }
    };
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      status.replaceChildren();
      send({ name: name.value.trim(), networks: nets.value, mode: "add", confirmed: false });
    });
    return form;
  }

  // The rows of an add or widen confirmation: the widest range of each family and the
  // addresses and ranges the server parsed, as text.
  function knownConfirmRows(c) {
    const conf = obj(c);
    const nets = arr(conf.networks).map(str);
    const more = Number.isSafeInteger(conf.more) && conf.more > 0 ? conf.more : 0;
    const listed = nets.join(", ") + (more ? ", and " + num(more) + " more" : "");
    return [
      ["Widest", el("span", { cls: "mono known-nets", text: arr(conf.widest).map(str).join(", ") })],
      ["Addresses and ranges", el("span", { cls: "mono known-nets", text: listed })],
      ["Count", el("span", { text: plural(nets.length + more, "item", "items") })],
    ];
  }

  function knownEditForm(entry, nets, cell, ctx) {
    if (cell.querySelector("form")) return;
    const area = el("textarea", { attrs: { name: "networks", rows: "3", spellcheck: "false", maxlength: "17000",
      "aria-label": "Addresses and ranges of " + str(entry) } });
    area.value = nets.join("\n");
    const status = el("div", { attrs: { "aria-live": "polite" } });
    const save = el("button", { cls: "btn btn-small btn-primary", attrs: { type: "submit" }, text: "Save" });
    const buttons = el("div", "confirm-buttons", save, button("Cancel", () => form.remove(), "btn-small"));
    const form = el("form", "known-edit", area, buttons, status);
    // The text is taken once, at submit: the confirmed request sends exactly what the
    // confirmation listed, whatever the field holds by then.
    const send = async (text, confirmed) => {
      try {
        await apiPost(API.knownSave, { name: entry, networks: text, mode: "replace", confirmed: confirmed });
        ctx.say("ok", "Saved " + entry + ".");
        await ctx.reload();
      } catch (err) {
        if (err.status === 401) return;
        if (err.needsConfirmation === true && !confirmed) {
          openConfirm(buttons, {
            title: "Widen the known source " + entry + "?",
            rows: knownConfirmRows(err.confirmation),
            note: KNOWN_CONFIRM_TEXT,
            confirmLabel: "Save",
            onConfirm: () => send(text, true),
          });
          return;
        }
        status.replaceChildren(notice("bad", "The entry was not saved: ", el("span", { cls: "wrap", text: err.message })));
      }
    };
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      status.replaceChildren();
      send(area.value, false);
    });
    cell.append(form);
    area.focus();
  }

  function removeKnown(entry, nets, after, ctx) {
    // Below the list, at full width, rather than inside the narrow actions cell.
    openConfirm(ctx.list || after, {
      title: "Remove the known source " + entry + "?",
      rows: [["Addresses and ranges", plural(nets.length, "item", "items")]],
      note: "Winnie judges, responds to and shares these addresses again from the next run. What they sent " +
        "while the entry existed stays untriaged.",
      confirmLabel: "Remove",
      danger: true,
      onConfirm: async () => {
        try {
          await apiPost(API.knownRemove, { name: entry });
          ctx.say("ok", "Removed " + entry + ".");
        } catch (err) {
          if (err.status === 401) return;
          ctx.say("bad", "Removing " + entry + " was refused: ", el("span", { cls: "wrap", text: err.message }));
        }
        await ctx.reload();
      },
    });
  }

  function drawConfiguration(c) {
    const out = [];
    const note = lookup(CONFIG_FILE_NOTE, c.file, null);
    if (note) {
      out.push(notice(note[0], note[1], c.file === "unreadable" ? str(c.error) + "." : null));
    }
    if (c.cut === true) {
      out.push(el("p", { cls: "muted", text: "Only the first sections and keys are listed; the file holds more." }));
    }
    for (const raw of arr(c.sections)) {
      const s = obj(raw);
      const name = str(s.name);
      if (!name) continue;
      const doc = str(s.doc);
      const head = el("div", "settings-head",
        el("h3", { cls: "mono", text: "[" + name + "]" }),
        DOC_RE.test(doc) ? docLink(s.doc_url, "docs/" + doc) : null);
      const group = el("div", "settings-group", head);
      if (str(s.problem)) {
        group.append(notice("bad", "The console could not use this section: " + str(s.problem) + "."));
      }
      if (name === "known_sources") {
        group.append(knownSourcesList(obj(c.known_sources)));
      } else {
        const keys = arr(s.keys).map(obj).filter((k) => str(k.key));
        group.append(keys.length ? table([{ label: "Key" }, { label: "Value" }],
          keys.map((k) => ({ cells: [mono(k.key), el("span", null, settingValue(k), overrideMark(k))] })),
          { short: true })
          : el("p", { cls: "muted", text: "No keys." }));
      }
      out.push(group);
    }
    if (!arr(c.sections).some((s) => obj(s).name === "known_sources") && c.file !== "none") {
      out.push(el("div", "settings-group",
        el("div", "settings-head", el("h3", { cls: "mono", text: "[known_sources]" })),
        el("p", { cls: "muted", text: "No known sources ([known_sources] is absent)." })));
    }
    if (!out.length) out.push(empty("No settings were read."));
    return out;
  }

  // A section's docs page, from the server's fixed table: a link only to the project's docs
  // on the one docs host, opened in a new tab with no opener or referrer; otherwise text.
  function docLink(value, label) {
    let u = null;
    try {
      u = new URL(str(value));
    } catch (err) {
      u = null;
    }
    if (!u || u.protocol.slice(0, -1) !== "https" || u.username || u.password ||
        u.hostname !== DOCS_HOST || !u.pathname.startsWith(DOCS_PATH)) {
      return el("span", { cls: "muted", text: label });
    }
    return el("a", { attrs: { href: u.href, target: "_blank", rel: "noopener noreferrer" }, text: label });
  }

  // A key's value when the server sends one; otherwise only whether it is set.
  function settingValue(k) {
    if (typeof k.value === "string") {
      return k.value ? el("span", { cls: "mono wrap", text: k.value }) : el("span", { cls: "faint", text: "(empty)" });
    }
    return el("span", { cls: k.set === true ? "muted" : "faint", text: k.set === true ? "set" : "not set" });
  }

  // A key a feature switch overrides now: its effective value and where it comes from.
  function overrideMark(k) {
    const o = obj(k.override);
    if (o.origin !== "settings.toml") return null;
    return el("span", { cls: "tag tag-override", text: "effective " + switchWord(o.effective) + ", from settings.toml" });
  }

  // [known_sources] by entry name with a count, as python -m agents known prints it.
  function knownSourcesList(k) {
    if (str(k.error)) {
      return notice("bad", "[known_sources] is malformed: " + str(k.error) + ". The agents refuse to run until it is fixed.");
    }
    const entries = arr(k.entries).map(obj).filter((e) => str(e.name));
    if (!entries.length) return el("p", { cls: "muted", text: "No entries." });
    return table([{ label: "Entry" }, { label: "Addresses and ranges", num: true }],
      entries.map((e) => ({ cells: [mono(e.name), num(e.networks)] })), { short: true });
  }

  // ---- screen: not found ----------------------------------------------------------------

  function viewNotFound(route, main) {
    setTitle("Not found");
    main.append(pageHead("Not found"), el("p", null, "There is no such page. ", link("#/", "Go to the overview"), "."));
    return {};
  }

  // ---- start ----------------------------------------------------------------------------

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
