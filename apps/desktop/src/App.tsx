import { useEffect, useState } from "react";
import {
  aliasCreate,
  base64ToBytes,
  bytesToBase64,
  grantIssue,
  identityCreate,
  identityCreateKeystore,
  identityRestoreMnemonic,
  identityUnlock,
  identityUnlockKeystore,
  relayFetchInbox,
  relayRegisterAlias,
  relaySend,
  sessionSnapshot,
  type AliasInfo,
  type GrantInfo,
  type IdentityInfo,
  type OpenedMessageInfo,
} from "./api";
import "./App.css";
import {
  initialAliases,
  initialGrants,
  initialMessages,
  initialQuarantine,
  type SimAlias,
  type SimGrant,
  type SimMessage,
  type SimQuarantineItem,
  type Space,
} from "./data";

type View =
  | "inbox"
  | "reader"
  | "compose"
  | "aliases"
  | "grants"
  | "quarantine"
  | "onboarding"
  | "settings";

const NAV: { key: View; label: string }[] = [
  { key: "inbox", label: "Inbox" },
  { key: "compose", label: "Compose" },
  { key: "aliases", label: "Aliases" },
  { key: "grants", label: "Permissions" },
  { key: "quarantine", label: "Quarantine" },
  { key: "onboarding", label: "Onboarding" },
  { key: "settings", label: "Settings" },
];

function storedValue(key: string, fallback: string): string {
  try {
    return localStorage.getItem(key) ?? fallback;
  } catch {
    return fallback;
  }
}

const SPACES: Exclude<Space, "Quarantine">[] = [
  "Personal",
  "Documents",
  "Commercial",
];

function fakeAliasId(seed: string): string {
  const alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
  let out = "";
  for (let i = 0; i < 26; i += 1) {
    const code = seed.charCodeAt(i % Math.max(seed.length, 1)) + i * 7;
    out += alphabet[code % alphabet.length];
  }
  return out;
}

function App() {
  const [view, setView] = useState<View>("inbox");
  const [space, setSpace] = useState<Exclude<Space, "Quarantine">>("Personal");
  const [messages, setMessages] = useState<SimMessage[]>(initialMessages);
  const [quarantine, setQuarantine] = useState<SimQuarantineItem[]>(
    initialQuarantine,
  );
  const [aliases, setAliases] = useState<SimAlias[]>(initialAliases);
  const [grants, setGrants] = useState<SimGrant[]>(initialGrants);
  const [selected, setSelected] = useState<SimMessage>(initialMessages[0]);
  const [notice, setNotice] = useState("");

  const [acceptCategory, setAcceptCategory] = useState<Record<string, string>>(
    {},
  );
  const [newAliasLabel, setNewAliasLabel] = useState("");
  const [composeTo, setComposeTo] = useState(initialGrants[0].id);
  const [composeSubject, setComposeSubject] = useState("");
  const [composeBody, setComposeBody] = useState("");
  const [relayUrl, setRelayUrl] = useState(() =>
    storedValue("selo.relayUrl", "https://relay.example"),
  );
  const [language, setLanguage] = useState(() => storedValue("selo.language", "en"));
  const [dark, setDark] = useState(() => storedValue("selo.dark", "false") === "true");
  const [passphrase, setPassphrase] = useState("");
  const [identityInfo, setIdentityInfo] = useState<IdentityInfo | null>(null);
  const [backupText, setBackupText] = useState("");
  const [backendError, setBackendError] = useState("");
  const [realAliases, setRealAliases] = useState<AliasInfo[]>([]);
  const [realGrants, setRealGrants] = useState<GrantInfo[]>([]);
  const [realAliasLabel, setRealAliasLabel] = useState("");
  const [grantAliasId, setGrantAliasId] = useState("");
  const [grantKind, setGrantKind] = useState("key");
  const [grantDomain, setGrantDomain] = useState("shop.example");
  const [grantPub, setGrantPub] = useState("");
  const [grantCategory, setGrantCategory] = useState("documents");
  const [relayAliasId, setRelayAliasId] = useState(() =>
    storedValue("selo.relayAliasId", ""),
  );
  const [recoveryText, setRecoveryText] = useState("");
  const [relayGrantId, setRelayGrantId] = useState("");
  const [relayToDeviceId, setRelayToDeviceId] = useState("");
  const [relayToEncPub, setRelayToEncPub] = useState("");
  const [relaySubject, setRelaySubject] = useState("");
  const [relayText, setRelayText] = useState("");
  const [realInbox, setRealInbox] = useState<OpenedMessageInfo[]>([]);

  useEffect(() => {
    try {
      localStorage.setItem("selo.relayUrl", relayUrl);
      localStorage.setItem("selo.language", language);
      localStorage.setItem("selo.dark", String(dark));
      localStorage.setItem("selo.relayAliasId", relayAliasId);
    } catch {
      /* storage unavailable (tests/SSR): settings stay in-memory */
    }
  }, [relayUrl, language, dark, relayAliasId]);

  useEffect(() => {
    sessionSnapshot()
      .then(async (s) => {
        setRealAliases(s.aliases);
        setRealGrants(s.grants);
        if (s.aliases.length > 0) {
          setRelayAliasId((prev) => prev || s.aliases[0].alias_id);
        }
        // After an app restart the backend session is empty even though an
        // identity exists in the OS keystore: try to unlock it directly.
        try {
          setIdentityInfo(await identityUnlockKeystore());
        } catch {
          /* no keystore identity yet: onboarding panel will say so */
        }
      })
      .catch(() => {
        /* browser-only dev: backend unavailable, simulated data remains */
      });
  }, []);

  async function handleIdentityCreateKeystore() {
    try {
      const info = await identityCreateKeystore();
      setIdentityInfo(info);
      setBackendError("");
      setNotice("Identity created in system keystore (real, local).");
    } catch (e) {
      setBackendError(String(e));
    }
  }

  async function handleIdentityUnlockKeystore() {
    try {
      const info = await identityUnlockKeystore();
      setIdentityInfo(info);
      setBackendError("");
      setNotice("Identity unlocked from system keystore (real, local).");
    } catch (e) {
      setBackendError(String(e));
    }
  }

  async function handleIdentityCreate() {
    try {
      const info = await identityCreate(passphrase);
      setIdentityInfo(info);
      setBackupText(bytesToBase64(info.backup));
      setBackendError("");
      setNotice("Identity created (real, local). Save the recovery kit and backup.");
    } catch (e) {
      setBackendError(String(e));
    }
  }

  async function handleRestoreMnemonic() {
    try {
      const info = await identityRestoreMnemonic(recoveryText);
      setIdentityInfo(info);
      setBackendError("");
      setNotice("Identity restored from recovery words (real, local).");
    } catch (e) {
      setBackendError(String(e));
    }
  }

  async function handleIdentityUnlock() {
    try {
      const info = await identityUnlock(passphrase, base64ToBytes(backupText));
      setIdentityInfo(info);
      setBackendError("");
      setNotice("Identity unlocked (real, local).");
    } catch (e) {
      setBackendError(String(e));
    }
  }

  async function handleRealAlias() {
    try {
      const alias = await aliasCreate(realAliasLabel || "Alias");
      setRealAliases((prev) => [...prev, alias]);
      setGrantAliasId(alias.alias_id);
      setRelayAliasId(alias.alias_id);
      setBackendError("");
    } catch (e) {
      setBackendError(String(e));
    }
  }

  async function handleRealGrant() {
    try {
      const grant = await grantIssue({
        aliasId: grantAliasId,
        granteeKind: grantKind,
        granteeDomain: grantDomain,
        granteePub: grantPub,
        category: grantCategory,
        maxMessages: 100,
        periodDays: 30,
        ratePerDay: 10,
        label: null,
      });
      setRealGrants((prev) => [...prev, grant]);
      setRelayGrantId(grant.grant_id);
      setBackendError("");
      setNotice(`Permission issued (real): ${grant.grant_id.slice(0, 16)}…`);
    } catch (e) {
      setBackendError(String(e));
    }
  }

  async function handleRelayRegister(forAlias?: string) {
    try {
      await relayRegisterAlias(forAlias ?? relayAliasId, relayUrl);
      setBackendError("");
      setNotice("Alias registered on relay (real).");
    } catch (e) {
      setBackendError(String(e));
    }
  }

  async function handleRelaySend() {
    try {
      const space = await relaySend({
        aliasId: relayAliasId,
        grantId: relayGrantId,
        relayUrl,
        toDeviceId: relayToDeviceId,
        toEncPub: relayToEncPub,
        subject: relaySubject,
        text: relayText,
      });
      setBackendError("");
      setNotice(`Delivered via relay (real) into space: ${space}`);
    } catch (e) {
      setBackendError(String(e));
    }
  }

  async function handleRelayFetchInbox() {
    try {
      const messages = await relayFetchInbox(relayAliasId, relayUrl);
      setRealInbox(messages);
      setBackendError("");
    } catch (e) {
      setBackendError(String(e));
    }
  }

  function openMessage(message: SimMessage) {
    setSelected(message);
    setView("reader");
  }

  function acceptQuarantineItem(item: SimQuarantineItem) {
    const category = (acceptCategory[item.id] ??
      "Documents") as Exclude<Space, "Quarantine">;
    setQuarantine((items) => items.filter((it) => it.id !== item.id));
    setMessages((msgs) => [
      {
        id: `msg-${item.id}`,
        space: category,
        sender: item.sender,
        badge: item.kind === "Classic email" ? "Via bridge" : "Unknown",
        subject: item.subject,
        preview: item.preview,
        body: `${item.preview}\n\n(simulated message accepted from Quarantine)`,
        date: "now",
      },
      ...msgs,
    ]);
    setSpace(category);
    setNotice(`Accepted into ${category} (simulated).`);
    setView("inbox");
  }

  function dropQuarantineItem(item: SimQuarantineItem, verb: string) {
    setQuarantine((items) => items.filter((it) => it.id !== item.id));
    setNotice(`${verb}: ${item.subject} (simulated).`);
  }

  function toggleAliasState(alias: SimAlias) {
    setAliases((items) =>
      items.map((it) =>
        it.id === alias.id
          ? { ...it, state: it.state === "active" ? "disabled" : "active" }
          : it,
      ),
    );
  }

  function createAlias() {
    const label = newAliasLabel.trim() || "New alias";
    setAliases((items) => [
      {
        id: `a-${Date.now()}`,
        label,
        address: `${fakeAliasId(label)}@relay.example`,
        categories: "Personal",
        admission: "contact_requests",
        state: "active",
      },
      ...items,
    ]);
    setNewAliasLabel("");
    setNotice(`Alias “${label}” created (simulated).`);
  }

  function revokeGrant(grant: SimGrant) {
    setGrants((items) =>
      items.map((it) =>
        it.id === grant.id ? { ...it, status: "revoked" } : it,
      ),
    );
    setNotice(`Permission for ${grant.grantee} revoked (simulated).`);
  }

  function sendCompose() {
    const grant = grants.find((g) => g.id === composeTo);
    const category = (grant?.category ?? "Personal") as Exclude<
      Space,
      "Quarantine"
    >;
    setMessages((msgs) => [
      {
        id: `msg-sent-${Date.now()}`,
        space: category,
        sender: "You",
        badge: "Sent (simulated)",
        subject: composeSubject || "(no subject)",
        preview: composeBody.slice(0, 60),
        body: composeBody,
        date: "now",
      },
      ...msgs,
    ]);
    setComposeSubject("");
    setComposeBody("");
    setNotice("Message queued (simulated — prototype has no network or crypto).");
    setSpace(category);
    setView("inbox");
  }

  const visibleMessages = messages.filter((m) => m.space === space);

  return (
    <div className={dark ? "app dark" : "app"}>
      <aside className="sidebar">
        <h1>SELO</h1>
        <p className="sidebar-sub">Prototype · simulated data</p>
        <nav>
          {NAV.map((item) => (
            <button
              key={item.key}
              type="button"
              className={view === item.key ? "nav active" : "nav"}
              aria-current={view === item.key ? "page" : undefined}
              onClick={() => setView(item.key)}
            >
              {item.label}
              {item.key === "quarantine" && quarantine.length > 0
                ? ` (${quarantine.length})`
                : ""}
            </button>
          ))}
        </nav>
      </aside>

      <main className="main">
        {notice && (
          <p className="notice" role="status">
            {notice}
          </p>
        )}

        {view === "inbox" && (
          <section>
            <h2>Inbox</h2>
            <div className="card">
              <h3>Relay inbox (real)</h3>
              <p>
                Relay: <code>{relayUrl}</code> (change it in Settings)
              </p>
              <div className="form inline">
                <input
                  value={relayAliasId}
                  onChange={(e) => setRelayAliasId(e.currentTarget.value)}
                  placeholder="Alias id (base32)"
                />
                <button type="button" onClick={() => void handleRelayFetchInbox()}>
                  Fetch &amp; open
                </button>
              </div>
              {backendError && <p className="notice">{backendError}</p>}
              {realInbox.length > 0 ? (
                <ul className="list">
                  {realInbox.map((m, i) => (
                    <li key={i}>
                      <strong>{m.subject}</strong> — {m.sender}{" "}
                      {m.signature_verified ? "✓ verified" : "(unverified)"}
                      <br />
                      {m.text}
                    </li>
                  ))}
                </ul>
              ) : (
                <p>No real messages fetched yet (examples below are simulated).</p>
              )}
            </div>
            <h3>Examples (simulated)</h3>
            <div className="tabs">
              {SPACES.map((s) => (
                <button
                  key={s}
                  type="button"
                  className={space === s ? "tab active" : "tab"}
                  onClick={() => setSpace(s)}
                >
                  {s} ({messages.filter((m) => m.space === s).length})
                </button>
              ))}
            </div>
            {visibleMessages.length === 0 && <p>No messages here (simulated).</p>}
            <ul className="list">
              {visibleMessages.map((m) => (
                <li key={m.id}>
                  <button type="button" className="row-card" onClick={() => openMessage(m)}>
                    <span>
                      <strong>{m.sender}</strong>{" "}
                      <span className="badge">{m.badge}</span>
                      <br />
                      <span className="subject">{m.subject}</span>
                      <br />
                      <span className="preview">{m.preview}</span>
                    </span>
                    <span className="date">{m.date}</span>
                  </button>
                </li>
              ))}
            </ul>
          </section>
        )}

        {view === "reader" && (
          <section>
            <button type="button" className="link" onClick={() => setView("inbox")}>
              ← Back to inbox
            </button>
            <h2>{selected.subject}</h2>
            <p>
              <strong>{selected.sender}</strong>{" "}
              <span className="badge">{selected.badge}</span> · {selected.date} ·{" "}
              {selected.space}
            </p>
            <pre className="body">{selected.body}</pre>
            {selected.attachment && (
              <p className="attachment">📎 {selected.attachment} (simulated)</p>
            )}
            <button
              type="button"
              onClick={() => {
                setComposeSubject(`Re: ${selected.subject}`);
                setView("compose");
              }}
            >
              Reply
            </button>
          </section>
        )}

        {view === "compose" && (
          <section>
            <h2>Compose</h2>
            <div className="card">
              <h3>Send via relay (real)</h3>
              <p>
                Relay: <code>{relayUrl}</code>. Seal + submit runs in Rust
                (`selo-client` sync); for a self-test use your own device id /
                enc pub from Onboarding as the recipient.
              </p>
              {backendError && <p className="notice">{backendError}</p>}
              <div className="form">
                <label>
                  Recipient alias id
                  <input
                    value={relayAliasId}
                    onChange={(e) => setRelayAliasId(e.currentTarget.value)}
                  />
                </label>
                <label>
                  Grant id (hex)
                  <input
                    value={relayGrantId}
                    onChange={(e) => setRelayGrantId(e.currentTarget.value)}
                  />
                </label>
                <label>
                  Recipient device id (hex)
                  <input
                    value={relayToDeviceId}
                    onChange={(e) => setRelayToDeviceId(e.currentTarget.value)}
                  />
                </label>
                <label>
                  Recipient enc pub (hex)
                  <input
                    value={relayToEncPub}
                    onChange={(e) => setRelayToEncPub(e.currentTarget.value)}
                  />
                </label>
                <label>
                  Subject
                  <input
                    value={relaySubject}
                    onChange={(e) => setRelaySubject(e.currentTarget.value)}
                  />
                </label>
                <label>
                  Message
                  <textarea
                    rows={4}
                    value={relayText}
                    onChange={(e) => setRelayText(e.currentTarget.value)}
                  />
                </label>
                <button type="button" onClick={() => void handleRelaySend()}>
                  Seal &amp; send via relay
                </button>
              </div>
            </div>
            <h3>Examples (simulated)</h3>
            <form
              className="form"
              onSubmit={(e) => {
                e.preventDefault();
                sendCompose();
              }}
            >
              <label>
                Send under permission
                <select
                  value={composeTo}
                  onChange={(e) => setComposeTo(e.currentTarget.value)}
                >
                  {grants
                    .filter((g) => g.status === "active")
                    .map((g) => (
                      <option key={g.id} value={g.id}>
                        {g.grantee} → {g.category} ({g.aliasLabel})
                      </option>
                    ))}
                </select>
              </label>
              <label>
                Subject
                <input
                  value={composeSubject}
                  onChange={(e) => setComposeSubject(e.currentTarget.value)}
                  placeholder="Subject"
                />
              </label>
              <label>
                Message
                <textarea
                  rows={6}
                  value={composeBody}
                  onChange={(e) => setComposeBody(e.currentTarget.value)}
                  placeholder="Write a message…"
                />
              </label>
              <button type="submit">Send (simulated)</button>
            </form>
          </section>
        )}

        {view === "aliases" && (
          <section>
            <h2>Aliases</h2>
            <div className="card">
              <h3>Your aliases (real, this session)</h3>
              {backendError && <p className="notice">{backendError}</p>}
              {identityInfo ? (
                <div className="form inline">
                  <input
                    value={realAliasLabel}
                    onChange={(e) => setRealAliasLabel(e.currentTarget.value)}
                    placeholder="Label, e.g. Shopping"
                  />
                  <button type="button" onClick={() => void handleRealAlias()}>
                    Create alias
                  </button>
                </div>
              ) : (
                <p>Create or unlock an identity in Onboarding first.</p>
              )}
              {realAliases.length > 0 && (
                <ul className="list">
                  {realAliases.map((a) => (
                    <li key={a.alias_id}>
                      <strong>{a.label}</strong> <code>{a.address}</code>{" "}
                      <button
                        type="button"
                        onClick={() => {
                          setRelayAliasId(a.alias_id);
                          void handleRelayRegister(a.alias_id);
                        }}
                      >
                        Register on relay
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <h3>Examples (simulated)</h3>
            <form
              className="form inline"
              onSubmit={(e) => {
                e.preventDefault();
                createAlias();
              }}
            >
              <input
                value={newAliasLabel}
                onChange={(e) => setNewAliasLabel(e.currentTarget.value)}
                placeholder="Label, e.g. Shopping"
              />
              <button type="submit">Create alias</button>
            </form>
            <ul className="list">
              {aliases.map((a) => (
                <li key={a.id} className="card">
                  <strong>{a.label}</strong> <span className="badge">{a.state}</span>
                  <br />
                  <code>{a.address}</code>
                  <br />
                  Categories: {a.categories} · Admission: {a.admission}
                  <br />
                  <button type="button" onClick={() => toggleAliasState(a)}>
                    {a.state === "active" ? "Disable" : "Enable"}
                  </button>{" "}
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard
                        ?.writeText(a.address)
                        .then(() => setNotice("Address copied (simulated)."))
                        .catch(() => setNotice("Copy failed in this environment."));
                    }}
                  >
                    Copy address
                  </button>
                </li>
              ))}
            </ul>
          </section>
        )}

        {view === "grants" && (
          <section>
            <h2>Permissions</h2>
            <div className="card">
              <h3>Issue a permission (real, signed by your alias key)</h3>
              {backendError && <p className="notice">{backendError}</p>}
              <div className="form">
                <label>
                  Alias id (base32)
                  <input
                    value={grantAliasId}
                    onChange={(e) => setGrantAliasId(e.currentTarget.value)}
                    placeholder="From the Aliases screen"
                  />
                </label>
                <label>
                  Grantee kind
                  <select
                    value={grantKind}
                    onChange={(e) => setGrantKind(e.currentTarget.value)}
                  >
                    <option value="key">key (individual)</option>
                    <option value="domain">domain (brand)</option>
                  </select>
                </label>
                {grantKind === "domain" && (
                  <label>
                    Grantee domain
                    <input
                      value={grantDomain}
                      onChange={(e) => setGrantDomain(e.currentTarget.value)}
                    />
                  </label>
                )}
                <label>
                  Grantee public key (hex, 64 chars)
                  <input
                    value={grantPub}
                    onChange={(e) => setGrantPub(e.currentTarget.value)}
                  />
                </label>
                <label>
                  Category
                  <select
                    value={grantCategory}
                    onChange={(e) => setGrantCategory(e.currentTarget.value)}
                  >
                    <option value="personal">personal</option>
                    <option value="documents">documents</option>
                    <option value="commercial">commercial</option>
                  </select>
                </label>
                <button type="button" onClick={() => void handleRealGrant()}>
                  Issue permission
                </button>
              </div>
              {realGrants.length > 0 && (
                <ul className="list">
                  {realGrants.map((g) => (
                    <li key={g.grant_id}>
                      <code>{g.grant_id.slice(0, 16)}…</code> → {g.grantee} (
                      {g.category})
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <h3>Examples (simulated)</h3>
            <ul className="list">
              {grants.map((g) => (
                <li key={g.id} className="card">
                  <strong>{g.grantee}</strong>{" "}
                  <span className="badge">{g.status}</span>
                  <br />
                  Alias: {g.aliasLabel} · Category: {g.category}
                  <br />
                  Quota: {g.quota} · Expires: {g.expires}
                  <br />
                  {g.status === "active" && (
                    <button type="button" onClick={() => revokeGrant(g)}>
                      Revoke
                    </button>
                  )}
                </li>
              ))}
            </ul>
          </section>
        )}

        {view === "quarantine" && (
          <section>
            <h2>Quarantine</h2>
            <p>
              Contact requests and classic email land here first. Nothing here
              reaches a space until you accept it.
            </p>
            {quarantine.length === 0 && <p>Quarantine is empty. </p>}
            <ul className="list">
              {quarantine.map((item) => (
                <li key={item.id} className="card">
                  <strong>{item.sender}</strong>{" "}
                  <span className="badge">{item.kind}</span>
                  <br />
                  <span className="subject">{item.subject}</span>
                  <br />
                  <span className="preview">{item.preview}</span>
                  <div className="actions">
                    <select
                      aria-label="Accept into space"
                      value={acceptCategory[item.id] ?? "Documents"}
                      onChange={(e) =>
                        setAcceptCategory((prev) => ({
                          ...prev,
                          [item.id]: e.currentTarget.value,
                        }))
                      }
                    >
                      {SPACES.map((s) => (
                        <option key={s} value={s}>
                          {s}
                        </option>
                      ))}
                    </select>
                    <button type="button" onClick={() => acceptQuarantineItem(item)}>
                      Accept
                    </button>
                    <button
                      type="button"
                      onClick={() => dropQuarantineItem(item, "Blocked")}
                    >
                      Block
                    </button>
                    <button
                      type="button"
                      onClick={() => dropQuarantineItem(item, "Reported")}
                    >
                      Report
                    </button>
                    <button
                      type="button"
                      onClick={() => dropQuarantineItem(item, "Deleted")}
                    >
                      Delete
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          </section>
        )}

        {view === "onboarding" && (
          <section>
            <h2>Onboarding — real local identity</h2>
            <p>
              Identity creation runs in Rust (`selo-client` via Tauri IPC):
              BIP39 mnemonic + device keys, stored as an Argon2id-encrypted
              backup blob you can copy below. Prototype storage only — the
              OS keystore integration lands in a later slice.
            </p>
            {backendError && <p className="notice">{backendError}</p>}
            <div className="form">
              <label>
                Passphrase (backup encryption)
                <input
                  type="password"
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.currentTarget.value)}
                />
              </label>
              <button
                type="button"
                onClick={() => void handleIdentityCreateKeystore()}
              >
                Create identity (system keystore)
              </button>
              <button
                type="button"
                onClick={() => void handleIdentityUnlockKeystore()}
              >
                Unlock from keystore
              </button>
              <button type="button" onClick={() => void handleIdentityCreate()}>
                Create identity (passphrase backup, advanced)
              </button>
            </div>
            {identityInfo?.mnemonic && (
              <>
                <h3>Recovery kit — save these 24 words</h3>
                <pre className="body">{identityInfo.mnemonic}</pre>
              </>
            )}
            {identityInfo && (
              <p>
                identity_id <code>{identityInfo.identity_id}</code>
                <br />
                device <code>{identityInfo.device_id}</code>
                <br />
                device_sign_pub <code>{identityInfo.device_sign_pub}</code>
                <br />
                device_enc_pub <code>{identityInfo.device_enc_pub}</code>
              </p>
            )}
            <h3>Recover with your 24 words</h3>
            <p>
              Restores your root identity on this device (with fresh device
              keys). Only on a device you trust.
            </p>
            <div className="form">
              <textarea
                rows={3}
                value={recoveryText}
                onChange={(e) => setRecoveryText(e.currentTarget.value)}
                placeholder="word1 word2 … word24"
              />
              <button type="button" onClick={() => void handleRestoreMnemonic()}>
                Restore from recovery words
              </button>
            </div>
            <h3>Unlock with passphrase backup (advanced)</h3>
            <div className="form">
              <label>
                Backup (base64)
                <textarea
                  rows={4}
                  value={backupText}
                  onChange={(e) => setBackupText(e.currentTarget.value)}
                  placeholder="Paste the backup text from creation…"
                />
              </label>
              <button type="button" onClick={() => void handleIdentityUnlock()}>
                Unlock
              </button>
            </div>
          </section>
        )}

        {view === "settings" && (
          <section>
            <h2>Settings &amp; Migration</h2>
            <form
              className="form"
              onSubmit={(e) => {
                e.preventDefault();
                setNotice("Settings saved (simulated).");
              }}
            >
              <label>
                Relay URL
                <input
                  value={relayUrl}
                  onChange={(e) => setRelayUrl(e.currentTarget.value)}
                />
              </label>
              <label>
                Language
                <select
                  value={language}
                  onChange={(e) => setLanguage(e.currentTarget.value)}
                >
                  <option value="es">Español (ES)</option>
                  <option value="en">English (EN)</option>
                </select>
              </label>
              <label className="check">
                <input
                  type="checkbox"
                  checked={dark}
                  onChange={(e) => setDark(e.currentTarget.checked)}
                />
                Dark theme
              </label>
              <button type="submit">Save settings</button>
            </form>

            <div className="card">
              <h3>Migration from classic email (mockup)</h3>
              <p>
                Local importer (IMAP/mbox) → invitations → listening bridge →
                migration wizard. In this prototype the importer is a mockup:
                no credentials, no network.
              </p>
              <button
                type="button"
                onClick={() =>
                  setNotice("Importer is a mockup in S14 — arrives in Phase 6.")
                }
              >
                Open migration wizard (mockup)
              </button>
            </div>
          </section>
        )}
      </main>
    </div>
  );
}

export default App;
