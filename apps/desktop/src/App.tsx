import { useEffect, useRef, useState } from "react";
import {
  aliasCreate,
  aliasDelete,
  appSettingsLoad,
  appSettingsSave,
  grantIssue,
  identityCreateKeystore,
  identityForget,
  identityRestoreMnemonic,
  identityUnlockKeystore,
  relayFetchInbox,
  relayRegisterAlias,
  relayRevokeGrant,
  relaySend,
  sessionSnapshot,
  type AliasInfo,
  type GrantInfo,
  type IdentityInfo,
  type OpenedMessageInfo,
} from "./api";
import "./App.css";

type View =
  | "inbox"
  | "reader"
  | "compose"
  | "aliases"
  | "grants"
  | "quarantine"
  | "settings";

const NAV: { key: View; label: string }[] = [
  { key: "aliases", label: "Aliases" },
  { key: "grants", label: "Permissions" },
  { key: "settings", label: "Settings" },
];

function storedValue(key: string, fallback: string): string {
  try {
    return localStorage.getItem(key) ?? fallback;
  } catch {
    return fallback;
  }
}

/// Normalizes a user-typed relay URL: loopback hosts use http:// (the
/// local relay has no TLS), a missing scheme defaults accordingly.
function normalizeRelayUrl(value: string): string {
  const trimmed = value.trim().replace(/\/+$/, "");
  const match = trimmed.match(/^(https?:\/\/)?([^/]+)(.*)$/);
  if (!match) return trimmed;
  const host = match[2].split(":")[0].replace(/^\[|\]$/g, "");
  const loopback = host === "localhost" || host === "::1" || host.startsWith("127.");
  if (loopback) return `http://${match[2]}${match[3] ?? ""}`;
  if (!match[1]) return `https://${match[2]}${match[3] ?? ""}`;
  return trimmed;
}

function Banner({ text, onClose }: { text: string; onClose: () => void }) {
  return (
    <p className="notice" role="status">
      <span>{text}</span>
      <button type="button" className="banner-x" aria-label="Dismiss" onClick={onClose}>
        ×
      </button>
    </p>
  );
}

function App() {
  const [view, setView] = useState<View>("inbox");
  const [notice, setNotice] = useState("");
  const [backendError, setBackendError] = useState("");

  const [relayUrl, setRelayUrl] = useState(() =>
    storedValue("selo.relayUrl", "http://127.0.0.1:8080"),
  );
  const [language, setLanguage] = useState(() => storedValue("selo.language", "en"));
  const [dark, setDark] = useState(() => storedValue("selo.dark", "false") === "true");
  const [relayAliasId, setRelayAliasId] = useState(() =>
    storedValue("selo.relayAliasId", ""),
  );

  const [identityInfo, setIdentityInfo] = useState<IdentityInfo | null>(null);
  const [authResolved, setAuthResolved] = useState(false);
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const [recoveryText, setRecoveryText] = useState("");
  const [realAliases, setRealAliases] = useState<AliasInfo[]>([]);
  const [realGrants, setRealGrants] = useState<GrantInfo[]>([]);
  const [realAliasLabel, setRealAliasLabel] = useState("");
  const [grantAliasId, setGrantAliasId] = useState("");
  const [grantKind, setGrantKind] = useState("key");
  const [grantDomain, setGrantDomain] = useState("shop.example");
  const [grantPub, setGrantPub] = useState("");
  const [grantCategory, setGrantCategory] = useState("documents");
  const [relayGrantId, setRelayGrantId] = useState("");
  const [relayToDeviceId, setRelayToDeviceId] = useState("");
  const [relayToEncPub, setRelayToEncPub] = useState("");
  const [relaySubject, setRelaySubject] = useState("");
  const [relayText, setRelayText] = useState("");
  const [realInbox, setRealInbox] = useState<OpenedMessageInfo[]>([]);
  const [selected, setSelected] = useState<OpenedMessageInfo | null>(null);
  // Mailbox selection: "all" (general inbox) or one alias_id (its mailbox).
  const [selectedMailbox, setSelectedMailbox] = useState("all");
  const [sidebarAliasLabel, setSidebarAliasLabel] = useState("");
  const [pendingDeleteId, setPendingDeleteId] = useState("");
  const [composeToAlias, setComposeToAlias] = useState("");
  const [composeGrantId, setComposeGrantId] = useState("");
  const [showAdvanced, setShowAdvanced] = useState(false);
  // Guards settings persistence until the saved settings have been loaded,
  // so initial defaults never overwrite the stored ones.
  const settingsReady = useRef(false);

  useEffect(() => {
    if (!settingsReady.current) return;
    try {
      localStorage.setItem("selo.relayUrl", relayUrl);
      localStorage.setItem("selo.language", language);
      localStorage.setItem("selo.dark", String(dark));
      localStorage.setItem("selo.relayAliasId", relayAliasId);
    } catch {
      /* storage unavailable: settings stay in-memory */
    }
    // Durable copy in the app-data folder: survives every launch.
    void appSettingsSave({ relayUrl, language, dark }).catch(() => {
      /* browser-only dev: backend unavailable */
    });
    // authResolved included so the save also fires once settings are loaded.
  }, [relayUrl, language, dark, relayAliasId, authResolved]);

  // Notices and errors expire on their own instead of stacking up.
  useEffect(() => {
    if (!notice && !backendError) return;
    const timer = setTimeout(() => {
      setNotice("");
      setBackendError("");
    }, 6000);
    return () => clearTimeout(timer);
  }, [notice, backendError]);

  useEffect(() => {
    sessionSnapshot()
      .then(async (s) => {
        try {
          const saved = await appSettingsLoad();
          if (saved) {
            setRelayUrl(normalizeRelayUrl(saved.relayUrl));
            setLanguage(saved.language);
            setDark(saved.dark);
          }
        } catch {
          /* no backend settings yet: localStorage values already applied */
        }
        setRealAliases(s.aliases);
        setRealGrants(s.grants);
        if (s.aliases.length > 0) {
          setRelayAliasId((prev) => prev || s.aliases[0].alias_id);
        }
        // After an app restart the backend session is empty even though an
        // identity exists in the OS keystore: unlock it, then re-read the
        // snapshot so aliases/grants from the encrypted store reappear.
        try {
          setIdentityInfo(await identityUnlockKeystore());
          const fresh = await sessionSnapshot();
          setRealAliases(fresh.aliases);
          setRealGrants(fresh.grants);
          setRealInbox(fresh.messages);
          if (fresh.aliases.length > 0) {
            setRelayAliasId((prev) => prev || fresh.aliases[0].alias_id);
          }
        } catch (e) {
          const message = String(e);
          if (!message.includes("no identity stored in the system keystore yet")) {
            setBackendError(
              `Saved account could not be unlocked automatically: ${message}`,
            );
          }
          /* no saved account yet: the access screen offers create/restore */
        }
      })
      .catch(() => {
        /* browser-only dev: backend unavailable */
      })
      .finally(() => {
        settingsReady.current = true;
        setAuthResolved(true);
      });
  }, []);

  async function handleIdentityCreateKeystore() {
    try {
      const info = await identityCreateKeystore();
      setIdentityInfo(info);
      setBackendError("");
      setNotice("Account created and saved on this device (system keystore).");
    } catch (e) {
      setBackendError(String(e));
    }
  }

  // Closes the session on this device: the saved account is removed from
  // the OS keystore, so the next launch starts fresh (create or restore).
  async function handleSignOut() {
    try {
      await identityForget();
      setIdentityInfo(null);
      setUserMenuOpen(false);
      setView("inbox");
      setSelectedMailbox("all");
      setPendingDeleteId("");
      setRealAliases([]);
      setRealGrants([]);
      setRealInbox([]);
      setSelected(null);
      setBackendError("");
      setNotice("Session closed on this device. Your recovery words can restore this account anywhere.");
    } catch (e) {
      setBackendError(String(e));
    }
  }

  async function handleRestoreMnemonic() {
    try {
      const info = await identityRestoreMnemonic(recoveryText);
      setIdentityInfo(info);
      setRecoveryText("");
      setBackendError("");
      setNotice("Account restored from recovery words (real, local). Words cleared from this screen.");
    } catch (e) {
      setBackendError(String(e));
    }
  }

  // Recovery words are shown exactly once, right after creation. Once the
  // user confirms they saved them, drop them from UI state for good: the
  // account stays saved in the OS keystore and unlocks on its own.
  function handleWordsSaved() {
    setIdentityInfo((prev) => (prev ? { ...prev, mnemonic: null } : prev));
    setNotice("Recovery words hidden. Keep your offline copy safe — they are only needed to restore this account on another device or after losing this session.");
  }

  async function handleRealAlias(labelOverride?: string) {
    try {
      const alias = await aliasCreate((labelOverride ?? realAliasLabel).trim() || "Alias");
      setRealAliases((prev) => [...prev, alias]);
      setGrantAliasId(alias.alias_id);
      setRelayAliasId(alias.alias_id);
      setComposeToAlias(alias.alias_id);
      setBackendError("");
      setNotice(`Alias created: ${alias.address} — its mailbox is in the sidebar.`);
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

  // Two-step inline confirmation (window.confirm is unreliable in the
  // Tauri webview): first click arms the confirmation, second deletes.
  async function handleDeleteAlias(alias: AliasInfo) {
    if (pendingDeleteId !== alias.alias_id) {
      setPendingDeleteId(alias.alias_id);
      return;
    }
    setPendingDeleteId("");
    try {
      const warning = await aliasDelete(alias.alias_id, relayUrl);
      setRealAliases((prev) => prev.filter((a) => a.alias_id !== alias.alias_id));
      setRealGrants((prev) => prev.filter((g) => g.alias_id !== alias.alias_id));
      setRealInbox((prev) => prev.filter((m) => m.alias_id !== alias.alias_id));
      setRelayAliasId((prev) => (prev === alias.alias_id ? "" : prev));
      setGrantAliasId((prev) => (prev === alias.alias_id ? "" : prev));
      setComposeToAlias((prev) => (prev === alias.alias_id ? "" : prev));
      setSelectedMailbox((prev) => (prev === alias.alias_id ? "all" : prev));
      setBackendError("");
      setNotice(warning || "Alias deleted (device + relay).");
    } catch (e) {
      setBackendError(String(e));
    }
  }

  async function handleRelaySend() {
    const toAlias = showAdvanced && relayAliasId ? relayAliasId : composeToAlias || relayAliasId;
    const grantId = showAdvanced && relayGrantId ? relayGrantId : composeGrantId || relayGrantId;
    const toDeviceId = relayToDeviceId || identityInfo?.device_id || "";
    const toEncPub = relayToEncPub || identityInfo?.device_enc_pub || "";
    if (!toAlias) {
      setBackendError("Choose a recipient alias first (create one in Aliases).");
      return;
    }
    if (!grantId) {
      setBackendError(
        "No permission for this alias yet. Issue one in Permissions (to your own sign pub for a self-test).",
      );
      return;
    }
    try {
      const space = await relaySend({
        aliasId: toAlias,
        grantId,
        relayUrl,
        toDeviceId,
        toEncPub,
        subject: relaySubject,
        text: relayText,
      });
      setBackendError("");
      setNotice(`Delivered via relay (real) into space: ${space}`);
      setView("inbox");
      setSelectedMailbox("all");
    } catch (e) {
      setBackendError(String(e));
    }
  }

  // Fetches one mailbox ("all" = every alias) and merges the opened
  // messages into the general inbox, replacing that mailbox's slice.
  async function handleFetchMailbox(target: string) {
    const targets = target === "all" ? realAliases.map((a) => a.alias_id) : [target];
    if (targets.length === 0) {
      setBackendError("Create an alias first, then fetch its mailbox.");
      return;
    }
    let firstError = "";
    const fetched: OpenedMessageInfo[] = [];
    for (const id of targets) {
      try {
        fetched.push(...(await relayFetchInbox(id, relayUrl)));
      } catch (e) {
        if (!firstError) firstError = String(e);
      }
    }
    setRealInbox((prev) => {
      const rest =
        target === "all" ? [] : prev.filter((m) => m.alias_id !== target);
      return [...rest, ...fetched];
    });
    if (firstError) {
      setBackendError(firstError);
    } else {
      setBackendError("");
    }
  }

  async function handleRevokeGrant(grant: GrantInfo) {
    try {
      await relayRevokeGrant(grant.alias_id || relayAliasId, grant.grant_id, relayUrl);
      setRealGrants((prev) =>
        prev.map((g) => (g.grant_id === grant.grant_id ? { ...g, revoked: true } : g)),
      );
      setBackendError("");
      setNotice("Permission revoked on relay (real).");
    } catch (e) {
      setBackendError(String(e));
    }
  }

  function openMessage(message: OpenedMessageInfo) {
    setSelected(message);
    setView("reader");
  }

  const quarantineMessages = realInbox.filter((m) => m.space === "Quarantine");
  const mailboxMessages =
    selectedMailbox === "all"
      ? realInbox
      : realInbox.filter((m) => m.alias_id === selectedMailbox);
  const selectedAlias = realAliases.find((a) => a.alias_id === selectedMailbox);
  function labelFor(aliasId: string): string {
    return realAliases.find((a) => a.alias_id === aliasId)?.label ?? "Alias";
  }
  const composeGrantCandidates = realGrants.filter(
    (g) => g.alias_id === (composeToAlias || relayAliasId) && !g.revoked,
  );
  const composeGrant =
    composeGrantCandidates.find((g) => g.grant_id === composeGrantId) ??
    composeGrantCandidates[0];

  // Access gate: on launch we first look for a saved session in the OS
  // keystore. Saved account -> straight into the app. No saved account (or
  // after closing the session) -> create a new account or enter the 24
  // recovery words, like a typical sign-in screen.
  if (!authResolved) {
    return (
      <div className={dark ? "app dark gate-wrap" : "app gate-wrap"}>
        <div className="gate-card">
          <h1>SELO</h1>
          <p>Opening your saved session…</p>
        </div>
      </div>
    );
  }

  if (identityInfo?.mnemonic) {
    return (
      <div className={dark ? "app dark gate-wrap" : "app gate-wrap"}>
        <div className="gate-card">
          <h1>SELO</h1>
          <h2>Save your recovery words — shown only this once</h2>
          <p>
            Write down these 24 words and keep them somewhere safe and
            offline. When you confirm, they are erased from this screen and
            never shown again on this device. You’ll only need them if you
            close this session, lose this device, or want to open your
            account elsewhere.
          </p>
          <pre className="body">{identityInfo.mnemonic}</pre>
          {backendError && <Banner text={backendError} onClose={() => setBackendError("")} />}
          <button type="button" onClick={handleWordsSaved}>
            I’ve saved them — hide them forever and enter
          </button>
        </div>
      </div>
    );
  }

  if (!identityInfo) {
    return (
      <div className={dark ? "app dark gate-wrap" : "app gate-wrap"}>
        <div className="gate-card">
          <h1>SELO</h1>
          <p className="preview">
            Private email with your own keys. Create an account on this
            device, or enter with your 24 recovery words.
          </p>
          {notice && <Banner text={notice} onClose={() => setNotice("")} />}
          {backendError && <Banner text={backendError} onClose={() => setBackendError("")} />}
          <h2>Create a new account</h2>
          <p>
            Creates your identity here and saves it on this device. Until
            you close the session, SELO will open straight into this
            account — no password or words to type.
          </p>
          <div className="form">
            <button type="button" onClick={() => void handleIdentityCreateKeystore()}>
              Create account
            </button>
          </div>
          <h2>Enter with your 24 recovery words</h2>
          <p>
            Only for a new device or after losing your session: paste the
            words you saved when you created the account. They are cleared
            from this screen as soon as they’re accepted.
          </p>
          <div className="form">
            <textarea
              rows={3}
              value={recoveryText}
              onChange={(e) => setRecoveryText(e.currentTarget.value)}
              placeholder="word1 word2 … word24"
            />
            <button type="button" onClick={() => void handleRestoreMnemonic()}>
              Restore &amp; enter
            </button>
          </div>
          <button type="button" className="link" onClick={() => void handleSignOut()}>
            Forget the saved session on this device
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className={dark ? "app dark" : "app"}>
      <aside className="sidebar">
        <h1>SELO</h1>
        <p className="sidebar-sub">Real local identity &amp; relay sync</p>
        <button
          type="button"
          className="compose-btn"
          onClick={() => setView("compose")}
        >
          ✎ Compose
        </button>
        <div className="folder-head">Your aliases</div>
        <nav aria-label="Aliases">
          <button
            type="button"
            className={
              view === "inbox" && selectedMailbox === "all" ? "nav active" : "nav"
            }
            aria-current={
              view === "inbox" && selectedMailbox === "all" ? "page" : undefined
            }
            onClick={() => {
              setSelectedMailbox("all");
              setView("inbox");
            }}
          >
            Inbox (all)
            {realInbox.length > 0 ? (
              <span className="folder-count">{realInbox.length}</span>
            ) : (
              ""
            )}
          </button>
          {realAliases.map((a) => {
            const count = realInbox.filter((m) => m.alias_id === a.alias_id).length;
            const active = view === "inbox" && selectedMailbox === a.alias_id;
            return (
              <button
                key={a.alias_id}
                type="button"
                className={active ? "nav active" : "nav"}
                aria-current={active ? "page" : undefined}
                onClick={() => {
                  setSelectedMailbox(a.alias_id);
                  setView("inbox");
                }}
              >
                <span className="folder-label">{a.label}</span>
                {count > 0 ? <span className="folder-count">{count}</span> : ""}
              </button>
            );
          })}
          <button
            type="button"
            className={view === "quarantine" ? "nav active" : "nav"}
            aria-current={view === "quarantine" ? "page" : undefined}
            onClick={() => setView("quarantine")}
          >
            Quarantine
            {quarantineMessages.length > 0 ? (
              <span className="folder-count">{quarantineMessages.length}</span>
            ) : (
              ""
            )}
          </button>
        </nav>
        <form
          className="sidebar-create"
          onSubmit={(e) => {
            e.preventDefault();
            void handleRealAlias(sidebarAliasLabel);
            setSidebarAliasLabel("");
          }}
        >
          <input
            value={sidebarAliasLabel}
            onChange={(e) => setSidebarAliasLabel(e.currentTarget.value)}
            placeholder="New alias, e.g. Shopping"
            aria-label="New alias label"
          />
          <button type="submit">+ Add</button>
        </form>
        <div className="folder-head">Manage</div>
        <nav aria-label="Manage">
          {NAV.map((item) => (
            <button
              key={item.key}
              type="button"
              className={view === item.key ? "nav active" : "nav"}
              aria-current={view === item.key ? "page" : undefined}
              onClick={() => setView(item.key)}
            >
              {item.label}
            </button>
          ))}
        </nav>
      </aside>

      <main className="main">
        <div className="topbar">
          <div className="user-menu-wrap">
            <button
              type="button"
              className="user-chip"
              aria-haspopup="menu"
              aria-expanded={userMenuOpen}
              onClick={() => setUserMenuOpen((open) => !open)}
            >
              <span className="avatar" aria-hidden="true">
                {identityInfo.identity_id.slice(0, 2).toUpperCase()}
              </span>
              <span>Account {identityInfo.identity_id.slice(0, 8)}…</span>
              <span aria-hidden="true">▾</span>
            </button>
            {userMenuOpen && (
              <div className="user-menu" role="menu">
                <p>
                  <strong>Saved on this device</strong>
                </p>
                <p>
                  identity_id <code>{identityInfo.identity_id}</code>
                  <br />
                  device <code>{identityInfo.device_id}</code>
                  <br />
                  device_sign_pub <code>{identityInfo.device_sign_pub}</code>
                  <br />
                  device_enc_pub <code>{identityInfo.device_enc_pub}</code>
                </p>
                <p className="preview">
                  This session stays open until you close it. Recovery words
                  are only needed to open this account on another device.
                </p>
                <button type="button" onClick={() => void handleSignOut()}>
                  Close session
                </button>
              </div>
            )}
          </div>
        </div>
        {notice && <Banner text={notice} onClose={() => setNotice("")} />}
        {backendError && <Banner text={backendError} onClose={() => setBackendError("")} />}

        {view === "inbox" && (
          <section>
            <h2>{selectedMailbox === "all" ? "Inbox" : (selectedAlias?.label ?? "Alias")}</h2>
            <p className="preview">
              {selectedMailbox === "all"
                ? `${realAliases.length} aliases · ${mailboxMessages.length} messages · relay ${relayUrl}`
                : `${selectedAlias?.address ?? ""} · ${mailboxMessages.length} messages`}
            </p>
            <div className="actions">
              <button
                type="button"
                onClick={() => void handleFetchMailbox(selectedMailbox)}
              >
                {selectedMailbox === "all" ? "Fetch all" : "Fetch & open"}
              </button>
              {selectedAlias &&
                (pendingDeleteId === selectedAlias.alias_id ? (
                  <>
                    <span>Delete this alias everywhere?</span>
                    <button type="button" onClick={() => void handleDeleteAlias(selectedAlias)}>
                      Yes, delete
                    </button>
                    <button type="button" onClick={() => setPendingDeleteId("")}>
                      Cancel
                    </button>
                  </>
                ) : (
                  <button type="button" onClick={() => void handleDeleteAlias(selectedAlias)}>
                    Delete alias
                  </button>
                ))}
            </div>
            {mailboxMessages.length === 0 ? (
              <div className="card">
                <p>
                  No messages here yet. Order: create an alias (left sidebar
                  or Aliases) → Register on relay (Aliases) → issue a
                  permission to the sender (Permissions) → Compose (send) →
                  Fetch here.
                </p>
              </div>
            ) : (
              <ul className="list">
                {mailboxMessages.map((m, i) => (
                  <li key={i}>
                    <button type="button" className="row-card" onClick={() => openMessage(m)}>
                      <span>
                        <strong>{m.sender}</strong>{" "}
                        <span className="badge">{labelFor(m.alias_id)}</span>{" "}
                        <span className="badge">{m.space}</span>{" "}
                        {m.signature_verified ? "✓ verified" : "(unverified)"}
                        <br />
                        <span className="subject">{m.subject}</span>
                        <br />
                        <span className="preview">{m.text.slice(0, 70)}</span>
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>
        )}

        {view === "reader" && selected && (
          <section>
            <button type="button" className="link" onClick={() => setView("inbox")}>
              ← Back to inbox
            </button>
            <h2>{selected.subject}</h2>
            <p>
              <strong>{selected.sender}</strong>{" "}
              <span className="badge">{labelFor(selected.alias_id)}</span>{" "}
              <span className="badge">{selected.space}</span>{" "}
              {selected.signature_verified ? "✓ signature verified" : "(unverified)"}
            </p>
            <pre className="body">{selected.text}</pre>
          </section>
        )}

        {view === "compose" && (
          <section>
            <h2>New message</h2>
            <form
              className="form compose-form"
              onSubmit={(e) => {
                e.preventDefault();
                void handleRelaySend();
              }}
            >
              <label>
                From (your alias)
                <select
                  value={relayAliasId}
                  onChange={(e) => setRelayAliasId(e.currentTarget.value)}
                >
                  {realAliases.length === 0 && <option value="">No aliases yet</option>}
                  {realAliases.map((a) => (
                    <option key={a.alias_id} value={a.alias_id}>
                      {a.label} — {a.address}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                To (recipient alias)
                <select
                  value={composeToAlias || relayAliasId}
                  onChange={(e) => {
                    setComposeToAlias(e.currentTarget.value);
                    setRelayAliasId(e.currentTarget.value);
                  }}
                >
                  {realAliases.length === 0 && <option value="">No aliases yet</option>}
                  {realAliases.map((a) => (
                    <option key={a.alias_id} value={a.alias_id}>
                      {a.label} — {a.address}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Permission
                <select
                  value={composeGrant?.grant_id ?? ""}
                  onChange={(e) => setComposeGrantId(e.currentTarget.value)}
                >
                  {composeGrantCandidates.length === 0 && (
                    <option value="">No permission yet for this alias</option>
                  )}
                  {composeGrantCandidates.map((g) => (
                    <option key={g.grant_id} value={g.grant_id}>
                      {g.category} → {g.grantee.slice(0, 16)}…
                    </option>
                  ))}
                </select>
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
                  rows={7}
                  value={relayText}
                  onChange={(e) => setRelayText(e.currentTarget.value)}
                />
              </label>
              <button
                type="button"
                className="link"
                onClick={() => setShowAdvanced((v) => !v)}
              >
                {showAdvanced ? "Hide advanced (manual keys)" : "Advanced (manual keys)"}
              </button>
              {showAdvanced && (
                <>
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
                    Recipient device id (hex, blank = your own)
                    <input
                      value={relayToDeviceId}
                      onChange={(e) => setRelayToDeviceId(e.currentTarget.value)}
                    />
                  </label>
                  <label>
                    Recipient enc pub (hex, blank = your own)
                    <input
                      value={relayToEncPub}
                      onChange={(e) => setRelayToEncPub(e.currentTarget.value)}
                    />
                  </label>
                </>
              )}
              <button type="submit">Send</button>
            </form>
            <p className="preview">
              Self-test: your own alias + a permission issued to your own
              sign pub (your account menu, top-right) sends a sealed copy to
              yourself. Then fetch it in the Inbox. Relay: <code>{relayUrl}</code>
            </p>
          </section>
        )}

        {view === "aliases" && (
          <section>
            <h2>Aliases</h2>
            <div className="card">
              <h3>Your aliases</h3>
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
                <p>Create or restore your account first (access screen).</p>
              )}
              {realAliases.length === 0 ? (
                <p>No aliases yet in this session.</p>
              ) : (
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
                      </button>{" "}
                      <button
                        type="button"
                        onClick={() => {
                          void navigator.clipboard
                            ?.writeText(a.address)
                            .then(() => setNotice("Address copied."))
                            .catch(() => setBackendError("Copy failed in this environment."));
                        }}
                      >
                        Copy address
                      </button>{" "}
                      {pendingDeleteId === a.alias_id ? (
                        <>
                          <span>Delete everywhere?</span>{" "}
                          <button type="button" onClick={() => void handleDeleteAlias(a)}>
                            Yes, delete
                          </button>{" "}
                          <button type="button" onClick={() => setPendingDeleteId("")}>
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button type="button" onClick={() => void handleDeleteAlias(a)}>
                          Delete
                        </button>
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </section>
        )}

        {view === "grants" && (
          <section>
            <h2>Permissions</h2>
            <div className="card">
              <h3>Issue a permission (signed by your alias key)</h3>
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
            </div>
            <h3>Issued in this session / store</h3>
            {realGrants.length === 0 ? (
              <p>No permissions issued yet.</p>
            ) : (
              <ul className="list">
                {realGrants.map((g) => (
                  <li key={g.grant_id} className="card">
                    <code>{g.grant_id.slice(0, 16)}…</code> → {g.grantee} ({g.category}){" "}
                    <span className="badge">{g.revoked ? "revoked" : "active"}</span>
                    {!g.revoked && (
                      <>
                        {" "}
                        <button type="button" onClick={() => void handleRevokeGrant(g)}>
                          Revoke
                        </button>
                      </>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>
        )}

        {view === "quarantine" && (
          <section>
            <h2>Quarantine</h2>
            <p>
              Contact requests and unprivileged mail land here first. Fetch
              the relay inbox to see what arrived (classified locally).
            </p>
            <button type="button" onClick={() => void handleFetchMailbox("all")}>
              Fetch from relay
            </button>
            {quarantineMessages.length === 0 ? (
              <p>Nothing quarantined in the fetched inbox.</p>
            ) : (
              <ul className="list">
                {quarantineMessages.map((m, i) => (
                  <li key={i}>
                    <button type="button" className="row-card" onClick={() => openMessage(m)}>
                      <span>
                        <strong>{m.sender}</strong> <span className="badge">{m.kind}</span>
                        <br />
                        <span className="subject">{m.subject}</span>
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
            <p className="preview">
              Accept/block actions for quarantined messages arrive with the
              classification slice; for now they are read-only here.
            </p>
          </section>
        )}

        {view === "settings" && (
          <section>
            <h2>Settings</h2>
            <form
              className="form"
              onSubmit={(e) => {
                e.preventDefault();
                setRelayUrl((prev) => normalizeRelayUrl(prev));
                setNotice("Settings saved.");
              }}
            >
              <label>
                Relay URL
                <input
                  value={relayUrl}
                  onChange={(e) => setRelayUrl(e.currentTarget.value)}
                />
                <span className="preview">
                  For the local relay use http://127.0.0.1:8080 (the https://
                  form also works — loopback always means http here).
                </span>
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
              <h3>Migration from classic email</h3>
              <p>
                Local importer and SMTP bridge arrive in Phase 6 (see
                MIGRATION.md). No classic-mail features are available in this
                build yet.
              </p>
            </div>
            <div className="card">
              <h3>About this build</h3>
              <p>
                SELO desktop (Tauri 2 + React), real local identity via
                `selo-client`, sync against your relay. Development build —
                not audited, do not use for sensitive communication.
              </p>
            </div>
          </section>
        )}
      </main>
    </div>
  );
}

export default App;
