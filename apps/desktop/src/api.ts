import { invoke } from "@tauri-apps/api/core";

export interface IdentityInfo {
  identity_id: string;
  device_id: string;
  device_sign_pub: string;
  device_enc_pub: string;
  mnemonic: string | null;
  backup: number[];
}

export interface AliasInfo {
  label: string;
  address: string;
  alias_id: string;
  sign_pub: string;
}

export interface GrantInfo {
  grant_id: string;
  alias_id: string;
  grantee: string;
  category: string;
  revoked: boolean;
}

export interface SessionSnapshot {
  has_identity: boolean;
  aliases: AliasInfo[];
  grants: GrantInfo[];
  messages: OpenedMessageInfo[];
}

export function identityCreate(passphrase: string): Promise<IdentityInfo> {
  return invoke<IdentityInfo>("identity_create", { passphrase });
}

export function identityUnlock(
  passphrase: string,
  backup: number[],
): Promise<IdentityInfo> {
  return invoke<IdentityInfo>("identity_unlock", { passphrase, backup });
}

export function identityCreateKeystore(): Promise<IdentityInfo> {
  return invoke<IdentityInfo>("identity_create_keystore", {});
}

export function identityUnlockKeystore(): Promise<IdentityInfo> {
  return invoke<IdentityInfo>("identity_unlock_keystore", {});
}

export function identityForget(): Promise<void> {
  return invoke<void>("identity_forget", {});
}

export interface AppSettings {
  relayUrl: string;
  language: string;
  dark: boolean;
}

export function appSettingsLoad(): Promise<AppSettings | null> {
  return invoke<AppSettings | null>("app_settings_load", {});
}

export function appSettingsSave(settings: AppSettings): Promise<void> {
  return invoke<void>("app_settings_save", { settings });
}

export function identityRestoreMnemonic(words: string): Promise<IdentityInfo> {
  return invoke<IdentityInfo>("identity_restore_mnemonic", { words });
}

export function aliasCreate(label: string, domain?: string): Promise<AliasInfo> {
  return invoke<AliasInfo>("alias_create", { label, domain: domain ?? null });
}

export interface GrantIssueArgs {
  aliasId: string;
  granteeKind: string;
  granteeDomain: string;
  granteePub: string;
  category: string;
  maxMessages: number;
  periodDays: number;
  ratePerDay: number;
  label: string | null;
}

export function grantIssue(args: GrantIssueArgs): Promise<GrantInfo> {
  return invoke<GrantInfo>("grant_issue", {
    aliasId: args.aliasId,
    granteeKind: args.granteeKind,
    granteeDomain: args.granteeDomain,
    granteePub: args.granteePub,
    category: args.category,
    maxMessages: args.maxMessages,
    periodDays: args.periodDays,
    ratePerDay: args.ratePerDay,
    label: args.label,
  });
}

export interface OpenedMessageInfo {
  subject: string;
  text: string;
  sender: string;
  signature_verified: boolean;
  space: string;
  kind: string;
  alias_id: string;
}

export function relayRevokeGrant(
  aliasId: string,
  grantId: string,
  relayUrl: string,
): Promise<void> {
  return invoke<void>("relay_revoke_grant", {
    aliasId,
    grantId,
    relayUrl,
  });
}

export function aliasDelete(aliasId: string, relayUrl: string): Promise<string> {
  return invoke<string>("alias_delete", { aliasId, relayUrl });
}

export function relayRegisterAlias(
  aliasId: string,
  relayUrl: string,
): Promise<AliasInfo> {
  return invoke<AliasInfo>("relay_register_alias", {
    aliasId,
    relayUrl,
  });
}

export function relaySend(args: {
  aliasId: string;
  grantId: string;
  relayUrl: string;
  toDeviceId: string;
  toEncPub: string;
  subject: string;
  text: string;
}): Promise<string> {
  return invoke<string>("relay_send", {
    aliasId: args.aliasId,
    grantId: args.grantId,
    relayUrl: args.relayUrl,
    toDeviceId: args.toDeviceId,
    toEncPub: args.toEncPub,
    subject: args.subject,
    text: args.text,
  });
}

export function relayFetchInbox(
  aliasId: string,
  relayUrl: string,
): Promise<OpenedMessageInfo[]> {
  return invoke<OpenedMessageInfo[]>("relay_fetch_inbox", {
    aliasId,
    relayUrl,
  });
}

export function sessionSnapshot(): Promise<SessionSnapshot> {
  return invoke<SessionSnapshot>("session_snapshot");
}

export function bytesToBase64(bytes: number[]): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    binary += String.fromCharCode(...bytes.slice(i, i + 8192));
  }
  return btoa(binary);
}

export function base64ToBytes(text: string): number[] {
  const binary = atob(text.trim());
  return Array.from(binary, (c) => c.charCodeAt(0));
}
