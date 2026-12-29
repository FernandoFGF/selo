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
  grantee: string;
  category: string;
}

export interface SessionSnapshot {
  has_identity: boolean;
  aliases: AliasInfo[];
  grants: GrantInfo[];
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

export function aliasCreate(label: string, domain?: string): Promise<AliasInfo> {
  return invoke<AliasInfo>("alias_create", { label, domain: domain ?? null });
}

export interface GrantIssueArgs {
  alias_id: string;
  grantee_kind: string;
  grantee_domain: string;
  grantee_pub: string;
  category: string;
  max_messages: number;
  period_days: number;
  rate_per_day: number;
  label: string | null;
}

export function grantIssue(args: GrantIssueArgs): Promise<GrantInfo> {
  return invoke<GrantInfo>("grant_issue", { ...args });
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
