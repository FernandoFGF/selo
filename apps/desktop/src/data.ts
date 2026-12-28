export type Space = "Personal" | "Documents" | "Commercial" | "Quarantine";

export interface SimMessage {
  id: string;
  space: Exclude<Space, "Quarantine">;
  sender: string;
  badge: string;
  subject: string;
  preview: string;
  body: string;
  date: string;
  attachment?: string;
}

export interface SimQuarantineItem {
  id: string;
  sender: string;
  kind: string;
  subject: string;
  preview: string;
  date: string;
}

export interface SimAlias {
  id: string;
  label: string;
  address: string;
  categories: string;
  admission: string;
  state: "active" | "disabled";
}

export interface SimGrant {
  id: string;
  grantee: string;
  aliasLabel: string;
  category: string;
  quota: string;
  expires: string;
  status: "active" | "revoked";
}

export const initialMessages: SimMessage[] = [
  {
    id: "msg-1",
    space: "Personal",
    sender: "Marta",
    badge: "Contact",
    subject: "Dinner on Sunday?",
    preview: "Hi! Are you coming over on Sunday? I'll cook…",
    body: "Hi!\n\nAre you coming over on Sunday? I'll cook paella, please bring dessert.\n\nLove,\nMarta",
    date: "09:41",
  },
  {
    id: "msg-2",
    space: "Documents",
    sender: "RS Components",
    badge: "Verified domain",
    subject: "Invoice INV-2026-118",
    preview: "Your invoice is ready. Order paid and shipped…",
    body: "Hello,\n\nYour invoice INV-2026-118 is ready (simulated data).\nOrder paid and shipped. Thank you for shopping with us.\n\nRS Components",
    date: "Yesterday",
    attachment: "invoice-INV-2026-118.pdf",
  },
  {
    id: "msg-3",
    space: "Documents",
    sender: "City Council",
    badge: "Verified domain",
    subject: "Tax certificate 2026",
    preview: "Your 2026 tax certificate is available to download…",
    body: "Your 2026 tax certificate is available (simulated data).\nReference: TAX-2026-0042.",
    date: "Mon",
    attachment: "tax-certificate-2026.pdf",
  },
  {
    id: "msg-4",
    space: "Commercial",
    sender: "Newsletter · Tech Weekly",
    badge: "Verified domain",
    subject: "This week in tech",
    preview: "Rust, local-first apps and the future of email…",
    body: "This week in tech (simulated data):\n\n- Local-first apps keep growing\n- Rust toolchains keep getting faster\n- Email is getting a reboot",
    date: "Tue",
  },
];

export const initialQuarantine: SimQuarantineItem[] = [
  {
    id: "q-1",
    sender: "unknown-sender@relay.example",
    kind: "Contact request",
    subject: "Quick question about the workshop",
    preview: "Hello, I found your contact address and wanted to ask…",
    date: "08:12",
  },
  {
    id: "q-2",
    sender: "shop@old-provider.example (via bridge)",
    kind: "Classic email",
    subject: "Your order has shipped",
    preview: "Tracking number ES-8841…",
    date: "Yesterday",
  },
  {
    id: "q-3",
    sender: "promo@deals.example",
    kind: "Contact request",
    subject: "50% off this weekend only!!",
    preview: "Don't miss our amazing offer…",
    date: "Mon",
  },
];

export const initialAliases: SimAlias[] = [
  {
    id: "a-1",
    label: "Bank",
    address: "m7qk3x9p2w8r4t6y5c3v7bn1kq@relay.example",
    categories: "Documents",
    admission: "grants_only",
    state: "active",
  },
  {
    id: "a-2",
    label: "RS purchases",
    address: "kq3m7x9p2w8r4t6y5c3v7bn1mza@relay.example",
    categories: "Documents, Commercial",
    admission: "contact_requests",
    state: "active",
  },
  {
    id: "a-3",
    label: "Personal",
    address: "z4x7c2v9b5n8m3k6p1q4w7r2ty@relay.example",
    categories: "Personal, Documents",
    admission: "contact_requests",
    state: "active",
  },
];

export const initialGrants: SimGrant[] = [
  {
    id: "g-1",
    grantee: "RS Components",
    aliasLabel: "RS purchases",
    category: "Documents",
    quota: "3 / 100 this period",
    expires: "2027-03-01",
    status: "active",
  },
  {
    id: "g-2",
    grantee: "RS Components (offers)",
    aliasLabel: "RS purchases",
    category: "Commercial",
    quota: "12 / 50 this period",
    expires: "2027-01-15",
    status: "active",
  },
  {
    id: "g-3",
    grantee: "Old shop (bridge)",
    aliasLabel: "Personal",
    category: "Personal",
    quota: "Legacy allowlist",
    expires: "2026-12-31",
    status: "active",
  },
];

export const recoveryWords = [
  "abandon", "ability", "able", "about", "above", "absent",
  "absorb", "abstract", "absurd", "abuse", "access", "accident",
  "account", "accuse", "achieve", "acid", "acoustic", "acquire",
  "across", "act", "action", "actor", "actress", "actual",
];
