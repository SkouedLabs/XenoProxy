/** What a node kind looks like, and the vocabularies the forms suggest. */

import { useQuery } from '@tanstack/react-query';
import {
  AtSign,
  Award,
  Bitcoin,
  Building2,
  Bug,
  Camera,
  Car,
  Circle,
  CircleUser,
  Coins,
  Contact,
  Cpu,
  CreditCard,
  Database,
  FileBadge,
  FileText,
  Fingerprint,
  Flag,
  Globe,
  Hash,
  Image,
  Key,
  Laptop,
  Link,
  Lock,
  Mail,
  MapPin,
  MessageCircle,
  Network,
  Phone,
  Plane,
  Plug,
  Radar,
  Server,
  Shield,
  ShoppingCart,
  Smartphone,
  StickyNote,
  Tag,
  User,
  Users,
  Waypoints,
  Wifi,
  type LucideIcon,
} from 'lucide-react';

import { KIND_COLOUR } from '@/features/jobs/components/RelationGraph';
import { strings } from '@/lib/i18n';
import { investigationsApi, type CustomKind } from './api';

const COLOURS: Record<string, string> = {
  ...KIND_COLOUR,
  email: 'var(--color-warning)',
  username: 'var(--color-primary)',
  account: 'var(--color-primary)',
  person: 'var(--color-success)',
  organization: 'var(--color-success)',
  location: 'var(--color-warning)',
  phone: 'var(--color-warning)',
  crypto: 'var(--color-warning)',
  nft_collection: 'var(--color-info)',
  tracker: 'var(--color-danger)',
  infection: 'var(--color-danger)',
  favicon: 'var(--color-info)',
  fingerprint: 'var(--color-info)',
  service: 'var(--color-content-muted)',
};

const ICONS: Record<string, LucideIcon> = {
  ip: Server,
  domain: Globe,
  url: Link,
  hash: Fingerprint,
  email: AtSign,
  username: User,
  account: CircleUser,
  person: Contact,
  organization: Building2,
  location: MapPin,
  city: MapPin,
  country: Flag,
  asn: Waypoints,
  prefix: Network,
  certificate: FileBadge,
  issuer: Award,
  technology: Cpu,
  service: Plug,
  port: Plug,
  tracker: Radar,
  favicon: Image,
  fingerprint: Fingerprint,
  infection: Bug,
  cve: Bug,
  phone: Phone,
  crypto: Coins,
  nft_collection: Image,
  registrar: Building2,
  contact: Contact,
  tag: Tag,
  note: StickyNote,
  generic: Hash,
};

/** The icons offered for a custom kind, by the name the server stores. */
export const ICON_CHOICES: Record<string, LucideIcon> = {
  circle: Circle,
  tag: Tag,
  user: User,
  users: Users,
  contact: Contact,
  building: Building2,
  'map-pin': MapPin,
  phone: Phone,
  smartphone: Smartphone,
  laptop: Laptop,
  server: Server,
  database: Database,
  cpu: Cpu,
  wifi: Wifi,
  network: Network,
  globe: Globe,
  link: Link,
  mail: Mail,
  message: MessageCircle,
  image: Image,
  camera: Camera,
  file: FileText,
  key: Key,
  lock: Lock,
  shield: Shield,
  bug: Bug,
  radar: Radar,
  flag: Flag,
  'credit-card': CreditCard,
  bitcoin: Bitcoin,
  coins: Coins,
  cart: ShoppingCart,
  car: Car,
  plane: Plane,
};

/** Custom kinds, as last read from the server. A shipped kind keeps its own look. */
let custom = new Map<string, CustomKind>();

/** Loads the custom kinds, so that `colourOf` and `iconOf` know them. */
export function useCustomKinds() {
  return useQuery({
    queryKey: ['investigations', 'kinds'],
    queryFn: async () => {
      const rows = await investigationsApi.kinds();
      custom = new Map(rows.map((row) => [row.name, row]));
      return rows;
    },
    staleTime: 60_000,
  });
}

export function customKind(kind: string): CustomKind | undefined {
  return custom.get(kind);
}

export function colourOf(kind: string): string {
  return COLOURS[kind] ?? custom.get(kind)?.colour ?? 'var(--color-content-muted)';
}

export function iconOf(kind: string): LucideIcon {
  return ICONS[kind] ?? ICON_CHOICES[custom.get(kind)?.icon ?? ''] ?? Circle;
}

/** Suggested in the kind fields; any other lower-case word is accepted. */
export const KINDS = [
  'domain',
  'ip',
  'url',
  'email',
  'username',
  'account',
  'person',
  'organization',
  'phone',
  'location',
  'asn',
  'prefix',
  'hash',
  'crypto',
  'certificate',
  'technology',
  'tracker',
  'favicon',
  'fingerprint',
  'note',
];

export const RELATIONS = [
  'related_to',
  'owns',
  'operated_by',
  'works_for',
  'hosted_on',
  'communicates_with',
  'member_of',
  'alias_of',
];

/** Analyst marks. They are the analyst's own code, so they are fixed hues, not theme tokens. */
export const FLAGS: { name: string; colour: string }[] = [
  { name: 'red', colour: '#ef4444' },
  { name: 'orange', colour: '#f97316' },
  { name: 'yellow', colour: '#eab308' },
  { name: 'green', colour: '#22c55e' },
  { name: 'blue', colour: '#3b82f6' },
  { name: 'purple', colour: '#a855f7' },
];

export function flagColour(flag: string | null): string | null {
  return FLAGS.find((item) => item.name === flag)?.colour ?? null;
}

export const INTERACTION_TONE = {
  passive: 'success',
  active: 'danger',
  local: 'neutral',
} as const;

export function originOf(origin: string): string {
  if (origin === 'manual') return strings.kinds.addedByHand;
  if (origin === 'import') return 'imported';
  return origin.replace('scan:', 'found by ');
}
