/** The application shell: top bar, sidebar, breadcrumb and page header. */

import clsx from 'clsx';
import {
  Bot,
  Braces,
  ChevronLeft,
  BellRing,
  ChevronRight,
  CircleHelp,
  Clipboard,
  Database,
  Fingerprint,
  Gauge,
  Network,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu as MenuIcon,
  Moon,
  Puzzle,
  Radar,
  BarChart3,
  ScrollText,
  Search,
  Settings,
  SlidersHorizontal,
  Sun,
  Users,
  UsersRound,
  X,
  FileCode2,
} from 'lucide-react';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom';

import { Badge, Button, Menu, MenuItem } from '@/components/ui';
import { LegalBanner } from '@/components/ui/LegalBanner';
import { LogoMark } from '@/components/ui/Logo';
import { usePluginAlerts } from '@/features/admin/usePluginAlerts';
import { useInvestigationAvailability } from '@/features/investigations/api';
import { NewSignInNotice } from '@/features/auth/components/NewSignInNotice';
import { useLegalBanners } from '@/features/legal/useLegalBanners';
import { initialsOf } from '@/lib/format';
import { fill, strings } from '@/lib/i18n';
import { confirmLeave } from '@/lib/useUnsavedChanges';
import { useAuth } from './auth-context';
import { useTheme } from './theme';

const SIDEBAR_STATE_KEY = 'xenoproxy.sidebar.collapsed';

interface NavItem {
  to: string;
  label: string;
  icon: ReactNode;
  permission?: string;
  /** Shown beside the label when above zero. */
  badge?: { count: number; tone: 'danger' | 'warning' };
}

const MAIN_NAV: NavItem[] = [
  {
    to: '/scan',
    label: strings.nav.newScan,
    icon: <Radar className="h-[18px] w-[18px]" aria-hidden />,
  },
  {
    to: '/jobs',
    label: strings.nav.jobs,
    icon: <Clipboard className="h-[18px] w-[18px]" aria-hidden />,
  },
  {
    to: '/iocs',
    label: strings.nav.iocs,
    icon: <Fingerprint className="h-[18px] w-[18px]" aria-hidden />,
    permission: 'jobs:export',
  },
  {
    to: '/dashboard',
    label: strings.nav.dashboard,
    icon: <LayoutDashboard className="h-[18px] w-[18px]" aria-hidden />,
  },
  {
    to: '/assistant',
    label: strings.nav.assistant,
    icon: <Bot className="h-[18px] w-[18px]" aria-hidden />,
  },
  {
    to: '/settings',
    label: strings.nav.myAccess,
    icon: <KeyRound className="h-[18px] w-[18px]" aria-hidden />,
  },
];

/** Shown only while the experimental feature is on in the instance settings. */
const INVESTIGATIONS_NAV: NavItem = {
  to: '/investigations',
  label: strings.nav.investigations,
  icon: <Network className="h-[18px] w-[18px]" aria-hidden />,
  permission: 'jobs:read',
};

const PLUGIN_ALERTS_PATH = '/admin/plugin-alerts';

/** What the analyses run on. */
const ANALYSIS_NAV: NavItem[] = [
  {
    to: '/admin/plugins',
    label: strings.nav.plugins,
    icon: <Settings className="h-[18px] w-[18px]" aria-hidden />,
    permission: 'analyzers:manage',
  },
  {
    to: PLUGIN_ALERTS_PATH,
    label: strings.nav.pluginAlerts,
    icon: <BellRing className="h-[18px] w-[18px]" aria-hidden />,
    permission: 'analyzers:manage',
  },
  {
    to: '/admin/playbooks',
    label: strings.nav.playbooks,
    icon: <Clipboard className="h-[18px] w-[18px]" aria-hidden />,
    permission: 'playbooks:manage',
  },
  {
    to: '/admin/plugin-packages',
    label: strings.nav.pluginPackages,
    icon: <Puzzle className="h-[18px] w-[18px]" aria-hidden />,
    permission: 'plugins:manage',
  },
  {
    to: '/admin/refexposer',
    label: strings.nav.refexposer,
    icon: <Database className="h-[18px] w-[18px]" aria-hidden />,
    permission: 'analyzers:manage',
  },
  {
    to: '/admin/xeno-score',
    label: strings.nav.xenoScore,
    icon: <Gauge className="h-[18px] w-[18px]" aria-hidden />,
    permission: 'settings:manage',
  },
  {
    to: '/admin/yara',
    label: strings.nav.yaraRules,
    icon: <FileCode2 className="h-[18px] w-[18px]" aria-hidden />,
    permission: 'plugins:manage',
  },
];

/** The instance and the people on it. */
const ADMIN_NAV: NavItem[] = [
  {
    to: '/admin/settings',
    label: strings.nav.settings,
    icon: <SlidersHorizontal className="h-[18px] w-[18px]" aria-hidden />,
    permission: 'settings:manage',
  },
  {
    to: '/admin/groups',
    label: strings.nav.groups,
    icon: <UsersRound className="h-[18px] w-[18px]" aria-hidden />,
    permission: 'groups:manage',
  },
  {
    to: '/admin/users',
    label: strings.nav.users,
    icon: <Users className="h-[18px] w-[18px]" aria-hidden />,
    permission: 'users:manage',
  },
  {
    to: '/admin/usage',
    label: strings.nav.usage,
    icon: <BarChart3 className="h-[18px] w-[18px]" aria-hidden />,
    permission: 'stats:read',
  },
  {
    to: '/admin/audit',
    label: strings.nav.audit,
    icon: <ScrollText className="h-[18px] w-[18px]" aria-hidden />,
    permission: 'audit:read',
  },
];

function readCollapsed(): boolean {
  try {
    return window.localStorage.getItem(SIDEBAR_STATE_KEY) === 'true';
  } catch {
    return false;
  }
}

function SidebarLink({ item, collapsed }: { item: NavItem; collapsed: boolean }) {
  return (
    <NavLink
      to={item.to}
      title={collapsed ? item.label : undefined}
      className={({ isActive }) =>
        clsx(
          'group relative flex items-center gap-3 rounded-lg py-2 text-sm',
          'transition-colors duration-fast ease-out',
          collapsed ? 'justify-center px-0' : 'px-3',
          isActive
            ? 'bg-primary-soft font-medium text-primary'
            : 'text-muted hover:bg-surface-hover hover:text-content',
        )
      }
    >
      {({ isActive }) => (
        <>
          {/* The active marker is a bar on the rail rather than a filled row:
              it survives collapsing, where a label would not. */}
          <span
            className={clsx(
              'absolute left-0 top-1/2 h-5 w-[3px] -translate-y-1/2 rounded-r-pill bg-primary',
              'transition-opacity duration-base ease-out',
              isActive ? 'opacity-100' : 'opacity-0',
            )}
            aria-hidden
          />
          <span className="relative inline-flex">
            {item.icon}
            {/* Collapsed, there is no room for a number: a dot on the icon says the same. */}
            {collapsed && item.badge ? (
              <span
                className={clsx(
                  'absolute -right-1 -top-1 h-2 w-2 rounded-pill',
                  item.badge.tone === 'danger' ? 'bg-danger' : 'bg-warning',
                )}
                aria-hidden
              />
            ) : null}
          </span>
          {collapsed ? null : (
            <span className="truncate" title={item.label}>
              {item.label}
            </span>
          )}
          {!collapsed && item.badge ? (
            <Badge
              tone={item.badge.tone}
              className="ml-auto"
              title={fill(
                item.badge.count === 1
                  ? strings.appShell.countPluginAlert
                  : strings.appShell.countPluginAlerts,
                { count: item.badge.count },
              )}
            >
              {item.badge.count}
            </Badge>
          ) : null}
        </>
      )}
    </NavLink>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  const { user, signOut, can } = useAuth();
  const { theme, setTheme } = useTheme();
  const navigate = useNavigate();
  const location = useLocation();
  const legalBanners = useLegalBanners();
  const [collapsed, setCollapsed] = useState(readCollapsed);
  // The drawer is the narrow-window form of the same navigation. It is not
  // remembered: it is a transient overlay, and reopening it on every page load
  // would cover the content the reader came for.
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [search, setSearch] = useState('');
  const searchRef = useRef<HTMLInputElement>(null);
  const drawerRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    try {
      window.localStorage.setItem(SIDEBAR_STATE_KEY, String(collapsed));
    } catch {
      // The preference is a convenience; a failed write is not an error.
    }
  }, [collapsed]);

  // Following a link is the point of opening the drawer, so it closes itself.
  useEffect(() => {
    setDrawerOpen(false);
  }, [location.pathname]);

  // While it covers the page, the page must not scroll behind it.
  useEffect(() => {
    if (!drawerOpen) return undefined;
    const previous = window.document.body.style.overflow;
    window.document.body.style.overflow = 'hidden';
    return () => {
      window.document.body.style.overflow = previous;
    };
  }, [drawerOpen]);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      const target = event.target as HTMLElement | null;
      const typing =
        target?.tagName === 'INPUT' || target?.tagName === 'TEXTAREA' || target?.isContentEditable;
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        searchRef.current?.focus();
      } else if (event.key === '/' && !typing) {
        event.preventDefault();
        searchRef.current?.focus();
      } else if (event.key === 'Escape') {
        setDrawerOpen((open) => {
          // Focus goes back to the button that opened it, or the reader is left
          // with nothing selected in the middle of the page.
          if (open) drawerRef.current?.focus();
          return false;
        });
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  function submitSearch(event: React.FormEvent) {
    event.preventDefault();
    const term = search.trim();
    if (term && confirmLeave()) navigate(`/jobs?search=${encodeURIComponent(term)}`);
  }

  const investigationsOn = useInvestigationAvailability().data?.enabled === true;
  const mainItems = investigationsOn
    ? [...MAIN_NAV.slice(0, 2), INVESTIGATIONS_NAV, ...MAIN_NAV.slice(2)]
    : MAIN_NAV;
  const pluginAlerts = usePluginAlerts(can('analyzers:manage')).data;
  const adminGroups = [
    { label: strings.nav.analysisGroup, items: ANALYSIS_NAV },
    { label: strings.nav.adminGroup, items: ADMIN_NAV },
  ]
    .map((group) => ({
      label: group.label,
      items: group.items
        .filter((item) => !item.permission || can(item.permission))
        .map((item) =>
          item.to === PLUGIN_ALERTS_PATH && pluginAlerts && pluginAlerts.total > 0
            ? {
                ...item,
                badge: {
                  count: pluginAlerts.total,
                  tone: pluginAlerts.critical > 0 ? ('danger' as const) : ('warning' as const),
                },
              }
            : item,
        ),
    }))
    .filter((group) => group.items.length > 0);
  const displayName = user?.display_name ?? user?.username ?? '';
  const railCollapsed = collapsed && !drawerOpen;

  return (
    <div className="flex min-h-full flex-col">
      <header
        // The side columns may shrink (minmax(0, 1fr)): with a plain 1fr they grow to
        // their content, and the logo and buttons spill under the search field when the
        // window narrows. The search column only exists from md up; below it the bar has
        // two cells, the brand and the actions.
        className="glass sticky top-0 z-30 grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3 border-b border-border px-3 sm:px-4 md:grid-cols-[minmax(0,1fr)_minmax(12rem,16rem)_minmax(0,1fr)] lg:grid-cols-[minmax(0,1fr)_minmax(12rem,28rem)_minmax(0,1fr)]"
        style={{ height: 'var(--topbar-height)' }}
      >
        <div className="flex min-w-0 items-center gap-3">
          <Button
            ref={drawerRef}
            variant="ghost"
            className="lg:hidden"
            aria-label={strings.appShell.openTheNavigation}
            aria-expanded={drawerOpen}
            aria-controls="main-navigation"
            onClick={() => setDrawerOpen(true)}
            icon={<MenuIcon className="h-5 w-5" aria-hidden />}
          />

          <Link
            to="/scan"
            className="flex min-w-0 items-center gap-2.5 rounded-md px-1 py-1"
            aria-label={strings.app.home}
          >
            <LogoMark size={26} className="shrink-0" />
            <span className="hidden truncate text-gradient text-base font-bold tracking-[0.16em] sm:block">
              {strings.app.name}
            </span>
          </Link>
        </div>

        <form onSubmit={submitSearch} className="hidden min-w-0 w-full max-w-[28rem] md:block">
          <label className="sr-only" htmlFor="global-search">
            {strings.appShell.searchJobsByObservable}
          </label>
          <div className="group relative">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-faint"
              aria-hidden
            />
            <input
              id="global-search"
              ref={searchRef}
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder={strings.appShell.searchAnObservable}
              className={clsx(
                'h-9 w-full rounded-pill border border-border bg-surface-sunken pl-9 pr-16 text-sm',
                'transition-[border-color,box-shadow] duration-fast ease-out placeholder:text-faint',
                'hover:border-border-strong focus:border-primary focus:shadow-accent focus:outline-none',
              )}
            />
            <span className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2">
              <kbd className="kbd">Ctrl K</kbd>
            </span>
          </div>
        </form>

        <div className="flex items-center justify-end gap-1">
          <Button
            variant="ghost"
            aria-label={
              theme === 'dark'
                ? strings.appShell.useTheLightTheme
                : strings.appShell.useTheDarkTheme
            }
            onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
            icon={
              theme === 'dark' ? (
                <Sun className="h-[18px] w-[18px]" aria-hidden />
              ) : (
                <Moon className="h-[18px] w-[18px]" aria-hidden />
              )
            }
          />
          <Button
            variant="ghost"
            aria-label={strings.appShell.openTheHelpForThisPage}
            onClick={() => confirmLeave() && navigate('/help')}
            icon={<CircleHelp className="h-[18px] w-[18px]" aria-hidden />}
          />
          {/* A plain link: the API reference is served by the backend, not the app. */}
          <a
            href="/api/docs"
            target="_blank"
            rel="noopener noreferrer"
            aria-label={strings.appShell.openTheApiReferenceSwagger}
            title={strings.appShell.apiReferenceSwagger}
            className="inline-flex h-9 w-9 items-center justify-center rounded-md text-muted transition-colors duration-fast ease-out hover:bg-surface-hover hover:text-content focus-visible:shadow-focus focus-visible:outline-none"
          >
            <Braces className="h-[18px] w-[18px]" aria-hidden />
          </a>

          <Menu
            trigger={({ open, toggle }) => (
              <button
                type="button"
                onClick={toggle}
                aria-haspopup="menu"
                aria-expanded={open}
                className={clsx(
                  'ml-1 flex items-center gap-2 rounded-pill border border-transparent py-1 pl-1 pr-1.5',
                  'transition-colors duration-fast ease-out hover:bg-surface-hover',
                  'focus-visible:shadow-focus focus-visible:outline-none',
                  open && 'border-border bg-surface-hover',
                )}
              >
                <span className="sr-only">
                  {fill(strings.appShell.accountMenuForDisplayname, { displayName })}
                </span>
                <span
                  className={clsx(
                    'grid h-7 w-7 shrink-0 place-items-center rounded-pill text-[11px] font-semibold',
                    'bg-gradient-to-br from-accent-from to-accent-to text-primary-content',
                  )}
                  aria-hidden
                >
                  {initialsOf(displayName)}
                </span>
                <span
                  className="hidden max-w-36 truncate text-sm font-medium sm:block"
                  title={displayName}
                  aria-hidden
                >
                  {displayName}
                </span>
              </button>
            )}
          >
            {({ close }) => (
              <>
                <div className="border-b border-border-subtle px-2.5 pb-2 pt-1.5">
                  <p className="truncate text-sm font-medium" title={displayName}>
                    {displayName}
                  </p>
                  <p className="truncate text-xs text-muted" title={user?.email ?? user?.username}>
                    {user?.email ?? user?.username}
                  </p>
                  {user?.role ? (
                    <Badge tone="primary" className="mt-1.5">
                      {user.role}
                    </Badge>
                  ) : null}
                </div>
                <div className="pt-1">
                  <MenuItem
                    icon={<KeyRound className="h-4 w-4" aria-hidden />}
                    onClick={() => {
                      close();
                      if (confirmLeave()) navigate('/settings');
                    }}
                  >
                    {strings.nav.myAccess}
                  </MenuItem>
                  <MenuItem
                    icon={<CircleHelp className="h-4 w-4" aria-hidden />}
                    onClick={() => {
                      close();
                      if (confirmLeave()) navigate('/help');
                    }}
                  >
                    {strings.nav.help}
                  </MenuItem>
                  <MenuItem
                    tone="danger"
                    icon={<LogOut className="h-4 w-4" aria-hidden />}
                    onClick={() => {
                      close();
                      if (confirmLeave()) void signOut();
                    }}
                  >
                    {strings.nav.signOut}
                  </MenuItem>
                </div>
              </>
            )}
          </Menu>
        </div>
      </header>

      <div className="flex flex-1 items-start">
        {/* The drawer's backdrop. It closes on a click, which is what a reader
            expects of an overlay, and it only exists while the drawer is open. */}
        {drawerOpen ? (
          <div
            className="fixed inset-0 z-30 bg-black/60 backdrop-blur-sm lg:hidden"
            onClick={() => setDrawerOpen(false)}
            aria-hidden
          />
        ) : null}

        <nav
          id="main-navigation"
          aria-label={strings.appShell.mainNavigation}
          className={clsx(
            'shrink-0 border-r border-border bg-surface/60 p-2.5',
            // Above the breakpoint it is part of the layout. Below it, it is an
            // overlay that slides in, so the content keeps the full width.
            'flex flex-col',
            'transition-[width] duration-base ease-out',
            // The navigation stays put while a long settings page scrolls:
            // it sticks under the top bar and takes exactly the remaining
            // height, scrolling on its own if the entries do not fit.
            'lg:sticky lg:top-[var(--topbar-height)]',
            'lg:h-[calc(100vh-var(--topbar-height))] lg:overflow-y-auto',
            'max-lg:fixed max-lg:inset-y-0 max-lg:left-0 max-lg:z-40 max-lg:w-64 max-lg:bg-surface',
            // Hidden as well as moved away: off screen alone would leave its
            // links in the Tab order.
            'max-lg:transition-[transform,visibility]',
            drawerOpen ? 'max-lg:translate-x-0' : 'max-lg:invisible max-lg:-translate-x-full',
          )}
          style={{
            width: collapsed ? 'var(--sidebar-width-collapsed)' : 'var(--sidebar-width)',
          }}
        >
          <div className="mb-2 flex items-center justify-between lg:hidden">
            <span className="px-2 text-sm font-semibold">{strings.appShell.menu}</span>
            <Button
              variant="ghost"
              aria-label={strings.appShell.closeTheNavigation}
              onClick={() => {
                setDrawerOpen(false);
                drawerRef.current?.focus();
              }}
              icon={<X className="h-4 w-4" aria-hidden />}
            />
          </div>

          <div className="flex flex-1 flex-col gap-0.5">
            {mainItems.map((item) => (
              <SidebarLink key={item.to} item={item} collapsed={railCollapsed} />
            ))}

            {adminGroups.map((group) => (
              <div
                key={group.label}
                role="group"
                aria-label={group.label}
                className="flex flex-col gap-0.5"
              >
                {railCollapsed ? (
                  <hr className="my-3 border-border-subtle" />
                ) : (
                  <p className="mb-1 mt-5 px-3 text-[11px] font-semibold uppercase tracking-[0.1em] text-faint">
                    {group.label}
                  </p>
                )}
                {group.items.map((item) => (
                  <SidebarLink key={item.to} item={item} collapsed={railCollapsed} />
                ))}
              </div>
            ))}
          </div>

          <div className="mt-3 border-t border-border-subtle pt-2">
            <Button
              variant="ghost"
              size="sm"
              className="hidden w-full justify-start lg:inline-flex"
              onClick={() => setCollapsed((previous) => !previous)}
              aria-label={
                collapsed
                  ? strings.appShell.expandTheNavigation
                  : strings.appShell.collapseTheNavigation
              }
              icon={
                <ChevronLeft
                  className={clsx(
                    'h-4 w-4 transition-transform duration-base ease-out',
                    collapsed && 'rotate-180',
                  )}
                  aria-hidden
                />
              }
            >
              {railCollapsed ? null : <span className="text-xs">{strings.appShell.collapse}</span>}
            </Button>
            {railCollapsed ? null : (
              <p className="px-3 pt-1 text-[11px] text-faint">{strings.app.name} v0.1.0</p>
            )}
          </div>
        </nav>

        <main className="min-w-0 flex-1 px-4 py-5 lg:px-7 lg:py-7">
          {location.pathname === '/scan' && legalBanners.data?.scan_banner.enabled ? (
            // Bleeds to the edges of the content area, above the scan form.
            <div className="-mx-4 -mt-5 mb-5 lg:-mx-7 lg:-mt-7 lg:mb-7">
              <LegalBanner
                tone={legalBanners.data.scan_banner.tone}
                text={legalBanners.data.scan_banner.text}
              />
            </div>
          ) : null}
          <NewSignInNotice />
          {children}
        </main>
      </div>
    </div>
  );
}

export function PageHeader({
  breadcrumb,
  title,
  description,
  actions,
}: {
  breadcrumb: string[];
  title: string;
  description?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-6">
      <nav
        aria-label={strings.appShell.breadcrumb}
        className="mb-2 flex flex-wrap items-center gap-1 text-xs text-faint"
      >
        {breadcrumb.map((crumb, index) => (
          <span key={`${crumb}-${index}`} className="flex min-w-0 items-center gap-1">
            {index > 0 ? <ChevronRight className="h-3 w-3" aria-hidden /> : null}
            <span
              className={clsx(
                'min-w-0 [overflow-wrap:anywhere]',
                index === breadcrumb.length - 1 && 'text-muted',
              )}
            >
              {crumb}
            </span>
          </span>
        ))}
      </nav>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold [overflow-wrap:anywhere]">{title}</h1>
          {description ? (
            <p className="mt-1.5 max-w-2xl text-sm text-muted">{description}</p>
          ) : null}
        </div>
        {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
      </div>
    </div>
  );
}
