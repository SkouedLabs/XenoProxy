/** Router and application providers. */

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { lazy, Suspense } from 'react';
import { Navigate, Outlet, Route, Routes } from 'react-router-dom';

import { Skeleton } from '@/components/ui';
import { ToastProvider } from '@/components/ui/Toast';
import { GroupsPage } from '@/features/admin/pages/GroupsPage';
import { PluginAlertsPage } from '@/features/admin/pages/PluginAlertsPage';
import { PluginCatalogPage } from '@/features/admin/pages/PluginCatalogPage';
import { InstanceSettingsPage } from '@/features/admin/settings/SettingsPage';
import { AssistantPage } from '@/features/assistant/AssistantPage';
import { UsagePage } from '@/features/admin/pages/UsagePage';
import { AuditPage } from '@/features/admin/pages/AuditPage';
import { PlaybooksPage } from '@/features/admin/pages/PlaybooksPage';
import { RefexposerPage } from '@/features/admin/pages/RefexposerPage';
import { XenoScorePage } from '@/features/admin/pages/XenoScorePage';
import { YaraRulesPage } from '@/features/admin/pages/YaraRulesPage';
import { PluginPackagesPage } from '@/features/admin/pages/PluginPackagesPage';
import { UsersPage } from '@/features/admin/pages/UsersPage';
import { LegalNoticePage } from '@/features/legal/LegalNoticePage';
import { ConfirmIdentity } from '@/features/auth/components/ConfirmIdentity';
import { SessionExpiry } from '@/features/auth/components/SessionExpiry';
import { LoginPage } from '@/features/auth/pages/LoginPage';
import { SetupPage } from '@/features/auth/pages/SetupPage';
import { SettingsPage } from '@/features/auth/pages/SettingsPage';
import { DashboardPage } from '@/features/jobs/pages/DashboardPage';
import { JobDetailPage } from '@/features/jobs/pages/JobDetailPage';
import { RecapPage } from '@/features/jobs/pages/RecapPage';
import { IocsPage } from '@/features/jobs/pages/IocsPage';
import { JobsPage } from '@/features/jobs/pages/JobsPage';
import { PublicPage } from '@/features/public/PublicPage';
import { NewScanPage } from '@/features/scan/pages/NewScanPage';
import { ApiError } from '@/lib/api-client';
import { strings } from '@/lib/i18n';
import { AppShell } from './AppShell';
import { AuthProvider, useAuth } from './auth-context';
import { ErrorBoundary } from './ErrorBoundary';
import { HelpPage } from './HelpPage';
import { ThemeProvider } from './theme';

// Experimental and off by default: downloaded only by who opens it.
const FlowsPage = lazy(() =>
  import('@/features/investigations/FlowsPage').then((m) => ({ default: m.FlowsPage })),
);
const InvestigationPage = lazy(() =>
  import('@/features/investigations/InvestigationPage').then((m) => ({
    default: m.InvestigationPage,
  })),
);
const InvestigationsPage = lazy(() =>
  import('@/features/investigations/InvestigationsPage').then((m) => ({
    default: m.InvestigationsPage,
  })),
);
const LibraryPage = lazy(() =>
  import('@/features/investigations/LibraryPage').then((m) => ({ default: m.LibraryPage })),
);

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: (failureCount, error) => {
        // Authentication and authorization failures are final.
        if (error instanceof ApiError && error.status >= 400 && error.status < 500) return false;
        return failureCount < 2;
      },
      refetchOnWindowFocus: false,
      staleTime: 15_000,
    },
  },
});

function RequirePermission({
  permission,
  children,
}: {
  permission: string;
  children: React.ReactNode;
}) {
  const { can } = useAuth();
  if (!can(permission)) return <Navigate to="/scan" replace />;
  return <>{children}</>;
}

function AuthenticatedRoutes() {
  const { user, loading } = useAuth();

  if (loading) {
    return (
      <div className="flex h-full items-center justify-center p-12 text-sm text-muted">
        {strings.app.loadingTheWorkspace}
      </div>
    );
  }
  if (!user) return <LoginPage />;

  // The backend refuses almost every call while one of these is outstanding, so
  // the normal shell would render panels that all fail. The gate comes first.
  if (user.must_change_password || (user.mfa_required && !user.mfa_enabled)) {
    return <SetupPage />;
  }

  // The notice comes after the account is set up, so the analyst reads it once
  // the password and the second factor are in place.
  if (user.legal_notice_pending) return <LegalNoticePage />;

  return (
    <AppShell>
      <ConfirmIdentity />
      <SessionExpiry />
      <Routes>
        <Route path="/" element={<Navigate to="/scan" replace />} />
        <Route path="/scan" element={<NewScanPage />} />
        <Route path="/jobs" element={<JobsPage />} />
        <Route path="/jobs/:jobId" element={<JobDetailPage />} />
        <Route path="/jobs/:jobId/info" element={<RecapPage />} />
        <Route path="/jobs/:jobId/recap" element={<RecapPage />} />
        <Route
          path="/iocs"
          element={
            <RequirePermission permission="jobs:export">
              <IocsPage />
            </RequirePermission>
          }
        />
        <Route
          path="/investigations"
          element={
            <Suspense fallback={<Skeleton className="h-24" />}>
              <Outlet />
            </Suspense>
          }
        >
          <Route index element={<InvestigationsPage />} />
          <Route path="flows" element={<FlowsPage />} />
          <Route path="library" element={<LibraryPage />} />
          <Route path=":investigationId" element={<InvestigationPage />} />
        </Route>
        <Route path="/dashboard" element={<DashboardPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="/help" element={<HelpPage />} />
        <Route path="/assistant" element={<AssistantPage />} />
        <Route
          path="/admin/plugins"
          element={
            <RequirePermission permission="analyzers:manage">
              <PluginCatalogPage />
            </RequirePermission>
          }
        />
        <Route
          path="/admin/plugin-alerts"
          element={
            <RequirePermission permission="analyzers:manage">
              <PluginAlertsPage />
            </RequirePermission>
          }
        />
        <Route
          path="/admin/settings"
          element={
            <RequirePermission permission="settings:manage">
              <InstanceSettingsPage />
            </RequirePermission>
          }
        />
        <Route
          path="/admin/playbooks"
          element={
            <RequirePermission permission="playbooks:manage">
              <PlaybooksPage />
            </RequirePermission>
          }
        />
        <Route
          path="/admin/plugin-packages"
          element={
            <RequirePermission permission="plugins:manage">
              <PluginPackagesPage />
            </RequirePermission>
          }
        />
        <Route
          path="/admin/refexposer"
          element={
            <RequirePermission permission="analyzers:manage">
              <RefexposerPage />
            </RequirePermission>
          }
        />
        <Route
          path="/admin/xeno-score"
          element={
            <RequirePermission permission="settings:manage">
              <XenoScorePage />
            </RequirePermission>
          }
        />
        <Route
          path="/admin/yara"
          element={
            <RequirePermission permission="plugins:manage">
              <YaraRulesPage />
            </RequirePermission>
          }
        />
        <Route
          path="/admin/groups"
          element={
            <RequirePermission permission="groups:manage">
              <GroupsPage />
            </RequirePermission>
          }
        />
        <Route
          path="/admin/users"
          element={
            <RequirePermission permission="users:manage">
              <UsersPage />
            </RequirePermission>
          }
        />
        <Route
          path="/admin/audit"
          element={
            <RequirePermission permission="audit:read">
              <AuditPage />
            </RequirePermission>
          }
        />
        <Route
          path="/admin/usage"
          element={
            <RequirePermission permission="stats:read">
              <UsagePage />
            </RequirePermission>
          }
        />
        <Route path="*" element={<Navigate to="/scan" replace />} />
      </Routes>
    </AppShell>
  );
}

export function App() {
  return (
    <ErrorBoundary>
      <QueryClientProvider client={queryClient}>
        <ThemeProvider>
          <ToastProvider>
            <AuthProvider>
              <Routes>
                <Route path="/public" element={<PublicPage />} />
                <Route path="*" element={<AuthenticatedRoutes />} />
              </Routes>
            </AuthProvider>
          </ToastProvider>
        </ThemeProvider>
      </QueryClientProvider>
    </ErrorBoundary>
  );
}
