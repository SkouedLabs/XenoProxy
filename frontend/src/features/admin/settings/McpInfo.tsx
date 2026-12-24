/**
 * Where the MCP endpoints are and how an agent connects to them.
 *
 * The addresses are built from the origin the page was loaded from, so they are
 * the ones a client on the same network can use.
 */

import { Copy } from 'lucide-react';

import { Button } from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { fill, rich, strings } from '@/lib/i18n';

const ENDPOINTS = [
  {
    id: 'user',
    label: strings.mcpInfo.userServer,
    path: '/api/v1/mcp/user',
    tools: 16,
    note: strings.mcpInfo.submitAndReadScansPayloadsPlaybooks,
  },
  {
    id: 'admin',
    label: strings.mcpInfo.adminServer,
    path: '/api/v1/mcp',
    tools: 29,
    note: strings.mcpInfo.theUserToolsPlusSettingsPlugin,
  },
] as const;

export function McpInfo() {
  const toast = useToast();
  const origin = window.location.origin;

  function copy(text: string) {
    void navigator.clipboard
      .writeText(text)
      .then(() => toast.success(strings.common.copied))
      .catch(() => toast.error(strings.mcpInfo.copyFailed));
  }

  return (
    <div className="mb-6 space-y-3 rounded-lg border border-border-subtle bg-surface-sunken p-4 text-sm">
      <h3 className="text-xs font-medium uppercase tracking-wide text-faint">
        {strings.mcpInfo.endpoints}
      </h3>
      <ul className="space-y-3">
        {ENDPOINTS.map((endpoint) => {
          const url = `${origin}${endpoint.path}`;
          return (
            <li key={endpoint.id}>
              <p className="font-medium">
                {endpoint.label}{' '}
                <span className="text-xs text-muted">
                  {fill(strings.mcpInfo.toolsTools, { tools: endpoint.tools })}
                </span>
              </p>
              <div className="mt-1 flex flex-wrap items-center gap-2">
                <code className="break-all rounded bg-surface px-2 py-1 text-xs">{url}</code>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  aria-label={fill(strings.mcpInfo.copyTheLabelAddress, { label: endpoint.label })}
                  onClick={() => copy(url)}
                >
                  <Copy className="h-4 w-4" aria-hidden />
                </Button>
              </div>
              <p className="mt-1 text-xs text-muted">{endpoint.note}</p>
            </li>
          );
        })}
      </ul>
      <ul className="list-disc space-y-1 pl-5 text-xs text-muted">
        <li>{strings.mcpInfo.transportStreamableHttpJsonRpc20One}</li>
        <li>
          {rich(strings.mcpInfo.authenticationHeaderCodeWithA, {
            code: <code>Authorization: Bearer xenoproxy_…</code>,
          })}
        </li>
        <li>{strings.mcpInfo.useTheAddressExactlyAsShownATrailing}</li>
        <li>{strings.mcpInfo.ifTheInstanceUsesAPrivateCertificate}</li>
        <li>
          {rich(strings.mcpInfo.claudeCodeCode, {
            code: (
              <code>
                claude mcp add --transport http xenoproxy {origin}/api/v1/mcp/user --header
                &quot;Authorization: Bearer &lt;token&gt;&quot;
              </code>
            ),
          })}
        </li>
      </ul>
    </div>
  );
}
