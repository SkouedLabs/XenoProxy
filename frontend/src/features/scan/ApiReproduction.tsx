import { Button, Card } from '@/components/ui';
import { useToast } from '@/components/ui/Toast';
import { rich, strings } from '@/lib/i18n';
import { Check, Copy, Terminal } from 'lucide-react';
import { useState } from 'react';
import { Link } from 'react-router-dom';
import type { SubmitPayload } from './api';
import { resultCommands, submitCommand, submitFileCommand } from './apiRequest';

function CopyBlock({ title, command }: { title?: string; command: string }) {
  const toast = useToast();
  const [copied, setCopied] = useState(false);

  function copy() {
    void navigator.clipboard
      .writeText(command)
      .then(() => {
        setCopied(true);
        window.setTimeout(() => setCopied(false), 1500);
      })
      .catch(() =>
        toast.error(
          strings.apiReproduction.copyFailed,
          strings.apiReproduction.selectTheCommandAndCopyItByHand,
        ),
      );
  }

  return (
    <div className="space-y-1">
      {title ? <p className="text-xs text-muted">{title}</p> : null}
      <div className="relative">
        <pre className="overflow-x-auto rounded-lg border border-border bg-surface-2 p-3 pr-12 font-mono text-xs leading-relaxed">
          {command}
        </pre>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="absolute right-1.5 top-1.5"
          aria-label={strings.apiReproduction.copyTheCommand}
          onClick={copy}
          icon={
            copied ? (
              <Check className="h-3.5 w-3.5" aria-hidden />
            ) : (
              <Copy className="h-3.5 w-3.5" aria-hidden />
            )
          }
        />
      </div>
    </div>
  );
}

/** The API calls that reproduce the scan currently described by the form. */
export function ApiReproduction({
  candidate,
  isFile,
}: {
  candidate: SubmitPayload | null;
  isFile: boolean;
}) {
  const [open, setOpen] = useState(false);
  if (!candidate) return null;
  const origin = window.location.origin;

  return (
    <Card
      title={strings.apiReproduction.reproduceWithTheApi}
      description={strings.apiReproduction.theRequestEquivalentToThisFormAndHow}
      icon={<Terminal className="h-4 w-4" aria-hidden />}
      actions={
        <Button type="button" variant="ghost" size="sm" onClick={() => setOpen((value) => !value)}>
          {open ? strings.apiReproduction.hide : strings.apiReproduction.show}
        </Button>
      }
    >
      {open ? (
        <div className="space-y-4">
          <p className="text-xs text-muted">
            {rich(strings.apiReproduction.authenticateWithAPersonalApiKey, {
              link: (
                <Link to="/settings" className="text-primary hover:underline">
                  {strings.common.settings}
                </Link>
              ),
              code: <code className="font-mono">XENOPROXY_API_KEY</code>,
            })}
          </p>
          <CopyBlock
            title={
              isFile
                ? strings.apiReproduction.submitTheFile
                : strings.apiReproduction.submitTheObservable
            }
            command={
              isFile ? submitFileCommand(origin, candidate) : submitCommand(origin, candidate)
            }
          />
          <p className="text-xs text-muted">
            {rich(strings.apiReproduction.theResponseIsTheJobHttp201ItsCodeIs, {
              code: <code className="font-mono">id</code>,
            })}
          </p>
          {resultCommands(origin).map((entry) => (
            <CopyBlock key={entry.title} title={entry.title} command={entry.command} />
          ))}
        </div>
      ) : null}
    </Card>
  );
}
