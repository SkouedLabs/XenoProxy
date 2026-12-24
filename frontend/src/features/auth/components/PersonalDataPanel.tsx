import { useMutation } from '@tanstack/react-query';
import { Button, Card, ErrorBanner } from '@/components/ui';
import { ApiError, apiDownload } from '@/lib/api-client';
import { strings } from '@/lib/i18n';

/** Everything the instance holds under this account, as one JSON file. */
export function PersonalDataPanel() {
  const download = useMutation({
    mutationFn: () => apiDownload('/auth/me/export', 'xenoproxy-my-data.json'),
  });

  return (
    <Card title={strings.personalDataPanel.yourData}>
      <p className="mb-3 text-sm text-muted">
        {strings.personalDataPanel.downloadWhatThisInstanceHoldsAbout}
      </p>
      {download.error && (
        <div className="mb-3">
          <ErrorBanner
            message={download.error.message}
            requestId={download.error instanceof ApiError ? download.error.requestId : undefined}
          />
        </div>
      )}
      <Button loading={download.isPending} onClick={() => download.mutate()}>
        {strings.personalDataPanel.downloadYourData}
      </Button>
    </Card>
  );
}
