/** Embedded help: a condensed version of docs/help, kept in step by hand. */

import { PageHeader } from './AppShell';
import { Card } from '@/components/ui';
import { strings } from '@/lib/i18n';

const SECTIONS: { title: string; body: string[] }[] = [
  {
    title: strings.helpPage.submittingAScan,
    body: [
      strings.helpPage.pasteAnObservableInNewScanXenoproxy,
      strings.helpPage.onlySourcesThatSupportTheDetected,
      strings.helpPage.analysesRunInTheBackgroundAndIn,
    ],
  },
  {
    title: strings.helpPage.cacheAndQuotas,
    body: [
      strings.helpPage.aSuccessfulResultIsReusedForTheSame,
      strings.helpPage.tickForceARefreshToQueryEverySource,
    ],
  },
  {
    title: strings.helpPage.readingAJob,
    body: [
      strings.helpPage.theBannerShowsTheAggregatedVerdict,
      strings.helpPage.aSourceThatFailsTimesOutOrHitsIts,
      strings.helpPage.exportTheJobAsJsonForToolingOrAs,
    ],
  },
  {
    title: strings.helpPage.forAdministrators,
    body: [
      strings.helpPage.adminPluginsKeysIsWhereApi,
      strings.helpPage.aSourceCannotBeEnabledUntilIts,
      strings.helpPage.timeoutsCacheLifetimeAndPerSource,
    ],
  },
  {
    title: strings.helpPage.addingASourceAdministrators,
    body: [
      strings.helpPage.adminPluginsInstallsAnAnalyzer,
      strings.helpPage.theArchiveIsCheckedBeforeAnythingIs,
      strings.helpPage.theFormatAndAWorkingExampleAreInDocs,
    ],
  },
  {
    title: strings.helpPage.analysingAFile,
    body: [
      strings.helpPage.onNewScanAnalyseAFileInsteadTakesA,
      strings.helpPage.everyFileIsAlsoReadOnTheInstance,
      strings.helpPage.theFileItselfIsNotSentToProviders,
    ],
  },
  {
    title: strings.helpPage.usingTheApiFromAScript,
    body: [
      strings.helpPage.n1CreateATokenInMyAccessShownOnce,
      strings.helpPage.n2SubmitPostApiV1JobsWithObservable11,
      strings.helpPage.n3WaitGetApiV1JobsIdEveryFewSeconds,
      strings.helpPage.n4ReadTheJobHoldsVerdictClean,
      strings.helpPage.n5InBulkGetApiV1JobsResultsFiltersBy,
      strings.helpPage.a429MeansTheRateLimitWasReachedWait,
    ],
  },
  {
    title: strings.helpPage.publicSubmissionAdministrators,
    body: [
      strings.helpPage.publicModeLetsAnyoneWhoCanReachThe,
      strings.helpPage.turnItOnOrOffInSettingsSecurityWith,
      strings.helpPage.publicJobsAlwaysUseThePublic,
    ],
  },
];

export function HelpPage() {
  return (
    <div className="mx-auto max-w-3xl">
      <PageHeader
        breadcrumb={[strings.common.home, strings.helpPage.help]}
        title={strings.helpPage.help}
        description={strings.helpPage.howToUseXenoproxyDayToDay}
      />
      <div className="space-y-3">
        {SECTIONS.map((section) => (
          <Card key={section.title} title={section.title}>
            {section.body.map((paragraph) => (
              <p key={paragraph.slice(0, 32)} className="mb-2 text-sm last:mb-0">
                {paragraph}
              </p>
            ))}
          </Card>
        ))}
      </div>
    </div>
  );
}
