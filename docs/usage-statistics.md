# Usage statistics

Administrators can see what the whole instance did over a period: **Administration > Usage**.
The same figures are available through the API.

## What is reported

| Block | Content |
| --- | --- |
| `totals` | jobs, files, observables, analyzer runs, cache hits and cache ratio |
| `by_type` | jobs per observable type (count and share) |
| `by_origin` | jobs per origin: ui, api, assistant, mcp, pivot, public |
| `by_verdict` | jobs per verdict |
| `by_user` | jobs and files per submitter |
| `providers` | per source: runs, runs served from cache, cache ratio, failures |
| `timeline` | jobs per hour (period up to 48 h) or per day |

Only counts are returned: no observable value and no file name.
The cache ratio counts analyzer reports only.

## API

```sh
curl -sS -H "Authorization: Bearer $XENOPROXY_API_KEY" \
  'https://xenoproxy.example/api/v1/admin/usage?since=2026-12-01T00:00:00Z&until=2026-12-08T00:00:00Z'
```

- `since` and `until` are ISO 8601. A timestamp without zone is read as UTC.
- Both left out: the last 24 hours.
- `until` must be after `since`; the span cannot exceed 366 days.
- The call needs the `stats:read` permission, held by administrators only. The API key must be
  created by an administrator with the `stats:read` scope selected.

## Reproducing a scan through the API

The scan page has a **Reproduce with the API** card that shows the `curl` command equivalent to the
current form (JSON submission, or multipart for a file), then how to read the result: poll
`GET /api/v1/jobs/{id}` until `status` is no longer `PENDING`/`RUNNING`, read a source's raw output at
`/jobs/{id}/reports/{plugin}/raw`, or export with `/jobs/{id}/export?format=json|markdown|html`.
The key is always the placeholder `$XENOPROXY_API_KEY`.
