# Continuity

[Documentation](README.md) · [Operations](operations.md#backups) · [Threat model](threat-model.md)

What to restore first when XenoProxy is down, what still works meanwhile, and who decides. Fill in
the blanks for your organisation, then print this page: it is of no use on a server that is down.

## Who decides

| Role | Name | Phone | Backup person |
|---|---|---|---|
| Decides to stop, isolate or restore the service | | | |
| Restores the service (server and backups) | | | |
| Holds the backup private key and the master key | | | |
| Handles a security incident or a personal data breach | | | |

| Target | Value |
|---|---|
| Longest acceptable interruption | |
| Most data you accept to lose (sets the backup frequency) | |
| Date of the last successful restore drill | |

## What runs, and what happens without it

| Service | When it is down |
|---|---|
| `database` | Nothing works. `/api/health` answers `503`. |
| `queue` | Sign-in and new scans answer `503`. Sessions already open can still read results. |
| `api` | Nothing works, except the static page. |
| `worker` | Jobs are accepted and wait. Finished jobs stay readable. |
| `proxy`, `frontend` | No interface. |
| `screenshot` | Captures fail. Scans are unaffected. |

| External dependency | When it is down |
|---|---|
| An analysis source | Its report fails and the job ends as partially failed. |
| OIDC provider or directory | Its users cannot sign in. Keep one **local administrator account** and test it. |
| Mail server, webhook, OpenCTI, MISP | That notification or export fails. Verdicts are unaffected. |
| The model server | No assistant, no AI assessment. Verdicts are unaffected. |

During an outage, analysts can query the providers directly. Observables marked TLP:AMBER or RED
follow the same [sharing rules](tlp-policy.md) there.

## What to keep, and where

| What | How | Where |
|---|---|---|
| Database | `python scripts/backup.py`, daily | Off the server, one copy **offline** or immutable |
| Backup private key | Written once by `backup.py --new-key` | Off the server, two copies |
| The `secrets` volume, which holds the master key | Copy it after installation | Apart from the database backups |
| `uploads`, `plugins`, `yara_rules`, `score_lists`, `crypto_intel` volumes | Copy them if you use samples, plugin packages or your own lists | With the database backups; encrypt them, `uploads` holds submitted samples in clear |
| `.env` and the TLS certificate and key | Copy after each change | With the secrets |

A backup that the server can delete is not an offline backup: ransomware removes it first. Without
the master key, a restored database works but the provider API keys must be typed in again.

Copy a volume, or put it back, with the stack stopped. The volume names start with the Compose
project name, `xenoproxy` by default:

```bash
docker run --rm --network none -v xenoproxy_secrets:/from:ro -v /media/usb:/to alpine tar -C /from -cf /to/secrets.tar .
docker run --rm --network none -v xenoproxy_secrets:/to -v /media/usb:/from:ro alpine tar -C /to -xpf /from/secrets.tar
```

## Restore, in this order

After an intrusion, keep the old disks and logs, and restore on a clean host: the old one may still
hold the attacker's access.

1. Install the same XenoProxy version and put `.env` back.
2. Put the `secrets` volume back **before the first start**. Otherwise new secrets are generated.
3. Start the database alone, then replace its content with the backup. This deletes the data of the
   database it runs on:

   ```bash
   docker compose stop api worker
   docker compose up -d database
   docker compose exec -T database sh -c 'export PGPASSWORD="$(cat /run/secrets/db_password.postgres)"
     dropdb -U xenoproxy_app --if-exists --force xenoproxy && createdb -U xenoproxy_app xenoproxy'
   cat /media/usb/xenoproxy-backup.key backups/xenoproxy-DATE.dump.enc \
     | docker run --rm -i --network none --entrypoint python skouedlabs/xenoproxy-backend:latest -m app.core.backup_seal open \
     | docker compose exec -T database sh -c 'PGPASSWORD="$(cat /run/secrets/db_password.postgres)" pg_restore -U xenoproxy_app -d xenoproxy --no-owner --no-privileges --exit-on-error'
   ```

4. Put the other volumes back.
5. Start everything with `docker compose up -d`. The `migrate` service creates the application's
   database role and gives it its rights, which is why the restore leaves them out.
6. Check: sign in, open an old job, run a scan, and run the audit chain check
   (`GET /api/v1/admin/audit/verify`).
7. After an intrusion, also change the provider API keys and the account passwords, end the
   sessions and revoke the personal API tokens.

## Drill

Run `python scripts/restore_test.py --key PATH` after each change to the backups and at least every
three months. Once a year, do the full restore above on another machine. Write the date in the table
at the top.
