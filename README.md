# GitHub approval checks

A trusted workflow submits a review summary. The app creates a blocking **Manual approval** check on the pull request's head commit. A contributor opens **Checks**, selects the check and clicks **Approve**. The app records the GitHub login in the result.

GitHub must identify the contributor as a user with write access or higher. The PR author can approve only when the target branch allows merging without an independent review. An automated browser signed into an eligible account can also click. The service has no approval API for callers.

## Set up GitHub

Follow the [security checklist](SECURITY.md) before enabling a required check.

1. Register a GitHub App with **Checks** read and write, **Pull requests** read, **Metadata** read and **Administration** read. Subscribe to **Check run** events. Set the HTTPS webhook URL to `/webhook`, choose JSON and configure a random webhook secret.
2. Install it on the target repositories. Record the app ID, installation ID and each repository ID. Use `gh api repos/OWNER/REPO --jq .id` for the repository ID. Generate an app private key.
3. After the first check appears, require **Manual approval** in the protected branch rules. Select this app as the expected source and require branches to be up to date. Anyone who can bypass or change the rules can bypass review.

## Run the service

Run one replica of `ghcr.io/richardsamuels/github-app:sha-<full-commit-sha>` behind TLS. Avoid overlapping replicas during updates. The app serializes requests per repository in memory and stores review state in GitHub. It listens on port 8080. Use `GET /healthz` for liveness.

Copy [config.example.toml](config.example.toml) to `config.toml`. The service reads it from its working directory. To use another path, pass `-config /etc/github-app/config.toml` as the container arguments.

```toml
app_id = 12345
private_key_file = "/run/secrets/github-app.pem"
webhook_secret_file = "/run/secrets/webhook"
check_name = "Manual approval"
button_label = "Approve"

[repositories."owner/repo"]
repository_id = 123456789
installation_id = 67890
token_file = "/run/secrets/owner-repo-token"
```

Add one table per repository using its exact GitHub name. The check name and button label are optional. The example shows their defaults. Keep the button label within 20 characters.

Mount the app key, webhook secret and repository tokens read-only where the container user can read them. Generate each token and the webhook secret separately with `openssl rand -hex 32`. Each secret file must contain a distinct value of at least 32 bytes. The app strips trailing line endings. Restart after changing configuration or credentials.

The app writes JSON logs to stderr. It verifies [GitHub webhook signatures](https://docs.github.com/en/webhooks/webhook-events-and-payloads#delivery-headers) with the Go client's HMAC verifier. GitHub documents SHA-256 and legacy SHA-1. For compatibility, the app also accepts SHA-512. It checks `X-Hub-Signature-512`, `X-Hub-Signature-256` and `X-Hub-Signature` in that order. Only the first present header counts. Invalid or duplicate values fail verification.

## Notify Hermes about GitHub Actions

To enable CI notifications, subscribe the app to **Check suite** events and
uncomment the `[ci]` example in [config.example.toml](config.example.toml).
The relay covers every repository where the app is installed, including future
additions. Use GitHub's installation settings to control repository access.
The app reads the current default branch from GitHub with a token scoped
to read Checks, Metadata and Pull requests for one repository.
GitHub grants the **app** its full registered permissions across installed
repositories. Review those permissions before adding repositories.

Approval checks and Konflate stay opt-in per repository. Omit all
`[repositories."owner/repo"]` tables to run the CI relay alone.

Configure Morgan's private Hermes webhook with `signature: generic`, allow
the event `github_ci` and mount a separate hex secret from `openssl rand -hex 32`
on both sides. Use HTTPS outside a trusted network. The app signs the body,
timestamp and stable payload ID with Standard Webhooks HMAC-SHA256.
For example, Morgan receives this JSON for an open PR.

```json
{
  "event_type": "github_ci",
  "repository": "owner/project",
  "repository_id": 987654321,
  "base_branch": "master",
  "pull_request": 31,
  "head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "conclusion": "failure",
  "updated_at": "2026-12-20T10:00:00Z"
}
```

On each completed GitHub Actions suite, the app queries the current branch
and waits for all visible Actions suites on that commit to finish. Failure
takes precedence over cancellation, then success. Neutral and skipped suites
don't count. The default branch and open same-repository PRs targeting that
branch send all three outcomes, including successful reruns. Default branch
events omit `pull_request`. Use a Hermes route script to decide which events
should start an agent turn. The app skips forks, superseded commits and
closed PRs. It rejects incomplete results above 100 suites. A later workflow
can change the result. Morgan should recheck the head and CI before acting.

### Recover failed deliveries

At startup and every two minutes, the app uses an app JWT to scan up to 500
recent [GitHub deliveries](https://docs.github.com/en/rest/apps/webhooks).
It requests at most ten redeliveries per pass for completed check suites across
all installations. It retries missing responses, HTTP 408, 429 and 5xx
after at least 2, 4, 8 and 16 minutes. A successful attempt or an original
delivery older than 50 minutes ends recovery. Other event types never replay.

Hermes must confirm admission (`202 accepted`) or a duplicate (`200 duplicate`)
with the matching `delivery_id`. A script can also suppress a turn. The app
accepts HTTP 200 with `{"status":"ignored","reason":"script","route":"ci"}`
and no delivery ID when the configured URL ends in `/ci`. The route must match
the last path component. Other responses trigger recovery.

The ID stays stable for the same snapshot
so Hermes can suppress retries within its one-hour deduplication window.
Admission does not guarantee that Morgan completed a turn. If GitHub never
sent an event, the outage exceeds the window or Hermes loses an accepted
event, inspect CI directly before resuming work.

## Review Konflate deletions

Set `konflate_url` in the repository table as shown in [config.example.toml](config.example.toml). Subscribe to **Pull request** and **Check run** events. Keep the token file configured. The service rejects direct submissions for this repository.

Opening or updating a same-repository PR starts **Manual approval** immediately. The service polls Konflate every 20 seconds. A complete render with no removals passes. Unpaired removals require **Approve** in Checks. The app checks the plan again on click. Forks are unsupported.

The check lists generated ConfigMap replacements separately and passes automatically if those are the only removals. The app requires exactly one old and one new ConfigMap with the same Flux Kustomization, namespace and base name. It reconstructs both manifests from Konflate’s unified diff and verifies both name suffixes with Kustomize’s hasher. A changed Deployment, StatefulSet, DaemonSet, Job or CronJob must switch the same named volume to the new ConfigMap. Every visible direct volume reference to the old map in those workloads under that owner must switch.

The check still requires approval for Secrets, ambiguous pairs, unverifiable hashes and changes with only environment or projected volume references. Konflate omits unchanged workloads, so the check cannot rule out references outside the diff.

Failed and incomplete renders block review, with one exception. When a PR resumes suspended Flux controllers, Konflate can omit their output from the comparison. Each withheld parent must match a changed Kustomization or HelmRelease, a `resumes` warning and a `diff-withheld` warning identifying suspension on the base alone. The check lists every exception and requires manual approval even with no visible removals. Inspect the accumulated changes for those parents before approving. Unknown warning formats, unmatched counts and mixed causes block review.

To refresh cached plans on app startup, set `konflate_push_token_file` in the repository table and set Konflate’s `KONFLATE_PUSH_TOKEN` to the same dedicated secret. Use a trusted private endpoint. The first successful PR list triggers one refresh request per eligible open PR. Subsequent polls retry failed submissions. Check updates and completed renders never request a refresh. Omit the setting for read-only access.

Only resources in the rendered diff count. Review the coverage of encrypted manifests, external sources and cascading deletions before relying on the check.

## Self-approval

When the author clicks, the app checks [active branch rules](https://docs.github.com/en/rest/repos/rules#get-rules-for-a-branch) and [classic branch protection](https://docs.github.com/en/rest/branches/branch-protection#get-branch-protection) on the PR's target branch. Reading classic protection requires **Administration** read.

Requiring a PR with zero approvals still permits self-approval. A positive approval count, required code owner or team review, or required approval of the last push blocks it. The app treats file-specific reviewer requirements as branch-wide. If GitHub cannot confirm the policy, another writer must approve. A successful check leaves GitHub's own PR review requirements in effect.

## Request review

Keep `POST /v1/checks` private to trusted callers. Run the caller on every new head commit and whenever the base or plan changes. Never expose the token to code from a pull request. Send the full lowercase PR head commit ID, even when CI checks out a synthetic merge commit. The app accepts both [Git object formats](https://git-scm.com/docs/git-init#Documentation/git-init.txt---object-formatltformatgt), SHA-1 (40 hexadecimal characters) and SHA-256 (64). It compares the full head and base IDs independently of the webhook signature algorithm.

A new commit needs a fresh approval. GitHub keeps the old check on its original commit. In caller mode the required check stays missing on the new commit until the caller submits it. Returning to a previously approved SHA with an identical base and summary can reuse its approval.

```sh
curl --fail-with-body "$APP_URL/v1/checks" \
  -H "Authorization: Bearer $REPOSITORY_TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{
    "repository": "owner/repo",
    "pull_request": 7,
    "sha": "0123456789abcdef0123456789abcdef01234567",
    "summary": "Review the changes in plan revision 42."
  }'
```

The response contains `id`, `url` and `conclusion`. A new check returns `action_required`. Repeating the same request preserves approval. Changing the summary or base commit resets the check when the caller resubmits. Include a plan digest in the summary if it links to mutable content. Keep the summary below 64,000 bytes and omit sensitive data. GitHub displays it to repository readers.

The app accepts open, same-repository PRs. GitHub scopes checks to commits, so avoid sharing a head commit across PRs with different review requirements. The app rejects conflicting requests and stale clicks with HTTP 409. Refresh the PR and resubmit the latest plan. Treat request failures as blocking in the calling workflow.

## Development

Run `make test` for the offline suite. It uses [go-github-mock](https://github.com/migueleliasweb/go-github-mock) to exercise GitHub requests and signed webhook handling. Run `make build` to test inside Docker and build and verify the non-root distroless image. The image test checks for shells and reads the JSON startup error produced without configuration. On matching pushes to master, CI publishes `latest` and `sha-<full-commit-sha>` to GHCR. Renovate groups routine dependency updates into one PR, including major releases. Vulnerability fixes stay separate. Run `make test-renovate` to validate the configuration.
