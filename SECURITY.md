# Operating the approval app

Use this checklist with GitHub's [app recommendations](https://docs.github.com/en/apps/creating-github-apps/about-creating-github-apps/best-practices-for-creating-a-github-app) and [webhook recommendations](https://docs.github.com/en/webhooks/using-webhooks/best-practices-for-using-webhooks).

## Before enabling a required check

- Install the app only on selected repositories. Grant the permissions in the [setup guide](README.md#set-up-github). Subscribe to check runs for approvals, pull requests for Konflate and check suites only for the optional [Paperclip relay](README.md#send-branch-ci-results-to-paperclip). Leave device flow, user authorization and callback URLs disabled. The service acts as the app when it updates its own checks.
- Verify the installation owner accepted the requested permissions. Allow time for permission changes. The app uses a separate read-only Administration token for classic protection. Self-approval fails closed if the app cannot determine the review policy.
- Match each approval repository name with its numeric ID. Run `gh api repos/OWNER/REPO --jq .id`. Recheck the installation and update the name after a rename or transfer. The service limits each installation token to one repository and caches it in memory until refresh.
- Keep the private key and secrets in a secret store. Mount them read-only and restrict access to the service identity. Store a different random secret for every caller repository. Keep credentials away from PR code and workflow logs.
- Publish only `POST /webhook` over HTTPS with certificate verification enabled. Preserve the raw request body and GitHub headers. Restrict ingress to [GitHub webhook source ranges](https://api.github.com/meta) where available and refresh the list regularly. Apply request limits at ingress. Keep the request API on a private network with encrypted transport.
- Use a test PR to verify a valid click, an unauthorized click and a push after approval. Check the app identity on the required status. Require the caller workflow too if it can invalidate a plan without changing the commit. Monitor delivery latency against GitHub's ten-second limit. The handler has an eight-second deadline.

## CI relay scope

Plugin mode includes pull request and review metadata from the same repository.
When enabled, the relay sends CI metadata to Paperclip for every installation,
including repositories added later. Restrict the installation to trusted
repositories and use a dedicated signing secret. Keep the Paperclip route private.
Treat repository and branch names as data in routine instructions. Verify
the repository and commit before acting on a result. Approval and Konflate access still require a separate
repository configuration.

## Failed requests and deliveries

Monitor JSON logs for failed authentication, denied approvals, GitHub API errors and throttling. Correlate the delivery, actor, repository, installation and check IDs with the GitHub delivery record. Restrict log access and set a retention period. Omit request bodies, tokens and headers from proxy logs.

When a caller receives HTTP 429, wait at least the number of seconds in `Retry-After`. Use bounded exponential backoff for transient errors. Stop on stale plans and resubmit only the latest revision.

GitHub does not automatically retry failed webhooks. The Paperclip relay requests [bounded redelivery](README.md#recover-failed-deliveries) for CI events. It never retries approvals. After resolving an outage, [redeliver failed deliveries](https://docs.github.com/en/webhooks/testing-and-troubleshooting-webhooks/redelivering-webhooks) from the app settings. The service remembers the last 256 successful approval delivery IDs per repository until restart. It also checks the current check run and button identifier before approving. A stale click requires a fresh review.

## Incidents and removal

1. Suspend the affected installation or isolate the service. Pause affected merges and review check history for unexpected approvals. A fresh commit forces a new check.
2. Replace any exposed app key, webhook secret, Paperclip signing secret or caller token. Update the secret store and the corresponding GitHub or caller settings, restart the service and revoke old credentials. Immediately [revoke compromised installation tokens](https://docs.github.com/en/rest/apps/installations#revoke-an-installation-access-token).
3. Review logs and failed deliveries before restoring access. Verify an approval on a test PR before resuming merges. Triage CodeQL, secret scanning and dependency alerts regularly.

To remove a repository, coordinate replacement of its required check, remove installation access and delete its TOML entry and caller secret. Restart the service. It has no local database. GitHub retains check summaries and approval history. Keep personal or sensitive information out of summaries and purge operator logs under the deployment's retention policy.

## Konflate trust

Konflate can cause the check to pass. Restrict traffic to a trusted instance for the configured repository. Protect the network path and restrict access to rendered diffs. Require an up-to-date branch so an older comparison cannot authorize a merge after the base changes.
