# GitHub approval checks

A trusted workflow submits a review summary. The app creates a blocking **Manual approval** check on the pull request's head commit. A contributor opens **Checks**, selects the check and clicks **Approve**. The app records the GitHub login in the result.

GitHub must identify the contributor as a user with write access or higher. The PR author can approve. An automated browser signed into an eligible account can also click. The service has no approval API for callers.

## Set up GitHub

1. Register a GitHub App with **Checks** read and write, **Pull requests** read and **Metadata** read. Subscribe to **Check run** events. Set the HTTPS webhook URL to `/webhook`, choose JSON and configure a random webhook secret.
2. Install it on the target repositories. Record the app ID and installation ID, and generate an app private key.
3. After the first check appears, require **Manual approval** in the protected branch rules. Select this app as the expected source and require branches to be up to date. Anyone who can bypass or change the rules can bypass review.

## Run the service

Run one replica of `ghcr.io/richardsamuels/github-app:sha-<full-commit-sha>` behind TLS. Avoid overlapping replicas during updates. The app serializes requests per repository in memory and stores review state in GitHub. It listens on port 8080. Use `GET /healthz` for liveness.

| Environment variable | Value |
| --- | --- |
| `GITHUB_APP_ID` | Numeric GitHub App ID |
| `PRIVATE_KEY_FILE` | Path to the mounted PEM key |
| `WEBHOOK_SECRET` | GitHub webhook secret, at least 32 bytes |
| `REPOSITORIES_FILE` | Path to the mounted JSON file below |
| `CHECK_NAME` | Defaults to `Manual approval` |
| `BUTTON_LABEL` | Defaults to `Approve`, up to 20 characters |

Use the exact repository name and generate a separate random token for each repository with `openssl rand -hex 32`. Mount both files read-only and make them readable by the non-root container user. Restart after rotating credentials.

```json
{
  "owner/repo": {
    "installation_id": 12345,
    "token": "<replace with a random repository token>"
  }
}
```

## Request review

Keep `POST /v1/checks` private to trusted callers. Run the caller on every new head commit and whenever the base or plan changes. Never expose the token to code from a pull request. Send the PR head SHA, even when CI checks out a synthetic merge commit.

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

Run `make test` for the offline suite. It uses [go-github-mock](https://github.com/migueleliasweb/go-github-mock) to exercise GitHub requests and signed webhook handling. Run `make build` to test inside Docker and build the non-root image. On matching pushes to master, CI publishes `latest` and `sha-<full-commit-sha>` to GHCR. Renovate handles routine dependency updates.
