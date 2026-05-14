# agentpack-publicsafe-action

`agentpack-publicsafe-action` is a dependency-free GitHub composite action that checks whether a repository is ready to be public. It is designed for AI-generated projects, agent-built plugins and small tools that need a repeatable safety gate before publishing.

The action checks required public-repository files, strict `.gitignore` entries, README safety sections, forbidden generated artifacts, `.env` files, machine-specific paths and high-risk secret-shaped text.

## Usage

```yaml
name: public-safe
on:
  pull_request:
  push:
    branches: [main]

jobs:
  public-safe:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: fizyxbt/agentpack-publicsafe-action@v1
        with:
          path: .
```

## Inputs

- `path`: repository path to audit. Default: `.`.
- `allow-readme-warning-words`: allow required README safety wording such as telemetry and analytics when it appears in safety sections. Default: `true`.

## Privacy

`agentpack-publicsafe-action` runs in the GitHub Actions runner against the checked-out repository path. It does not collect user data, prompts, issue text, pull request comments or repository contents outside the path provided.

## Security

The action detects common public-repo hygiene issues. It is not a full secret scanner, compliance suite or malware detector. Do not paste secrets, customer data, private screenshots or private repository content into GitHub issues, logs, prompts or examples.

## No telemetry

`agentpack-publicsafe-action` has no telemetry, analytics, tracking, crash reporting or usage reporting.

## Local-only behavior

The action makes no network requests and sends no repository content anywhere. It uses Python standard-library modules and local filesystem reads only. The example workflow uses `actions/checkout` so the repository exists on the runner before the local audit runs.

## What files are generated

No files are generated. The action prints findings to standard output and exits with a non-zero status when the audit fails. It does not write reports, logs, `.env` files, build folders, dependency folders or analytics files.

## Safe usage before running in a real repo

Run the script locally first:

```sh
python3 scripts/publicsafe_action.py .
```

Review findings before enabling the action as a required check. Start on a test repository, confirm false positives are acceptable, then add it to real public repositories.

## Development

```sh
python3 -m unittest discover -s tests
```

