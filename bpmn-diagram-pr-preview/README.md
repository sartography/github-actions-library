# BPMN Diagram PR Preview

The action renders PNG previews of new and changed BPMN diagrams on pull requests. It skips changes that produce identical images.

## Download previews from GitHub Actions

Set `artifact_name` to keep previews in the calling repository. The action posts a link to a ZIP file in the pull request. Reviewers sign in to GitHub with read access to the repository. The link expires with the artifact under the repository's retention policy.

The ZIP preserves the repository paths under `after/` for new and changed diagrams and under `before/` for the previous versions of changed diagrams. It contains only PNGs. If no preview changed, the action skips the upload and comment.

```yaml
name: Show Diagram Changes

on:
  pull_request:
    paths:
      - "**.bpmn"

permissions:
  contents: read
  pull-requests: write

jobs:
  show-visual-diagram-changes:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 2

      - uses: sartography/github-actions-library/bpmn-diagram-pr-preview@main
        with:
          artifact_name: bpmn-previews
```

## Show inline images

To upload previews to the external image store and embed them in a pull request comment, supply its API key.

```yaml
- uses: sartography/github-actions-library/bpmn-diagram-pr-preview@main
  with:
    image_store_api_key: ${{ secrets.IMAGE_STORE_API_KEY }}
```

If you supply both inputs, the action uses only GitHub Actions storage.

## Outputs

| Output | Description |
| --- | --- |
| `artifact_url` | Download link for the ZIP, empty when no artifact was uploaded. |
| `uploaded_urls` | JSON mapping of BPMN paths to inline image URLs, or `{}` for artifacts and empty previews. |
