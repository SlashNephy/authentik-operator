#!/usr/bin/env bash
# Create the GitHub release of the tag as a draft with the packaged chart attached, then publish it (docs/release.md).
# Assets of an immutable release cannot be changed once it is published, so they are attached while it is a draft.
# The script can run again after a failure: a remaining draft gets the chart again, and a published release is kept.
set -euo pipefail

tag="${1:?usage: publish-release.sh <tag> <chart package>}"
chart="${2:?usage: publish-release.sh <tag> <chart package>}"

if ! state="$(gh release view "${tag}" --json isDraft --jq .isDraft 2>/dev/null)"; then
  state=missing
fi

case "${state}" in
  missing)
    gh release create "${tag}" --draft --verify-tag --generate-notes "${chart}"
    ;;
  true)
    gh release upload "${tag}" "${chart}" --clobber
    ;;
  false)
    echo "Release ${tag} is already published"
    exit 0
    ;;
esac

gh release edit "${tag}" --draft=false
echo "Published release ${tag}"
