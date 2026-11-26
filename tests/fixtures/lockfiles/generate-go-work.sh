#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — regenerate the Go workspace (go.work.sum) fixtures with pinned Go releases
# Usage: generate-go-work.sh EMPTY_OUTPUT_DIRECTORY GO_RELEASES_DIRECTORY (that directory holds go<version>/go/bin/go for
# each pinned release, unpacked from go.dev archives whose sha256 matched; needs network access to proxy.golang.org and
# sum.golang.org). Each release tidies two member modules on their own, then builds both in one workspace. Member a
# requires testify v1.7.0 and member b testify v1.8.4, so the workspace selects one version for both; the workspace's
# go.work replaces pkg/errors with v0.8.1, a version no member's go.sum lists. Go writes go.work.sum with the sums the
# workspace needs and no member go.sum holds. A third case adds a requirement to member a by `go get` in workspace
# mode: Go writes its sums to a's own go.sum, not to go.work.sum, and the workspace build and member a's own build
# (GOWORK=off) record their verdicts.
set -euo pipefail
R="${1:?usage: generate-go-work.sh EMPTY_OUTPUT_DIRECTORY GO_RELEASES_DIRECTORY}"
G="${2:?usage: generate-go-work.sh EMPTY_OUTPUT_DIRECTORY GO_RELEASES_DIRECTORY}"
mkdir -p "$R"
if [ -n "$(ls -A "$R")" ]; then echo "refusing: $R is not empty" >&2; exit 2; fi
cd "$R"
export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOTOOLCHAIN=local GO111MODULE=on
export GONOSUMDB="" GOPRIVATE="" GOINSECURE="" CGO_ENABLED=0
unset GOFLAGS

# One pinned Go release in one directory, with its own module cache and build cache.
go_run() {
  local release=$1 dir=$2
  shift 2
  (cd "$dir" && GOPATH="$R/gopath-$release" GOMODCACHE="$R/gopath-$release/pkg/mod" GOCACHE="$R/gocache-$release" \
    "$G/go$release/go/bin/go" "$@" < /dev/null)
}

for release in 1.22.2 1.27.4; do
  w="$R/go-$release-work"; mkdir -p "$w/a" "$w/b"
  directive="${release%.*}"
  cat > "$w/a/go.mod" <<MOD
module example.com/rigor-work-a

go $directive

require (
	github.com/pkg/errors v0.9.1
	github.com/stretchr/testify v1.7.0
)
MOD
  printf 'package a\n\nimport (\n\t_ "github.com/pkg/errors"\n\t_ "github.com/stretchr/testify/assert"\n)\n' > "$w/a/a.go"
  cat > "$w/b/go.mod" <<MOD
module example.com/rigor-work-b

go $directive

require (
	github.com/stretchr/testify v1.8.4
	golang.org/x/text v0.3.6
)
MOD
  printf 'package b\n\nimport (\n\t_ "github.com/stretchr/testify/assert"\n\t_ "golang.org/x/text/language"\n)\n' > "$w/b/b.go"
  # Each member on its own, as its own repository would tidy it.
  for member in a b; do
    GOWORK=off GOFLAGS=-mod=mod go_run "$release" "$w/$member" mod tidy > "$R/go-$release-$member.log" 2>&1 \
      || { tail -20 "$R/go-$release-$member.log"; exit 1; }
  done
  go_run "$release" "$w" work init ./a ./b > "$R/go-$release-work.log" 2>&1
  go_run "$release" "$w" work edit -replace=github.com/pkg/errors=github.com/pkg/errors@v0.8.1 >> "$R/go-$release-work.log" 2>&1
  go_run "$release" "$w" mod download >> "$R/go-$release-work.log" 2>&1 || { tail -20 "$R/go-$release-work.log"; exit 1; }
  go_run "$release" "$w" build example.com/rigor-work-a/... example.com/rigor-work-b/... >> "$R/go-$release-work.log" 2>&1 \
    || { tail -20 "$R/go-$release-work.log"; exit 1; }
  test -s "$w/go.work.sum" || { echo "go$release wrote no go.work.sum" >&2; exit 1; }
  (cd "$w" && printf '%s\nsha256 %s go.work.sum\nsha256 %s a/go.sum\nsha256 %s b/go.sum\n' \
    "$("$G/go$release/go/bin/go" version)" "$(sha256sum go.work.sum | cut -c1-64)" \
    "$(sha256sum a/go.sum | cut -c1-64)" "$(sha256sum b/go.sum | cut -c1-64)" > GENERATED_BY.txt)
  echo "== $release"; cat "$w/GENERATED_BY.txt"; cat "$w/go.work"; cat "$w/go.work.sum"
done

# The 1.27.4 workspace again, after `go get` in workspace mode adds a requirement to member a. Go writes the new
# module's sums to a's own go.sum and leaves go.work.sum as it was; both builds' verdicts are recorded with their exit
# statuses.
release=1.27.4
w="$R/go-$release-work-get"; cp -R "$R/go-$release-work/." "$w/"
rm -f -- "$w/GENERATED_BY.txt"
printf 'package a\n\nimport (\n\t_ "github.com/google/uuid"\n\t_ "github.com/pkg/errors"\n\t_ "github.com/stretchr/testify/assert"\n)\n' > "$w/a/a.go"
go_run "$release" "$w" get -C a github.com/google/uuid@v1.6.0 > "$R/go-$release-work-get.log" 2>&1 \
  || { tail -20 "$R/go-$release-work-get.log"; exit 1; }
status=0
output=$(go_run "$release" "$w" build example.com/rigor-work-a/... example.com/rigor-work-b/... 2>&1) || status=$?
printf 'go%s build example.com/rigor-work-a/... example.com/rigor-work-b/... (workspace)\nexit status: %s\n%s\n' \
  "$release" "$status" "$output" > "$w/verdict-workspace.txt"
status=0
output=$(GOWORK=off go_run "$release" "$w/a" build ./... 2>&1) || status=$?
printf 'go%s build ./... in a (GOWORK=off)\nexit status: %s\n%s\n' "$release" "$status" "$output" > "$w/verdict-member-a.txt"
(cd "$w" && printf '%s\nsha256 %s go.work.sum\nsha256 %s a/go.sum\nsha256 %s b/go.sum\n' \
  "$("$G/go$release/go/bin/go" version)" "$(sha256sum go.work.sum | cut -c1-64)" \
  "$(sha256sum a/go.sum | cut -c1-64)" "$(sha256sum b/go.sum | cut -c1-64)" > GENERATED_BY.txt)
echo "== $release work-get"; cat "$w/GENERATED_BY.txt" "$w/a/go.mod" "$w/go.work.sum" "$w/verdict-workspace.txt" \
  "$w/verdict-member-a.txt"
