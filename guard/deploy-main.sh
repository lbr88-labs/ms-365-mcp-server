#!/usr/bin/env bash
# Run in a reviewed checkout. Probe must run the deployed stdio client read-only.
set -euo pipefail
umask 077
root=$(realpath -e "$1")
sha=$2
probe=$(realpath -e "$3")
[[ -x $probe && $sha =~ ^[0-9a-f]{40}$ ]]
cd "$(git rev-parse --show-toplevel)"
exec 9>"$root/deploy.lock"
flock -n 9
main_matches() {
  [[ $(git ls-remote --exit-code origin refs/heads/main | cut -f1) == "$sha" ]]
}
main_matches || { echo 'Refusing a non-main release' >&2; exit 1; }
git cat-file -e "$sha^{commit}"
mkdir -p "$root/releases"
dest="$root/releases/main-$sha"
if [[ ! -f $dest/REVISION ]]; then
 stage=$(mktemp -d "$root/releases/.build.XXXXXXXX")
 trap 'rm -rf -- "$stage"' EXIT
 git archive "$sha" | tar -xf - -C "$stage"
 if [[ -d openapi ]]; then cp -r openapi "$stage/"; fi
 (
 cd "$stage"
 npm ci --prefer-offline --ignore-scripts --no-audit --no-fund
 npm ci --prefix guard/reader --prefer-offline --ignore-scripts --no-audit --no-fund
 npm run generate
 npm run build
 TEST_PYTHON=$(command -v python3) npm run test:guard
 npm prune --omit=dev --ignore-scripts --offline --no-audit --no-fund
 node guard/smoke.mjs
 rm -rf openapi
 printf '%s\n' "$sha" > REVISION
 )
 mv -T "$stage" "$dest"
 trap - EXIT
fi
[[ $(cat "$dest/REVISION") == "$sha" ]]
"$probe" "$dest"
main_matches || { echo 'Main changed during staging' >&2; exit 1; }
switch_link() {
 ln -s "$1" "$root/.$2.$$"
 mv -Tf "$root/.$2.$$" "$root/$2"
}
old=""
if [[ -L $root/current ]]; then old=$(readlink -f "$root/current"); fi
if [[ -L $root/current && "$old" != "$dest" ]]; then switch_link "$old" previous; fi
switch_link "$dest" current
if ! "$probe" "$root/current"; then
 if [[ -n "$old" && -d "$old" && "$old" != "$dest" ]]; then
   switch_link "$old" current
   "$probe" "$root/current"
 elif [[ "$old" != "$dest" ]]; then
   unlink "$root/current"
 fi
 exit 1
fi
printf 'Activated main %s\n' "$sha"
