#!/usr/bin/env bash
# release.sh: take what k15 and k15-arm are now into this program.
#
#   ./release.sh            (a minute) Both checkouts (K15, K15ARM: ../k15, ../k15-arm) must
#       have everything committed. Makes their systems (make systems), copies them here, writes
#       the two commits into internal/k15/versions.go and docs/port.md, and runs the tests.
#   ./release.sh ported     the same, where a tool of k15's that this program does in Go has
#       changed: without the word it stops and says which, for what changed to be ported first.
#
# Commits and pushes nothing. If it stops, git diff shows how far it got.
set -euo pipefail
cd "$(dirname "$0")"
K15=$(cd "${K15:-../k15}" && pwd) K15ARM=$(cd "${K15ARM:-../k15-arm}" && pwd)
export K15 K15ARM
V=internal/k15/versions.go T=internal/k15/versions_test.go S=internal/k15/systems
die() { echo "release.sh: $*" >&2; exit 1; }
now() { sed -n "s/^\t$1 *= \"\(.*\)\".*/\1/p" $V; }

for d in "$K15" "$K15ARM"; do
  [[ -z $(git -C "$d" status --porcelain) ]] || die "$d has changes that are not committed"
done

# (the assemblers that made says made the systems: another one is for versions.go and docs/port.md)
as=$K15ARM/toolchain/usr/bin/aarch64-linux-gnu-as
[[ -x $as ]] || as=aarch64-linux-gnu-as
asv=$(LD_LIBRARY_PATH=$K15ARM/toolchain/usr/lib/x86_64-linux-gnu "$as" --version | sed -n 1p)
[[ $(nasm -v | sed -n 1p) == "$(now SystemsAssembler)" ]] || die "nasm here is not the $(now SystemsAssembler) of $V"
[[ $asv == "$(now ArmAssembler)" ]] || die "as here is '$asv', not the '$(now ArmAssembler)' of $V"

# the tools this program does in Go: are they the ones it follows?
changed=()
while read -r file sum; do
  new=$(sha256sum < "$K15/$file" | cut -d' ' -f1)
  [[ $new == "$sum" ]] && continue
  changed+=("$file")
  [[ ${1:-} == ported ]] && sed -i "s/$sum/$new/" $T
done < <(sed -n 's/^\t"\(.*\)": *"\([0-9a-f]\{64\}\)",$/\1 \2/p' $T)
if [[ ${#changed[@]} != 0 && ${1:-} != ported ]]; then
  echo "changed in k15 since $(now K15Commit): ${changed[*]}"
  echo "see: git -C $K15 diff $(now K15Commit) -- ${changed[*]}"
  die "port that to internal/k15, then: ./release.sh ported"
fi

echo "the systems (make systems, twice)"
env -u MAKEFLAGS make -s -C "$K15" systems >/dev/null
env -u MAKEFLAGS make -s -C "$K15ARM" "K15=$K15" systems >/dev/null
rm -f $S/*.bin $S/x86/*.bin
install -m 644 "$K15"/systems/* $S/x86/
install -m 644 "$K15ARM"/systems/* $S/

# the commits, in versions.go and docs/port.md
pin() { # NAME DIR: NAMECommit and NAMESource
  local new old
  new=$(git -C "$2" rev-parse HEAD) old=$(now "$1Commit")
  sed -i "s/^\(\t$1Commit *= \)\"[^\"]*\".*/\1\"${new:0:7}\" \/\/ $(git -C "$2" log -1 --format=%cs)/; s/^\(\t$1Source *= \)\"[^\"]*\"/\1\"$new\"/" $V
  sed -i "s/$old/${new:0:7}/g" docs/port.md
  echo "$1 $old -> ${new:0:7}"
}
pin K15 "$K15"
pin Arm "$K15ARM"
gofmt -w $V $T

echo "the tests"
go vet ./...
go test ./...
git status --short
echo "done: look at it (git diff), then commit"
