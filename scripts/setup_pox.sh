#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
POX="$ROOT/.deps/pox"
if [ ! -d "$POX/.git" ]; then
  git clone https://github.com/noxrepo/pox.git "$POX"
fi
git -C "$POX" checkout --detach 5f82461e01f8822bd7336603b361bff4ffbd2380
python3 - "$POX/pox/lib/util.py" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
text = path.read_text()
old, new = "self._w.send(' ')", "self._w.send(b' ')"
if old in text:
    path.write_text(text.replace(old, new))
elif new not in text:
    raise SystemExit('Unexpected POX make_pinger implementation; inspect before patching.')
PY
for module in protorouter nat_table arp_table network_config; do
  if [ -e "$POX/ext/$module.py" ] && [ ! -L "$POX/ext/$module.py" ]; then
    echo "Existing POX module: $module.py; inspect it before continuing." >&2
    exit 1
  fi
  ln -sfn "$ROOT/$module.py" "$POX/ext/$module.py"
done
echo 'POX prepared. Start it from the project root as documented in README.md.'
