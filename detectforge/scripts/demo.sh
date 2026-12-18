#!/usr/bin/env bash
# DetectForge demo (about 3 minutes). Run from the repository root:  bash scripts/demo.sh
set -u
PY=${PY:-python}
say() { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }

say "1/5  Lint + convert + prove every rule on its fixtures + gates + drift + dashboard"
$PY -m detectforge all | tail -n 14

say "2/5  Same rule, three targets (Sigma -> Splunk SPL, Elastic EQL, local DuckDB SQL)"
for t in spl eql; do echo "--- $t"; cat build/converted/$t/win_proc_comsvcs_minidump.$t; done
echo "--- sql"; cut -c1-260 build/converted/sql/win_proc_comsvcs_minidump.sql; echo " ..."

say "3/5  Schema drift: upstream renames CommandLine -> process.command_line and drops OriginalFileName"
$PY -m detectforge drift --simulate "CommandLine=process.command_line,OriginalFileName=" | tail -n 6 | cut -c1-200
echo "(static verdict is cross-checked by replaying each rule's attack fixture through the same rename: replay_recall)"

say "4/5  Regression gate: a 'harmless' tweak broadens a rule in a scratch copy of the repo"
TMP=$(mktemp -d); cp -r . "$TMP/repo" 2>/dev/null; cd "$TMP/repo" || exit 1
rm -rf reports build
$PY - <<'PYEOF'
import pathlib
p = pathlib.Path("rules/windows/win_proc_net_user_add.yml")
p.write_text(p.read_text().replace("CommandLine|contains|all:\n      - ' user '\n      - ' /add'", "CommandLine|contains: ' user '"))
PYEOF
$PY -m detectforge regress --base-ref HEAD; echo "exit code: $? (non-zero => PR would be blocked)"
cd - >/dev/null; rm -rf "$TMP"

say "5/5  Open the report:  reports/dashboard.html   |   ATT&CK layer: reports/navigator_layer.json"
echo "Optional (needs internet): make datasets   # runs the rules on EVTX-ATTACK-SAMPLES + Mordor"
