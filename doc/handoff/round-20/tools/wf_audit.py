#!/usr/bin/env python3
"""Audit running workflows of one Claude session: per live agent, its label,
age, idle time, tool-time split and the last commands; flags stalls."""
import collections, glob, json, os, re, sys
from datetime import datetime, timezone

SESSION = sys.argv[1] if len(sys.argv) > 1 else \
    '/home/aviuser/.claude/projects/-home-aviuser-code-r2sleigh/9effa31b-1819-44bb-98b7-09737a6fc4bb'
NOW = datetime.now(timezone.utc)
IDLE_FLAG_MIN = 25      # no transcript write for this long: stalled
WALL_FLAG_H = 3         # one agent alive this long: too slow


def ts(s):
    return datetime.fromisoformat(s.replace('Z', '+00:00'))


def bucket(cmd):
    for key, pat in (('kani', r'kani'), ('mutants', r'mutant'), ('test', r'cargo test|\.status'),
                     ('build', r'cargo (build|clippy|check)'),
                     ('gates', r'oracle|census|diff_r2|certify|dwarf|equiv|source_verdict'),
                     ('wait', r'sleep \d|seq 1')):
        if re.search(pat, cmd):
            return key
    return 'other'


def agent_report(path):
    events, labels = [], None
    for line in open(path):
        try:
            m = json.loads(line)
        except ValueError:
            continue
        msg = m.get('message')
        if not m.get('timestamp') or not isinstance(msg, dict) or not isinstance(msg.get('content'), list):
            continue
        for c in msg['content']:
            if c.get('type') == 'tool_use':
                events.append((m['timestamp'], 'use', c['input'].get('command') or c['name']))
            elif c.get('type') == 'tool_result':
                events.append((m['timestamp'], 'res', ''))
    if not events:
        return None
    split, pend = collections.Counter(), None
    for t, kind, cmd in events:
        if kind == 'use':
            pend = (t, cmd)
        elif pend:
            split[bucket(pend[1])] += (ts(t) - ts(pend[0])).total_seconds()
            pend = None
    first, last = ts(events[0][0]), datetime.fromtimestamp(os.path.getmtime(path), timezone.utc)
    cmds = [c for _, k, c in events if k == 'use'][-3:]
    return dict(wall_h=(NOW - first).total_seconds() / 3600, idle_min=(NOW - last).total_seconds() / 60,
                split={k: round(v / 60) for k, v in split.most_common(4)},
                last=[c[:110].replace('\n', ' ') for c in cmds], pending=pend is not None)


def main():
    done = set()
    for f in glob.glob(f'{SESSION}/workflows/wf_*.json'):
        try:
            done.add(json.load(open(f))['runId'])
        except (ValueError, KeyError):
            pass
    for d in sorted(glob.glob(f'{SESSION}/subagents/workflows/wf_*')):
        run = os.path.basename(d)
        if run in done:
            continue
        started, finished = {}, set()
        for line in open(f'{d}/journal.jsonl'):
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get('type') == 'started':
                started[e['agentId']] = e.get('label')
            elif e.get('agentId') and e.get('type') != 'started':
                finished.add(e['agentId'])
        live = {a: l for a, l in started.items() if a not in finished}
        if not live:
            continue
        print(f'== {run}: {len(finished)} agents done, {len(live)} live')
        for aid, label in live.items():
            p = f'{d}/agent-{aid}.jsonl'
            r = agent_report(p) if os.path.exists(p) else None
            if not r:
                print(f'  {label}: no transcript yet')
                continue
            flags = []
            if r['idle_min'] > IDLE_FLAG_MIN:
                flags.append(f'STALLED {r["idle_min"]:.0f}m')
            if r['wall_h'] > WALL_FLAG_H:
                flags.append(f'SLOW {r["wall_h"]:.1f}h')
            if r['split'].get('kani', 0) + r['split'].get('wait', 0) > 60:
                flags.append('WAIT-HEAVY')
            print(f'  {label}: {r["wall_h"]:.1f}h idle {r["idle_min"]:.0f}m {r["split"]} {" ".join(flags)}')
            for c in r['last']:
                print(f'      $ {c}')


if __name__ == '__main__':
    main()
