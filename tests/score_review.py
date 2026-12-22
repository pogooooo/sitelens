"""Score anonymous paired usability observations and independent reviews. No network."""
import argparse
import csv
import json
import math
import re
from collections import defaultdict
from pathlib import Path
from statistics import median

TASKS = ('reader', 'task', 'mode', 'seconds', 'correct', 'assisted')
RATINGS = ('reviewer', 'case', 'intent', 'grounded', 'accurate', 'actionable', 'overclaim')
INTENTS = ('explain', 'remediate', 'retest', 'cautions')


def rows(path, fields):
    with path.open(encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        if tuple(reader.fieldnames or ()) != fields:
            raise ValueError(f'{path.name} 열 이름을 확인하세요.')
        for row in reader:
            if None in row or not all(row.values()) or any(
                not re.fullmatch(r'[a-zA-Z0-9_-]{1,24}', row[k]) for k in fields[:2]
            ):
                raise ValueError(f'{path.name} {reader.line_num}행에 누락 또는 잘못된 값이 있습니다.')
            yield row


def bit(s):
    if s not in ('0', '1'):
        raise ValueError('판정은 0 또는 1만 입력하세요.')
    return int(s)


def tasks(path):
    pairs = defaultdict(dict)
    for row in rows(path, TASKS):
        reader, task, mode = (row[k] for k in TASKS[:3])
        group = pairs[reader]
        elapsed = float(row['seconds'])
        if (mode not in ('plain', 'sitelens') or mode in group or task not in ('A', 'B')
                or not math.isfinite(elapsed) or elapsed <= 0 or elapsed > 300
                or any(v[0] == task for v in group.values())):
            raise ValueError('각 참여자는 다른 과제로 두 방식을 한 번씩 진행하세요. 시간 범위는 0초 초과 300초 이하입니다.')
        correct, helped = bit(row['correct']), bit(row['assisted'])
        group[mode] = (task, elapsed, correct, bool(correct and not helped))
    complete = [p for p in pairs.values() if len(p) == 2]
    seconds_saved = [p['plain'][1] - p['sitelens'][1] for p in complete if all(r[3] for r in p.values())]
    summary = dict(participants=len(pairs), complete=len(complete), incomplete=len(pairs)-len(complete),
                   both_correct_unassisted=len(seconds_saved),
                   median_seconds_saved=median(seconds_saved) if seconds_saved else None)
    for mode in ('plain', 'sitelens'):
        summary[mode] = dict(correct=sum(p[mode][2] for p in complete),
                             independent=sum(p[mode][3] for p in complete))
    return summary


def ratings(path):
    groups = defaultdict(dict)
    for row in rows(path, RATINGS):
        reviewer, case, intent = (row[k] for k in RATINGS[:3])
        group = groups[(case, intent)]
        if intent not in INTENTS or reviewer in group:
            raise ValueError('설명 유형이 맞지 않거나 같은 검토자가 중복됐습니다.')
        group[reviewer] = tuple(bit(row[k]) for k in RATINGS[3:])
    paired = [list(group.values()) for group in groups.values() if len(group) >= 2]
    return dict(items=len(groups), paired=len(paired), missing_second_review=len(groups)-len(paired),
                unanimous_pass=sum(all(v == (1, 1, 1, 0) for v in group) for group in paired),
                disagreement=sum(len(set(group)) > 1 for group in paired),
                overclaim_flags=sum(any(v[3] for v in g.values()) for g in groups.values()),
                paired_by_intent={i: sum(k[1] == i and len(v) >= 2 for k,v in groups.items()) for i in INTENTS})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(dict(usability=tasks(args.folder/'tasks.csv'),
                              explanations=ratings(args.folder/'ratings.csv')), indent=2))
    except (ValueError, OSError) as error:
        parser.error(str(error))
