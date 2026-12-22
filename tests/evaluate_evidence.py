"""Offline replay on a prebuilt, pinned knowledge index. Never calls the AI provider."""
import argparse
import hashlib
import json
import sys
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'backend'))

from sitelens.catalog import ENGINE_HASH, RULES
from sitelens.explanations import INTENT_QUERIES, finding_knowledge
from sitelens.knowledge import KnowledgeStore
from sitelens.settings import knowledge_directory


def evaluate(directory):
    store = KnowledgeStore(directory / 'index.sqlite3', directory / 'models/e5')
    state = store.status()
    if not state['search_ready']:
        raise RuntimeError('Run python -m sitelens.cli knowledge-build --lexical-only first')
    dataset = json.loads(Path(__file__).with_name('retrieval_cases.json').read_bytes())
    frozen = [(name, query, tuple(gold), tuple(roles)) for name, query, gold, roles in dataset['cases']]
    negative = [tuple(row) for row in dataset['negatives']]
    if hashlib.sha256(repr((frozen, negative)).encode()).hexdigest() != dataset['dataset_sha256']:
        raise ValueError('The original question set or expected answers changed')
    results, noise, evidence, modes = [], [], [], set()

    def search(query, roles=()):
        result = store.search(query, roles=roles, limit=6)
        if result['snapshot'] != state['snapshot']:
            raise RuntimeError('Missing or changed index during evaluation')
        modes.add(result['mode'])
        return [x['id'] for x in result['items']]

    for name, query, gold, roles in frozen:
        ids = search(query, roles)
        rank = next((i for i, source in enumerate(ids, 1) if source.startswith(gold)), None)
        results.append(dict(case=name, rank=rank, ids=ids))
    for name, query in negative:
        noise.append(dict(case=name, ids=search(query)))
    for rule, (_, variants) in RULES.items():
        for variant in sorted(variants):
            finding = dict(plugin_id=rule, alert_ref=variant, engine_lock_hash=ENGINE_HASH)
            for intent in INTENT_QUERIES:
                answer, facts = finding_knowledge(store, finding, intent)
                ids = [x['id'] for x in answer['sources']]
                citations = {cid for row in answer['verified_guidance'] for cid in row['citation_ids']}
                ready = (answer['status'] == 'ready' and answer['snapshot'] == state['snapshot']
                         and bool(ids and facts) and citations <= set(ids))
                evidence.append(dict(variant=variant, intent=intent, ready=ready,
                                     reason=answer['reason_code'], ids=ids))
    # A stale engine identifier must never receive an approved answer.
    rejected, _ = finding_knowledge(store, {**finding, 'engine_lock_hash': 'stale'}, 'explain')
    summary = dict(documents=state['documents'], passages=state['chunks'], modes=sorted(modes),
                   rules=len(RULES), variants=sum(len(refs) for _, refs in RULES.values()),
                   ready=sum(x['ready'] for x in evidence), checked=len(evidence),
                   wrong_engine_rejected=rejected['reason_code'] == 'BINDING_UNSUPPORTED',
                   positives=len(results), top1=sum(x['rank'] == 1 for x in results),
                   hit6=sum(bool(x['rank']) for x in results), negatives=len(noise),
                   negative_false_hits=sum(bool(x['ids']) for x in noise))
    return dict(scope='Existing curated questions and passive citation readiness. No human or provider scores.',
                dataset_sha256=dataset['dataset_sha256'], snapshot=state['snapshot'], engine=ENGINE_HASH,
                summary=summary, cases=results, negatives=noise, evidence=evidence)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, default=knowledge_directory())
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    with patch('socket.socket.connect', side_effect=AssertionError('network disabled')):
        data = evaluate(args.directory.resolve())
    args.out.write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    metrics = data['summary']
    print(json.dumps(metrics))
    if metrics['ready'] != metrics['checked'] or not metrics['wrong_engine_rejected']:
        raise SystemExit('Review evidence bindings or engine fallback')

    if metrics['top1'] < 14 or metrics['hit6'] < 16 or metrics['negative_false_hits']:
        raise SystemExit('Review the changed retrieval results before accepting a new baseline')
