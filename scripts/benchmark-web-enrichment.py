#!/usr/bin/env python3
"""Seed/clean synthetic data for the ignored Web page benchmark on local ES only."""
import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import time
import urllib.request
import uuid

URL = 'http://127.0.0.1:19200'
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def request(method, path, body=None, ndjson=False):
    data = (body.encode() if ndjson else json.dumps(body).encode()) if body is not None else None
    req = urllib.request.Request(URL + path, data=data, method=method,
                                 headers={'Content-Type': 'application/x-ndjson' if ndjson else 'application/json'})
    with OPENER.open(req, timeout=120) as response:
        result = json.load(response)
    if result.get('errors'):
        raise RuntimeError('Synthetic bulk failed; inspect local test cluster')
    return result


def bulk(documents):
    lines = []
    for index, key, document in documents:
        lines.extend([json.dumps({'index': {'_index': index, '_id': key}}), json.dumps(document)])
    if lines:
        request('POST', '/_bulk', '\n'.join(lines) + '\n', True)


def prepare(count):
    prefix = 'nm-health-bench-' + uuid.uuid4().hex
    observation = {'settings': {'number_of_shards': 1, 'number_of_replicas': 0, 'refresh_interval': '-1'},
                   'mappings': {'properties': {
                       'user_id': {'type': 'integer'}, 'ip_address': {'type': 'ip'},
                       'port': {'type': 'integer'}, 'protocol': {'type': 'keyword'},
                       'kind': {'type': 'keyword'}, 'execution_id': {'type': 'keyword'},
                       'observed_at': {'type': 'date', 'format': 'epoch_millis'},
                       'observation_key': {'type': 'keyword'}, 'service': {'type': 'keyword'}}}}
    indices = [f'{prefix}-observations-2026.{month:02d}' for month in range(8, 13)]
    for index in indices:
        request('PUT', '/' + index, observation)
    for suffix in ['execution', 'current']:
        request('PUT', f'/{prefix}-{suffix}', {'settings': {'number_of_shards': 1, 'number_of_replicas': 0}})
    for start in range(0, count, 5000):
        bulk((indices[n % 5], f'background-{n}', {
            'user_id': 1, 'kind': 'service', 'execution_id': 'background',
            'ip_address': f'198.{18 + (n // 65536) % 2}.{(n // 256) % 256}.{n % 256}',
            'port': 80 + n % 3, 'protocol': 'tcp', 'observed_at': 1790000000000 + n % 1000,
            'observation_key': str(n), 'service': 'http'}) for n in range(start, min(start + 5000, count)))
    seed_targets(prefix, indices)
    print(json.dumps({'prefix': prefix, 'background_observations': count, 'service_pages': 4,
                      'records_per_page': 64, 'indices': 5, 'es_version': request('GET', '/')['version']['number']}))


def seed_targets(prefix, indices):
    documents = []
    for number in range(4):
        for item in range(64):
            index, key = indices[item % 5], f'evidence-{number}-{item}'
            ip, port, at = f'192.0.{2 + number}.{item + 1}', 443, 1790000100000 + item
            protocol = ['tcp', 'udp', 'unknown'][item % 3]
            source = {'user_id': 1, 'kind': 'service', 'execution_id': f'bench-job-{number}',
                      'ip_address': ip, 'port': port, 'protocol': protocol, 'observed_at': at,
                      'observation_key': key, 'service': 'http', 'banner': None,
                      'data': {'schema_version': 2, 'evidence': [{'module': 'http', 'result': {
                          'response': {'headers': {'server': 'nginx/1.26.2'}, 'body': ''}}}]}}
            documents.append((index, key, source))
            if item % 4 != 0:
                conflict = dict(source, execution_id='other-execution')
                if item % 4 == 1:
                    conflict['user_id'] = 2  # Another owner must not invalidate evidence.
                elif item % 4 == 2:
                    conflict['protocol'] = 'tcp' if protocol != 'tcp' else 'udp'
                documents.append((indices[(item + 1) % 5], key + '-other', conflict))
            target = dict(source, service_observed_at_ms=at, web=None,
                          service_observation_ref={'id': key, 'observed_at': at})
            # Half of the endpoints require the guarded legacy fallback.
            if item % 2:
                target['service_observation_ref'] = None
            for suffix, identity in [('execution', f'bench-job-{number}\0{ip}\0{port}\0{protocol}'),
                                     ('current', f'user\x001\0{ip}\0{port}\0{protocol}'),
                                     ('current', f'global\x000\0{ip}\0{port}\0{protocol}')]:
                documents.append((prefix + '-' + suffix, hashlib.sha256(identity.encode()).hexdigest(), target))
    bulk(documents)
    request('POST', f'/{prefix}-*/_refresh')

def run(binary, prefix, cpu_stat):
    if not prefix.startswith('nm-health-bench-') or not prefix.replace('-', '').isalnum():
        raise ValueError('run accepts only a seeded synthetic benchmark prefix')
    cpu_path = pathlib.Path(cpu_stat).resolve()
    if not cpu_path.is_relative_to('/sys/fs/cgroup') or cpu_path.name != 'cpu.stat':
        raise ValueError('cpu-stat must name the disposable container cgroup counter')
    def cpu():
        return int(dict(line.split() for line in cpu_path.read_text().splitlines())['usage_usec']) / 1000000
    env = dict(os.environ, NM_HEALTH_BENCH_PREFIX=prefix,
               NM_HEALTH_BENCH_CPU_STAT=str(cpu_path), NO_PROXY='127.0.0.1,localhost',
               no_proxy='127.0.0.1,localhost')
    before, started = cpu(), time.monotonic()
    process = subprocess.Popen([str(pathlib.Path(binary).resolve()), 'benchmark_web_page_end_to_end',
                                '--ignored', '--nocapture'], env=env)
    _, status, usage = os.wait4(process.pid, 0)
    process.returncode = os.waitstatus_to_exitcode(status)
    print('WEB_BENCH_PROCESS ' + json.dumps({
        'elapsed_s': time.monotonic() - started, 'es_cpu_s': cpu() - before,
        'client_cpu_s': usage.ru_utime + usage.ru_stime, 'client_max_rss_kib': usage.ru_maxrss}))
    if process.returncode:
        raise SystemExit(process.returncode)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--records', type=int, default=1000000)
    parser.add_argument('--cleanup')
    parser.add_argument('--reset')
    parser.add_argument('--run', metavar='TEST_BINARY')
    parser.add_argument('--prefix')
    parser.add_argument('--cpu-stat')
    args = parser.parse_args()
    if args.run:
        if not args.prefix or not args.cpu_stat:
            parser.error('--run requires --prefix and --cpu-stat')
        run(args.run, args.prefix, args.cpu_stat)
    elif args.reset:
        if not args.reset.startswith('nm-health-bench-') or not args.reset.replace('-', '').isalnum():
            parser.error('reset accepts only a synthetic benchmark prefix')
        seed_targets(args.reset, [f'{args.reset}-observations-2026.{month:02d}' for month in range(8, 13)])
    elif args.cleanup:
        if not args.cleanup.startswith('nm-health-bench-') or not args.cleanup.replace('-', '').isalnum():
            parser.error('cleanup accepts only a synthetic benchmark prefix')
        request('DELETE', '/' + args.cleanup + '-*')
    else:
        if not 10000 <= args.records <= 2000000:
            parser.error('records must be between 10000 and 2000000')
        prepare(args.records)
