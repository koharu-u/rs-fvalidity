#!/usr/bin/env python3
import argparse
import json
import math
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
from statistics import mean


TERMINAL = {
    'dbus.VerifyStatus.verify-match': 'match',
    'dbus.VerifyStatus.verify-no-match': 'no-match',
}
ENDPOINTS = {'usb.command.write', 'usb.reply.read', 'usb.interrupt.read', 'usb.image.read'}


@lru_cache(maxsize=64)
def read_recording(path):
    with path.open(encoding='utf-8') as source:
        events = [json.loads(line) for line in source]
    for name in ('monotonic_ns', 'process_cpu_ns'):
        clocks = [event[name] for event in events]
        if any(right < left for left, right in zip(clocks, clocks[1:])):
            raise ValueError(f'{name} moved backwards in {path}')
    return events


def first(events, name):
    return next(event for event in events if event['event'] == name)


def duration(begin, end, clock='monotonic_ns'):
    elapsed = end[clock] - begin[clock]
    if elapsed < 0:
        raise ValueError(f'{end["event"]} preceded {begin["event"]}')
    return elapsed / 1_000_000


def sample(record, recording):
    scenario = record['scenario']
    start_name = {'cold': 'daemon.start', 'resume': 'dbus.Resume'}.get(scenario, 'dbus.VerifyStart')
    starts = [i for i, event in enumerate(recording) if event['event'] == start_name]
    index = record.get('trial', 0)
    start = starts[index]
    end = starts[index + 1] if index + 1 < len(starts) else len(recording)
    window = recording[start:end]
    request = window[0]

    if scenario in ('cold', 'resume'):
        terminal = first(window, {'cold': 'dbus.RegisterDevice.complete', 'resume': 'dbus.Resume.complete'}[scenario])
        metrics = {'elapsed_ms': duration(request, terminal)}
    else:
        terminal_index = next(i for i, item in enumerate(window) if item['event'] in TERMINAL)
        terminal = window[terminal_index]
        window = window[:terminal_index + 1]
        retries = [i for i, item in enumerate(window) if item['event'] == 'dbus.VerifyStatus.verify-retry-scan']
        metrics = {'retried': bool(retries)}
        if scenario == 'warm':
            detections = [event for event in window if event['event'] == 'capture.finger_detected']
            ready = next((event for event in window if event['event'] == 'capture.ready'), None)
            detected = detections[-1] if detections else None
            metrics.update({
                'request_to_ready_ms': duration(request, ready) if ready else None,
                'finger_to_terminal_ms': duration(detected, terminal) if detected else None,
                'unexpected_outcome': TERMINAL[terminal['event']] != record['expected'],
                'failed_match': record['expected'] == 'match' and TERMINAL[terminal['event']] != 'match',
            })
        elif scenario == 'retry':
            metrics['retry_to_ready_ms'] = [
                duration(window[i], first(window[i + 1:], 'capture.ready')) for i in retries
            ]
            if not metrics['retry_to_ready_ms']:
                raise ValueError('retry trial has no retry')
        elif scenario == 'cancel':
            cancel = first(window, 'dbus.Cancel')
            cleanup = next(event for event in window if event['monotonic_ns'] >= cancel['monotonic_ns']
                           and event['event'] in ('capture.cleaned_up', 'match.cleaned_up'))
            metrics.update({
                'cancel_to_cleanup_ms': duration(cancel, cleanup),
                'cancel_to_terminal_ms': duration(cancel, terminal),
                'next_verify_matched': record['next_verify_matched'],
            })
        else:
            raise ValueError(f'unknown scenario {scenario}')
    window = [event for event in window if event['monotonic_ns'] <= terminal['monotonic_ns']]
    metrics['cpu_ms'] = duration(request, terminal, 'process_cpu_ns')
    metrics['transfers'] = sum(event['event'] in ENDPOINTS for event in window)
    metrics['interrupt_timeouts'] = sum(event['event'] == 'usb.interrupt.timeout' for event in window)
    return metrics


def describe(values):
    missing = sum(value is None for value in values)
    values = [value for value in values if value is not None]
    if not values:
        return {'samples': 0, 'missing': missing}
    if isinstance(values[0], bool):
        return {'count': sum(values), 'rate': mean(values)}
    if isinstance(values[0], list):
        values = [value for sublist in values for value in sublist]
    values = sorted(values)
    return {
        'samples': len(values),
        'missing': missing,
        **{f'p{int(p * 100)}': values[math.ceil(len(values) * p) - 1] for p in (0.5, 0.95)},
    }


def report(manifest):
    records = json.loads(manifest.read_text(encoding='utf-8'))
    if not isinstance(records, list) or not records:
        raise ValueError('manifest must contain a nonempty array of trials')
    warm_order = defaultdict(list)
    groups = defaultdict(list)
    seen = set()
    for record in records:
        label = tuple(record[name] for name in ('device', 'firmware', 'sensor', 'enrollment_set'))
        implementation = record['implementation']
        if implementation not in ('python', 'rust'):
            raise ValueError(f'unknown implementation {implementation}')
        scenario = record['scenario']
        path = (manifest.parent / record['log']).resolve()
        key = (scenario, path, record.get('trial', 0))
        if key in seen:
            raise ValueError(f'duplicate trial for {path}')
        seen.add(key)
        if scenario == 'warm':
            if record['expected'] not in TERMINAL.values():
                raise ValueError('warm trials require expected match or no-match')
            warm_order[label].append(implementation)
        try:
            data = sample(record, read_recording(path))
        except (IndexError, StopIteration) as error:
            raise ValueError(f'missing event in {path} for {scenario} trial {record.get("trial", 0)}') from error
        groups[label + (scenario, implementation)].append(data)
    for order in warm_order.values():
        if min(order.count('python'), order.count('rust')) < 100:
            raise ValueError('warm verification requires at least 100 trials per implementation')
        if any(first == second for first, second in zip(order, order[1:])):
            raise ValueError('warm verification trials must alternate implementations')
    results = []
    for group, values in sorted(groups.items()):
        results.append({
            **dict(zip(('device', 'firmware', 'sensor', 'enrollment_set', 'scenario', 'implementation'), group)),
            'trials': len(values),
            'metrics': {key: describe([value[key] for value in values]) for key in values[0]},
        })
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Summarize paired reader benchmarks from metadata-only recordings')
    parser.add_argument('manifest', type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(report(args.manifest), indent=2))
    except (OSError, ValueError, KeyError) as error:
        parser.exit(2, f'{error}\n')
