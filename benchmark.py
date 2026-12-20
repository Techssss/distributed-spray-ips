import json

from replay import FIXTURE_NAMES, TRACES, run_replay


def summarize(scenario, enforce):
    events = list(run_replay(scenario, enforce))
    failures = [event for event in events if event['type'] == 'attempt']
    first_alert = next((event['index'] for event in failures if event['campaigns']), None)
    return {
        'scenario': scenario,
        'fixture': FIXTURE_NAMES[scenario],
        'peak_risk_score': max((c['risk_score'] for e in failures for c in e['campaigns']), default=None),
        'profile_after_otp': next((e['status'] for e in events if e.get('after_otp')), None),
        'ips_enabled': enforce,
        'failures': len(failures),
        'ip_alert': any(event['ip_alert'] for event in failures),
        'account_alert': any(event['account_alert'] for event in failures),
        'first_graph_alert_at': first_alert,
        'simulated_alert_ms': events[-1]['alert_ms'],
        'login_status': {event['surface']: event['status'] for event in events if event['type'] == 'login'},
        'profile_before_otp': next(event['status'] for event in events if event['type'] == 'protected'),
    }


if __name__ == '__main__':
    results = [summarize(scenario, enforce) for scenario in TRACES for enforce in (False, True)]
    print(json.dumps({'source': 'synthetic_replay', 'results': results}, indent=2))
