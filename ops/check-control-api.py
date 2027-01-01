#!/usr/bin/python3
"""Run locally on VM with sudo; token remains in Python memory."""
import json
from pathlib import Path
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

BASE = 'http://127.0.0.1:18080'
token = Path('/etc/cloudpanel-control/token').read_text().strip()


def call(path, body=None, authenticated=True):
    headers = {'Content-Type': 'application/json'}
    if authenticated:
        headers['Authorization'] = 'Bearer ' + token
    request = Request(BASE + path, data=json.dumps(body).encode() if body is not None else None, headers=headers)
    try:
        with urlopen(request, timeout=20) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        return error.code, json.load(error)


assert call('/health', authenticated=False)[0] == 200
assert call('/sites', authenticated=False)[0] == 401
assert call('/jobs', {'operation': 'restart-node'}, authenticated=False)[0] == 401
assert call('/jobs', {'operation': 'deploy', 'path': '/tmp/payload'})[0] == 422
assert call('/jobs', {'operation': 'set-node-quota', 'quota': 'unlimited'})[0] == 422
assert call('/sites')[0] == 200
print('PASS: public health, unauthorized rejection, injection/quota validation, authenticated inventory')
for body in [{'operation': 'reconcile'}, {'operation': 'deploy'}, {'operation': 'restart-node'},
             {'operation': 'set-node-quota', 'quota': 'small'}, {'operation': 'set-node-quota', 'quota': 'micro'}]:
    status, submitted = call('/jobs', body)
    assert status == 202, status
    for _ in range(500):
        status, job = call('/jobs/' + submitted['id'])
        assert status == 200
        if job['status'] in ('succeeded', 'failed'):
            break
        time.sleep(.4)
    assert job['status'] == 'succeeded', job
    print('PASS:', body['operation'], body.get('quota', ''), job['status'])
print(json.dumps(call('/sites')[1], indent=2))
