# SPDX-License-Identifier: MIT
"""Messages between validity-fprintd and validity-driver.

One JSON object per packet on a SOCK_SEQPACKET socket. Each side treats the
other as untrusted: anything that is not exactly one of these is an error.

  request  {"id": 1, "call": "verify", "uid": 1000, "finger": "any"}
  reply    {"id": 1, "result": null}  or  {"id": 1, "error": [name, text]}
  event    {"event": "verify", "op": 1, "status": "verify-match", "done": true}
  ready    {"event": "ready"}

An event carries the id of the request that started the operation, so results
of a cancelled scan can never be taken for those of the next one.
"""

import json

SOCKET = '/run/validity-fprintd/driver.sock'
MAX_PACKET = 4096

HANDS = [
    side + '-' + finger
    for side in ('left', 'right')
    for finger in ('thumb', 'index-finger', 'middle-finger', 'ring-finger', 'little-finger')
]
FINGERS = {  # what each call may name
    'verify': {'any', *HANDS},
    'enroll': set(HANDS),
    'delete': set(HANDS),
}

REQUESTS = {
    'list': {'uid': int},
    'delete-all': {'uid': int},
    'delete': {'uid': int, 'finger': str},
    'verify': {'uid': int, 'finger': str},
    'enroll': {'uid': int, 'finger': str},
    'cancel': {},
}
STATUSES = {
    'verify': {
        'verify-match': True,
        'verify-no-match': True,
        'verify-disconnected': True,
        'verify-retry-scan': False,
    },
    'enroll': {
        'enroll-completed': True,
        'enroll-failed': True,
        'enroll-disconnected': True,
        'enroll-stage-passed': False,
        'enroll-retry-scan': False,
    },
}


class ProtocolError(Exception):
    pass


def encode(message):
    data = json.dumps(message, separators=(',', ':')).encode()
    if len(data) > MAX_PACKET:
        raise ProtocolError('message too large')
    return data


def decode(data):
    if len(data) > MAX_PACKET:
        raise ProtocolError('message too large')
    try:
        message = json.loads(data)
    except (ValueError, RecursionError) as e:
        raise ProtocolError('not JSON') from e
    if type(message) is not dict:
        raise ProtocolError('not an object')
    return message


def require(message, fields):
    """The message has exactly these fields, with exactly these types."""
    if set(message) != set(fields) or any(type(message[k]) is not t for k, t in fields.items()):
        raise ProtocolError('unexpected fields')


def parse_request(data):
    message = decode(data)
    call = message.get('call')
    if type(call) is not str or call not in REQUESTS:
        raise ProtocolError('unknown call')
    require(message, {'id': int, 'call': str, **REQUESTS[call]})
    if message['id'] < 1 or not 0 <= message.get('uid', 0) < 2**32 - 1:
        raise ProtocolError('number out of range')
    if 'finger' in message and message['finger'] not in FINGERS[call]:
        raise ProtocolError('unknown finger')
    return message


def parse_answer(data):
    message = decode(data)
    if message.get('event') == 'ready':
        require(message, {'event': str})
    elif 'event' in message:
        require(message, {'event': str, 'op': int, 'status': str, 'done': bool})
        if STATUSES.get(message['event'], {}).get(message['status']) is not message['done']:
            raise ProtocolError('unknown status')
    elif 'error' in message:
        require(message, {'id': int, 'error': list})
        if len(message['error']) != 2 or any(type(x) is not str for x in message['error']):
            raise ProtocolError('malformed error')
    else:
        if set(message) != {'id', 'result'} or type(message['id']) is not int:
            raise ProtocolError('malformed reply')
        result = message['result']
        if result is not None and not (
            type(result) is list and all(type(x) is str and x in HANDS for x in result)
        ):
            raise ProtocolError('malformed result')
    return message
