"""The bridge MariaDB also listens on, and the hosts its accounts may have.

One copy for the network helper (creates the bridge) and the database helper.
Remote database access reaches MariaDB through this address (docs/database-remote.md).
"""
import re

NETWORK = 'cloudpanel-sites'
BRIDGE = 'cpsites0'
SUBNET = '172.30.0.0/24'
NETWORK_ID = '172.30.0.0/24'
GATEWAY = '172.30.0.1'
DB_PORT = 3306
BIND_ADDRESS = '127.0.0.1,172.30.0.1'
UFW_INTERFACE = BRIDGE
UFW_RULE = ('allow in on ' + BRIDGE + ' from ' + NETWORK_ID +
            ' to ' + GATEWAY + ' port ' + str(DB_PORT) + ' proto tcp')
# PHP connects as localhost (socket), applications as 127.0.0.1 (TCP; the server
# does not turn that into localhost). 172.30.0.x is only found in old backups.
LOCAL_HOSTS = ('localhost', '127.0.0.1')
ACCOUNT_HOST = re.compile(r'\A(?:localhost|127\.0\.0\.1|172\.30\.0\.(?:1[0-9]|[2-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|250))\Z')


class BridgeError(Exception):
    pass


def validate_account_host(value):
    if not isinstance(value, str) or not ACCOUNT_HOST.match(value):
        raise BridgeError('Account host must be localhost or an exact site address')
    return value
