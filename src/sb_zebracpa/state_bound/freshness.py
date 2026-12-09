"""Local block-lag comparison against an explicitly supplied chain reference."""
from sb_zebracpa.ledger.models import uint

def validate_delta(delta):
    if type(delta) is not int or delta < 0:
        raise ValueError('Delta must be a nonnegative integer block count')

def fresh(anchor_height, latest_finalized_height, delta):
    validate_delta(delta)
    uint(anchor_height, 256, 'anchor_height')
    uint(latest_finalized_height, 256, 'latest_finalized_height')
    return 0 <= latest_finalized_height - anchor_height <= delta
