"""Pure feature math helpers shared by the SDN controller and unit tests."""
import math


def normalized_packet_weighted_entropy(source_packet_rates):
    """Return normalized Shannon entropy for per-source packet rates.

    Zero/negative rates are ignored. A single active source has entropy 0;
    equally active sources approach 1.0. The result is always in [0, 1].
    """
    weights = [float(rate) for rate in source_packet_rates if float(rate) > 0]
    count = len(weights)
    total = sum(weights)
    if count <= 1 or total <= 0:
        return 0.0
    probabilities = [weight / total for weight in weights]
    value = -sum(p * math.log2(p) for p in probabilities) / math.log2(count)
    return min(1.0, max(0.0, value))
