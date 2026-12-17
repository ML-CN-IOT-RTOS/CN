import unittest
from controller.feature_math import normalized_packet_weighted_entropy

class PacketWeightedEntropyTests(unittest.TestCase):
    def test_single_source_is_zero(self):
        self.assertEqual(normalized_packet_weighted_entropy([500]), 0.0)

    def test_uniform_sources_are_one(self):
        self.assertAlmostEqual(normalized_packet_weighted_entropy([100, 100, 100]), 1.0)

    def test_packet_weighting_distinguishes_skew(self):
        uniform = normalized_packet_weighted_entropy([100, 100])
        skewed = normalized_packet_weighted_entropy([10000, 1])
        self.assertAlmostEqual(uniform, 1.0)
        self.assertLess(skewed, 0.02)

    def test_zero_rates_are_ignored(self):
        self.assertAlmostEqual(normalized_packet_weighted_entropy([100, 100, 0]), 1.0)

    def test_result_is_bounded(self):
        value = normalized_packet_weighted_entropy([1, 2, 3, 100000])
        self.assertGreaterEqual(value, 0.0)
        self.assertLessEqual(value, 1.0)

if __name__ == '__main__':
    unittest.main()
