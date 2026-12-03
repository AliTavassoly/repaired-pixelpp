"""Real-curve functional and attack regression tests; not a security proof."""
import unittest
from pixelpp_tools import load_pixelpp, clone_secret

p = load_pixelpp()


class PixelPPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        p.setup(10, 0.1)
        cls.keys = [p.keygen(10, 0.1) for _ in range(2)]
        cls.message = 'pixelpp-test-message'
        cls.sigs = {i: p.sign(sk, cls.message) for i, (sk, pk, pi) in enumerate(cls.keys)}
        cls.pks = {i: key[1] for i, key in enumerate(cls.keys)}
        cls.pis = {i: key[2] for i, key in enumerate(cls.keys)}
        cls.apk = p.keyagg(cls.pks, cls.pis)
        cls.agg = p.sigagg(cls.sigs)

    def test_honest_signatures_and_aggregate(self):
        for i, (_, pk, pi) in enumerate(self.keys):
            self.assertTrue(p.keyverify(pk, pi))
            self.assertTrue(p.verify(pk, self.sigs[i], self.message))
        self.assertTrue(p.verify(self.apk, self.agg, self.message))

    def test_wrong_message_and_modified_signature(self):
        self.assertFalse(p.verify(self.apk, self.agg, self.message + '-wrong'))
        bad = self.agg.copy()
        bad[0] = p.G1add(bad[0], p.g1gen)
        self.assertFalse(p.verify(self.apk, bad, self.message))

    def test_omega_binding_and_bounds(self):
        bad = self.agg.copy()
        bad[2] = (bad[2] + 1) % p.bf_pp.num_slices
        self.assertFalse(p.verify(self.apk, bad, self.message))
        for omega in (-1, p.bf_pp.num_slices, '0', None):
            with self.subTest(omega=omega):
                bad[2] = omega
                self.assertFalse(p.verify(self.apk, bad, self.message))

    def test_puncture_erases_exact_selected_positions(self):
        sk = clone_secret(self.keys[0][0])
        positions = set(p.bf_positions(self.message))
        p.punc(sk, self.message)
        self.assertIsNone(p.sign(sk, self.message))
        self.assertEqual({i for i, x in enumerate(sk['skb']) if x is None}, positions)
        p.punc(sk, self.message)
        self.assertIsNone(p.sign(sk, self.message))

    def test_synchronized_puncturing_preserves_aggregation(self):
        sks = [clone_secret(x[0]) for x in self.keys]
        for sk in sks:
            p.punc(sk, self.message)
        msg = next('fresh-' + str(i) for i in range(1000)
                   if 'fresh-' + str(i) not in sks[0]['bloomfilter'])
        sigs = {i: p.sign(sk, msg) for i, sk in enumerate(sks)}
        self.assertEqual(sigs[0][2], sigs[1][2])
        self.assertTrue(p.verify(self.apk, p.sigagg(sigs), msg))

    def test_aggregation_rejections(self):
        self.assertIsNone(p.sigagg({}))
        self.assertIsNone(p.sigagg({0: None}))
        bad = self.sigs[1].copy()
        bad[2] = (bad[2] + 1) % p.bf_pp.num_slices
        self.assertIsNone(p.sigagg({0: self.sigs[0], 1: bad}))
        self.assertIsNone(p.keyagg({}, {}))
        self.assertIsNone(p.keyagg(self.pks, {}))
        bad_pis = dict(self.pis)
        bad_pis[0] = p.G1add(bad_pis[0], p.g1gen)
        self.assertIsNone(p.keyagg(self.pks, bad_pis))

    def test_parameter_mismatch(self):
        self.assertIsNone(p.keygen(11, 0.1))

    def test_false_positive_returns_none(self):
        sk = clone_secret(self.keys[0][0])
        sk['bloomfilter'].bitarray.setall(True)
        self.assertIsNone(p.sign(sk, 'any-message'))

    def test_off_message_component_attack_is_rejected(self):
        sk, pk, _ = self.keys[0]
        sk = clone_secret(sk)
        p.punc(sk, self.message)
        index = next(i for i, x in enumerate(sk['skb']) if x is not None)
        component = sk['skb'][index]
        hm = p.H3(self.message)
        r = p.randint(1, p.q - 1)
        base = p.G1add(p.h0, p.G1add(p.G1mul(p.h1, p.H1(index)), p.G1mul(p.h2, hm)))
        sigma1 = p.G1add(component[2], p.G1add(p.G1mul(component[1], hm), p.G1mul(base, r)))
        sigma2 = p.G2add(component[0], p.G2mul(p.g2, r))
        # Control: the old unrestricted-position pairing equation accepts.
        self.assertTrue(p.GTtestpp([sigma1, p.h, base], [p.G2neg(p.g2), pk, sigma2]))
        for omega in range(p.bf_pp.num_slices):
            self.assertFalse(p.verify(pk, [sigma1, sigma2, omega], self.message))

    def test_none_and_wrong_length_signatures(self):
        for sig in (None, [], [1, 2], [1, 2, 3, 4]):
            self.assertFalse(p.verify(self.apk, sig, self.message))
        self.assertFalse(p.verify(None, self.agg, self.message))


if __name__ == '__main__':
    unittest.main(verbosity=2)
