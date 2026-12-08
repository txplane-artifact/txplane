import unittest

from e07_coin_payload import PAYLOAD_CELLS, ROUTE_ORDERS, route_order, verify_route_orders


def campaign_index(fixed_order=False):
    rows = []
    for block in range(10):
        cells = PAYLOAD_CELLS[block:] + PAYLOAD_CELLS[:block]
        for position, (op, n, length) in enumerate(cells):
            # Reproduce the real rejected bug as a negative control.
            order = (ROUTE_ORDERS[(block + position) % 6] if fixed_order
                     else route_order(block, op, n, length))
            rows.extend(dict(block=block, route=r, operation=op, count=n, payload_bytes=length)
                        for r in order)
    return rows


class PayloadSamplingTests(unittest.TestCase):
    def test_each_cell_visits_all_six_route_orders(self):
        for cell in PAYLOAD_CELLS:
            self.assertEqual({route_order(b, *cell) for b in range(6)}, set(ROUTE_ORDERS))

    def test_correct_campaign_order_passes(self):
        verify_route_orders(campaign_index(), 10)

    def test_cancelled_rotations_are_rejected(self):
        with self.assertRaises(ValueError):
            verify_route_orders(campaign_index(fixed_order=True), 10)

    def test_missing_or_duplicate_sequence_is_rejected(self):
        for index in (campaign_index()[:-1], campaign_index() + campaign_index()[:1]):
            with self.assertRaises(ValueError):
                verify_route_orders(index, 10)


if __name__ == '__main__':
    unittest.main()
