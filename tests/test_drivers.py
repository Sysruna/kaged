import unittest
from kaged.drivers import list_driver_profiles

class DriversTests(unittest.TestCase):
    def test_all_drivers_default_deny_egress(self):
        profs = list_driver_profiles()
        self.assertEqual(len(profs), 4)
        self.assertTrue(all(p["defaultDenyEgress"] for p in profs))
        self.assertTrue(all(p["license"] == "Apache-2.0" for p in profs))
