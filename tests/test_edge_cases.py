import unittest
from app import analyze

class TestPhishingEdgeCases(unittest.TestCase):
    def test_rejects_credential_bearing_url(self):
        result = analyze({'url':'https://user:pass@example.com/login'})
        self.assertIn('error', result)
        self.assertNotIn('network_request_made', result)

if __name__ == '__main__': unittest.main()
