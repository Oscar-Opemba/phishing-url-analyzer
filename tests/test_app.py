import unittest
from app import analyze

class TestPhishing(unittest.TestCase):
    def test_flags_ip_and_http(self):
        result = analyze({'url':'http://192.0.2.10/login'})
        self.assertGreaterEqual(result['score'], 30)
        self.assertGreaterEqual(len(result['signals']), 2)

if __name__ == '__main__': unittest.main()
