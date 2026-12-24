import unittest
from controller.pid_filter import PIDFilter


class TestPIDFilter(unittest.TestCase):

    def setUp(self):
        self.pid_filter = PIDFilter()

    def test_valid_pid(self):
        self.assertTrue(self.pid_filter.is_valid_pid(1234))

    def test_invalid_pid(self):
        self.assertFalse(self.pid_filter.is_valid_pid(-1))
        self.assertFalse(self.pid_filter.is_valid_pid(0))
        self.assertFalse(self.pid_filter.is_valid_pid("1234"))

    def test_add_pid(self):
        self.pid_filter.add_pid(1234)
        self.assertIn(1234, self.pid_filter.allowed_pids)

    def test_remove_pid(self):
        self.pid_filter.add_pid(1234)
        self.pid_filter.remove_pid(1234)
        self.assertNotIn(1234, self.pid_filter.allowed_pids)

    def test_allowed_pid(self):
        self.pid_filter.add_pid(1234)
        self.assertTrue(self.pid_filter.should_process(1234))
        self.assertFalse(self.pid_filter.should_process(5678))

    def test_invalid_pid_rejected(self):
        self.assertFalse(self.pid_filter.should_process(-1))

    def test_invalid_pid_error(self):
        with self.assertRaises(ValueError):
            self.pid_filter.add_pid(-5)


if __name__ == "__main__":
    unittest.main()