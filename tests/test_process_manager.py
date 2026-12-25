import unittest

from controller.process_manager import ProcessManager
from controller.pid_filter import PIDFilter


class TestProcessManager(unittest.TestCase):

    def setUp(self):
        self.manager = ProcessManager()

    def test_register_process(self):
        result = self.manager.register_process(101, "python")

        self.assertTrue(result)
        self.assertEqual(
            self.manager.get_process(101),
            {"pid": 101, "name": "python"}
        )

    def test_invalid_pid(self):
        with self.assertRaises(ValueError):
            self.manager.register_process(-1, "python")

    def test_invalid_process_name(self):
        with self.assertRaises(ValueError):
            self.manager.register_process(101, "")

    def test_remove_process(self):
        self.manager.register_process(101, "python")

        self.assertTrue(self.manager.remove_process(101))
        self.assertIsNone(self.manager.get_process(101))

    def test_list_processes(self):
        self.manager.register_process(101, "python")
        self.manager.register_process(102, "chrome")

        self.assertEqual(
            len(self.manager.list_processes()), 2
        )

    def test_pid_filter(self):
        manager = ProcessManager(PIDFilter([101]))

        self.assertTrue(
            manager.register_process(101, "python")
        )
        self.assertFalse(
            manager.register_process(102, "chrome")
        )

        self.assertIsNone(manager.get_process(102))


if __name__ == "__main__":
    unittest.main()