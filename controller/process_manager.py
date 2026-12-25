from controller.pid_filter import PIDFilter


class ProcessManager:
    """
    Register and track processes in KernelGuard.
    """

    def __init__(self, pid_filter=None):
        self.pid_filter = (
            pid_filter if pid_filter is not None else PIDFilter()
        )
        self.processes = {}

    def register_process(self, pid, name):
        """Register a process if its PID is allowed."""

        if not self.pid_filter.is_valid_pid(pid):
            raise ValueError("PID must be a positive integer")

        if not isinstance(name, str) or not name.strip():
            raise ValueError("Process name must be a non-empty string")

        if not self.pid_filter.should_process(pid):
            return False

        self.processes[pid] = {
            "pid": pid,
            "name": name.strip()
        }

        return True

    def get_process(self, pid):
        """Return process information."""

        return self.processes.get(pid)

    def remove_process(self, pid):
        """Remove a registered process."""

        return self.processes.pop(pid, None) is not None

    def list_processes(self):
        """Return all registered processes."""

        return list(self.processes.values())