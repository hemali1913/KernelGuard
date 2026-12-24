class PIDFilter:
    """
    Validate and filter process IDs in runtime events.
    """

    def __init__(self, allowed_pids=None):
        self.allowed_pids = set()

        if allowed_pids is not None:
            for pid in allowed_pids:
                self.add_pid(pid)

    def is_valid_pid(self, pid):
        return (
            isinstance(pid, int)
            and not isinstance(pid, bool)
            and pid > 0
        )

    def add_pid(self, pid):
        if not self.is_valid_pid(pid):
            raise ValueError("PID must be a positive integer")

        self.allowed_pids.add(pid)

    def remove_pid(self, pid):
        if not self.is_valid_pid(pid):
            raise ValueError("PID must be a positive integer")

        self.allowed_pids.discard(pid)

    def should_process(self, pid):
        if not self.is_valid_pid(pid):
            return False

        if not self.allowed_pids:
            return True

        return pid in self.allowed_pids