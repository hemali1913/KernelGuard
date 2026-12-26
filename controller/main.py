from controller.event_handler import EventHandler
from controller.process_manager import ProcessManager


class Controller:
    """
    Main KernelGuard controller.
    """

    def __init__(self, pid_filter=None):
        self.event_handler = EventHandler()
        self.process_manager = ProcessManager(pid_filter)

    def receive_event(self, event):
        """Receive and process runtime events."""

        result = self.event_handler.handle_event(event)

        if result["category"] == "process":
            if "pid" in event and "name" in event:
                registered = self.process_manager.register_process(
                    event["pid"],
                    event["name"]
                )

                result["registered"] = registered

        return result

    def start(self):
        print("================================")
        print("     KernelGuard Controller")
        print("================================")
        print("Controller started successfully.")


if __name__ == "__main__":
    controller = Controller()
    controller.start()