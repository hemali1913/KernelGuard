
from controller.event_handler import EventHandler
from controller.event_schema import EventSchema
from controller.process_manager import ProcessManager
from controller.event_logger import EventLogger


class Controller:
    """Main KernelGuard controller."""

    def __init__(self, pid_filter=None):
        self.event_handler = EventHandler()
        self.process_manager = ProcessManager(pid_filter)
        self.event_logger = EventLogger()

    def receive_event(self, event):
        """Receive, normalize, process, and log runtime events."""

        normalized_event = EventSchema.normalize_event(event)

        result = self.event_handler.handle_event(normalized_event)

        if result["category"] == "process":
            if "pid" in normalized_event and "name" in normalized_event:
                registered = self.process_manager.register_process(
                    normalized_event["pid"],
                    normalized_event["name"]
                )
                result["registered"] = registered

        # Preserve original event metadata in the processing result.
        result["metadata"] = {
            key: value
            for key, value in normalized_event.items()
            if key not in ("event_type",)
        }

        self.event_logger.log_event(result)

        return result

    def start(self):
        print("================================")
        print("     KernelGuard Controller")
        print("================================")
        print("Controller started successfully.")


if __name__ == "__main__":
    controller = Controller()
    controller.start()
