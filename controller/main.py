
from controller.event_handler import EventHandler


class Controller:
    """
    Main KernelGuard controller.
    """

    def __init__(self):
        self.event_handler = EventHandler()

    def receive_event(self, event):
        return self.event_handler.handle_event(event)

    def start(self):
        print("================================")
        print("     KernelGuard Controller")
        print("================================")
        print("Controller started successfully.")


if __name__ == "__main__":
    controller = Controller()
    controller.start()
