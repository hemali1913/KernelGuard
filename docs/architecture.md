
# KernelGuard - System Architecture

## 1. Overview

KernelGuard is an eBPF-powered runtime security sandbox. It is designed to monitor selected system activities, including process execution, network connections and file writes.

The Python controller provides the application-side event handling layer. The BCC/eBPF integration supplies kernel-level events when that layer is connected.

## 2. Components

### Controller
File: `controller/main.py`

Initializes the event handler and provides the `receive_event()` interface for incoming events. It forwards incoming events to the EventHandler and returns the structured processing result.

### Event Handler
File: `controller/event_handler.py`

Validates incoming event dictionaries, normalizes event type names and classifies known event categories.

### Application Entry Point
File: `run.py`

Starts the KernelGuard controller.

### Controller Integration Tests
File: `tests/test_controller.py`

Tests the Controller interface and verifies that process, network, file and unknown events are correctly forwarded to the EventHandler. It also checks invalid event handling.

## 3. Event Processing Flow

BCC/eBPF Event Source
       |
       v
Controller.receive_event()
       |
       v
EventHandler.handle_event()
       |
       v
Input Validation
       |
       v
Event Classification
       |
       v
Structured Processing Result

## 4. Initial Event Contract

The current Python interface expects an event dictionary containing a non-empty string field named `event_type`.

Recognized event types include:
- `process_exec` and `process_execution`
- `network_connect` and `network_connection`
- `file_write` and `file_write_attempt`

Other non-empty event types are retained as `unclassified` rather than rejected. This keeps the interface extensible while the team finalizes the BCC event schema.

Invalid input types, missing event types and empty event types raise validation errors.

## 5. Testing

Unit tests are located in the `tests/` directory.

### Event Handler Tests
File: `tests/test_event_handler.py`

These tests cover recognized event categories, unknown event types and invalid input.

### Controller Integration Tests
File: `tests/test_controller.py`

These tests verify event processing through the Controller interface, including invalid event handling.

### Run All Tests

Run the following command from the repository root:

```bash
python -m unittest discover -s tests -v
```

### Current Test Results

- Controller integration tests: 5 passed
- Event handler tests: 8 passed
- Total tests: 13 passed
- Failed tests: 0

## 6. BCC Integration Status

The Python event handling interface is a foundation for BCC integration. The final event fields and payload format will be coordinated with the BCC integration member before kernel events are connected.

Live kernel-level monitoring has not yet been verified.

## 7. Current Development Status

- Controller foundation: Implemented
- Event validation and classification: Implemented
- Controller integration: Implemented
- Event handler unit tests: 8 passed
- Controller integration tests: 5 passed
- Full test suite: 13 passed
- Live BCC/eBPF integration: Pending

## 8. Verification Log - 20 December 2026

The Python controller test suite was executed on Windows 11.

Command:
python -m unittest discover -s tests -v

Results:
- Controller tests: 5 passed
- Event handler tests: 8 passed
- Total: 13 passed
- Failed: 0

The Python controller and event handling tests passed successfully.
Live BCC/eBPF kernel monitoring remains pending.
