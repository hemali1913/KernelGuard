
# KernelGuard

## Project Overview

KernelGuard is a Python-based runtime security monitoring project designed to process and classify system events received from a BCC (BPF Compiler Collection) integration layer.

The project aims to support monitoring of process execution, network connections, and file write activities.

## Week 1 - Development and Implementation

The following development tasks have been completed:

- Initial project structure setup.
- Python controller implementation.
- Event handler development.
- Event validation and classification.
- Controller and event handler integration.
- Unit testing of event processing.
- System architecture documentation.

## Project Structure

```text
KernelGuard/
├── controller/
│   ├── __init__.py
│   ├── main.py
│   └── event_handler.py
├── docs/
│   └── architecture.md
├── tests/
│   ├── test_controller.py
│   └── test_event_handler.py
├── run.py
├── README.md
└── .gitignore
```

## Technologies Used

- Python
- BCC (integration pending)
- Git
- GitHub
- Python unittest framework

## How to Run

Run the controller:

```bash
python run.py
```

Run the unit tests:

```bash
python -m unittest discover -s tests -v
```

## Testing Results

Week 1 unit testing was completed successfully.

- Total test cases: 13
- Passed: 13
- Failed: 0

The tests cover:

- Process execution events.
- Network connection events.
- File write events.
- Unknown event classification.
- Invalid event handling.
- Controller and event handler integration.

## Team Members

- Hemali Kachhad – Team Lead
- Babu Reddy
- Stuti
- Priyanka

## Current Project Status

**Week 1 – Core Python Development Completed**

- Initial project structure created.
- Controller foundation implemented.
- Event handler implemented.
- Event validation and classification completed.
- Controller integration tests completed.
- All 13 unit tests passed.
- Architecture documentation prepared.
- BCC integration and live kernel-level event monitoring remain pending.

## Next Development Phase

The next phase will focus on extending the project functionality, coordinating event formats, and progressing toward BCC integration and further testing.


## Week 2 – Development and Implementation

### Day 1: PID Filtering Module

- Created PIDFilter module.
- Implemented PID validation.
- Added PID registration and removal.
- Implemented allowed PID filtering.
- Created unit tests for PID filtering.

### Day 2: Process Manager Module

- Created ProcessManager module.
- Implemented process registration and tracking.
- Integrated PIDFilter with ProcessManager.
- Added process information retrieval.
- Implemented process removal functionality.
- Added process name and PID validation.
- Created unit tests for ProcessManager.

### Week 2 Testing Results

- Total test cases: 26
- Passed: 26
- Failed: 0
- Status: All tests passed successfully.

### Current Development Status

**Week 2 – Day 2 Completed**

- PID filtering module completed.
- Process management module completed.
- Unit testing completed successfully.
- Further controller integration and BCC integration are pending.

## Week 2 - Day 3: Process Manager Integration

### Completed Tasks

- Integrated Process Manager with the main Controller.
- Connected process execution events with process registration.
- Added PID validation and filtering support.
- Added process registration through Controller.
- Tested invalid PID handling.
- Tested filtered PID handling.
- Added Controller integration unit tests.

### Testing Results

- Total Tests: 29
- Passed: 29
- Failed: 0
- Status: All Tests Passed

### Day 3 Outcome

The KernelGuard Controller can now receive process execution
events and register valid processes using the Process Manager.
PID validation and filtering are also working successfully.


## Week 2 - Day 4: Runtime Event Logging

### Completed Tasks

- Created EventLogger module.
- Implemented runtime event logging.
- Added event history retrieval.
- Implemented event history clearing.
- Added event count functionality.
- Integrated EventLogger with Controller.
- Created EventLogger unit tests.

### Testing Results

- Total Tests: 34
- Passed: 34
- Failed: 0

## Week 2 - Day 5: Final Integration Testing

### Completed Tasks

- Integrated Controller with EventLogger.
- Tested process event logging.
- Tested network event logging.
- Tested file event logging.
- Tested multiple event logging.
- Tested invalid event handling.
- Created Controller logging integration tests.

### Final Week 2 Testing Results

- Total Tests: 39
- Passed: 39
- Failed: 0
- Status: All Tests Passed

### Week 2 Final Outcome

Week 2 development and integration testing completed successfully.

PID filtering, process management, controller integration,
and runtime event logging are implemented and tested.

All 39 unit and integration tests passed successfully.

### Next Development Phase

Week 3 will focus on advancing KernelGuard functionality,
improving runtime event processing, and preparing for
BCC integration.
