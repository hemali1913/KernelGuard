# KernelGuard Environment Notes

## 1. Development Environment

- Operating System: Windows 11
- Linux Environment: Ubuntu 26.04.1 LTS
- Linux Platform: WSL2
- Kernel Version: 6.18.58.1-microsoft-standard-WSL2
- Programming Languages: C and Python

## 2. eBPF and BCC Setup

KernelGuard uses eBPF programs written in C and the BCC Python framework to load and monitor kernel events.

Installed packages:
- python3-bpfcc
- bpfcc-tools

Installation command:
sudo apt install python3-bpfcc bpfcc-tools -y

## 3. BCC Verification

BCC was verified using:

/usr/bin/python3 -c "from bcc import BPF; print('BCC is installed successfully')"

Verified output:
BCC is installed successfully

## 4. Project Structure

KernelGuard/
- ebpf/
  - programs/
    - process_monitor.c
    - network_monitor.c
    - file_monitor.c
  - loader/
    - bcc_loader.py
- docs/
  - environment_notes.md

## 5. Compilation Verification

- Process monitoring C program compiled and loaded successfully.
- Network monitoring C program compiled and loaded successfully.
- File monitoring C program compiled and loaded successfully.
- Python BCC loader syntax check completed successfully.

Note: Compilation does not guarantee that all monitoring events are captured. Runtime testing is still required.

## 6. Environment Observations

- BCC was successfully installed and imported using /usr/bin/python3.
- The default Python interpreter may not detect the BCC module.
- Matching Linux kernel headers were not available through the configured Ubuntu package repository.
- WSL2 kernel compatibility and available kernel hooks must be checked before implementing advanced eBPF features.

## 7. Conclusion

The Ubuntu WSL2 environment was configured successfully. BCC installation, eBPF program compilation, and individual process, network and file monitoring runtime tests were verified. Integrated runtime verification passed. PID mapping investigation and mentor confirmation of the requested hooks remain pending.
## 8. Runtime Testing Results

- BCC monitoring loader was started successfully.
- Process monitoring captured execve events.
- Network monitoring captured connection events using sys_enter_connect.
- File monitoring captured write events using sys_enter_write.
- File descriptor and requested byte count were successfully captured.
- Integrated test captured 1 process event, 1 network event and 1 filtered python3 file-write event.
- PID mapping differences between WSL and kernel events require further investigation.
- Exact tcp_connect and vfs_write hook requirements remain pending mentor confirmation.
