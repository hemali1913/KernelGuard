from pathlib import Path
import sys
from bcc import BPF

programs = [
    "process_monitor.c",
    "network_monitor.c",
    "file_monitor.c",
]

program_dir = Path("ebpf/programs")
loaded_programs = []

print("KernelGuard eBPF Verification")
print("-----------------------------")

for filename in programs:
    source = program_dir / filename

    if not source.is_file():
        print(f"[FAIL] {filename}: File not found")
        sys.exit(1)

    try:
        program = BPF(src_file=str(source))
        loaded_programs.append(program)
        print(f"[PASS] {filename}: Compiled and loaded")
    except Exception as error:
        print(f"[FAIL] {filename}: {error}")
        sys.exit(1)

print("-----------------------------")
print("All three eBPF programs compiled and loaded successfully.")
