from pathlib import Path
import sys
from bcc import BPF

program_dir = Path("ebpf/programs")

programs = [
    "process_monitor.c",
    "network_monitor.c",
    "file_monitor.c",
]

loaded_programs = []

print("KernelGuard eBPF Verification")
print("-----------------------------")

# Check Python loader syntax
loader_path = Path("ebpf/loader/bcc_loader.py")

try:
    loader_source = loader_path.read_text()
    compile(loader_source, str(loader_path), "exec")
    print("[PASS] Python BCC loader syntax verified")
except Exception as error:
    print(f"[FAIL] Python BCC loader: {error}")
    sys.exit(1)

# Compile and load eBPF programs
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
print("All verification checks passed.")
