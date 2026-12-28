#include <uapi/linux/ptrace.h>

struct network_event {
    u32 pid;
    s32 fd;
};

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_connect)
{
    struct network_event event = {};

    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.fd = args->fd;

    events.perf_submit(args, &event, sizeof(event));

    return 0;
}
