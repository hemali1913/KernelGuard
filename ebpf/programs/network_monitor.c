#include <uapi/linux/ptrace.h>

struct network_event {
    u32 pid;
    u32 packet_length;
};

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(net, net_dev_queue)
{
    struct network_event event = {};

    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.packet_length = args->len;

    events.perf_submit(args, &event, sizeof(event));

    return 0;
}
