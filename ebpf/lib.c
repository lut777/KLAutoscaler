#include "vmlinux.h"
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "common.h"


SEC("tracepoint/syscalls/sys_enter_connect")
int sys_enter_connect(struct trace_event_raw_sys_enter *ctx) {
    struct sockaddr *addr = (struct sockaddr *)ctx->args[1];
    if (!addr) {
        bpf_printk("the address is Null");
    }
    __u16 sa_family;
    bpf_probe_read_user(&sa_family, sizeof(sa_family), &addr->sa_family); 
    switch (sa_family)
    {
    case AF_INET:;
        struct sockaddr_in address4;
        __u32 dstAddr4;
        __u16 portv4;       
        bpf_probe_read_user(&address4, sizeof(address4), addr);
        dstAddr4 = address4.sin_addr.s_addr;
        portv4 = bpf_htons(address4.sin_port);
        bpf_printk("connect to %x:%d", dstAddr4, portv4);
        break;
    case AF_INET6:;
        struct sockaddr_in6 addr6;
        __u8 dstAddr6[16];
        __u16 portv6;
        bpf_probe_read_user(&addr6, sizeof(addr6), addr);
        __builtin_memcpy(dstAddr6, &addr6.sin6_addr.in6_u.u6_addr8, 16);
        portv6 = bpf_ntohs(addr6.sin6_port);
        // TODO: add v6 support
        break;
    default:
        return 0;
    }

    return 0;
}

char __license[] SEC("license") = "GPL";