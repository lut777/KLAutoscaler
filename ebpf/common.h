#include <bpf/bpf_helpers.h>
// #include <linux/types.h>
// #include <linux/bpf.h>

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86dd
// #define IPPROTO_TCP 6
// #define IPPROTO_UDP 17
#define AF_INET	2
#define AF_INET6 10

struct target_key{
    __u32 ip4;
    __u16 port;
    __u16 nodeport;
};

struct result_t
{
    __u64 timestamp;
    struct target_key key;
};