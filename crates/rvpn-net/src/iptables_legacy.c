#define _GNU_SOURCE
#include <net/if.h>
#include <arpa/inet.h>
#include <errno.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nf_nat.h>
#include <linux/netfilter/xt_TCPMSS.h>
#include <linux/netfilter/xt_state.h>
#include <linux/netfilter/xt_tcpudp.h>
#include <linux/netfilter/x_tables.h>
#include <libiptc/libiptc.h>
#include <libiptc/libip6tc.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#define ALIGN_XT(size) (((size) + __alignof__(struct _xt_align) - 1) & ~(__alignof__(struct _xt_align) - 1))
#define RVPN_RULE_ACCEPT 0
#define RVPN_RULE_ESTABLISHED 1
#define RVPN_RULE_TCPMSS 2
#define RVPN_RULE_MASQUERADE 3

typedef struct rule_args {
    int family;
    int kind;
    const char *in_iface;
    const char *out_iface;
    const char *source_cidr;
    uint16_t mss;
} rule_args;

static int set_iface(char *name, unsigned char *mask, const char *value) {
    size_t len;
    if (value == NULL) return 0;
    len = strlen(value);
    if (len == 0 || len >= IFNAMSIZ) return -EINVAL;
    memcpy(name, value, len);
    memset(mask, 0xff, len + 1);
    return 0;
}

static int add_match(unsigned char *buffer, size_t *offset, const char *name,
                     const void *info, size_t info_size) {
    size_t size = ALIGN_XT(sizeof(struct xt_entry_match) + info_size);
    struct xt_entry_match *match = (struct xt_entry_match *)(buffer + *offset);
    if (size > UINT16_MAX) return -E2BIG;
    match->u.user.match_size = (uint16_t)size;
    strncpy(match->u.user.name, name, sizeof(match->u.user.name) - 1);
    if (info_size != 0) memcpy(match->data, info, info_size);
    *offset += size;
    return 0;
}

static int add_target(unsigned char *buffer, size_t offset, const char *name,
                      const void *info, size_t info_size, int verdict,
                      uint16_t *target_offset, uint16_t *next_offset) {
    size_t size = ALIGN_XT(sizeof(struct xt_entry_target) + info_size);
    struct xt_entry_target *target = (struct xt_entry_target *)(buffer + offset);
    if (size > UINT16_MAX || offset > UINT16_MAX || offset + size > UINT16_MAX) return -E2BIG;
    target->u.user.target_size = (uint16_t)size;
    if (name != NULL) strncpy(target->u.user.name, name, sizeof(target->u.user.name) - 1);
    if (info_size != 0) memcpy(target->data, info, info_size);
    else if (name == NULL) ((struct xt_standard_target *)target)->verdict = verdict;
    *target_offset = (uint16_t)offset;
    *next_offset = (uint16_t)(offset + size);
    return 0;
}

static int build_v4(const rule_args *args, unsigned char **result, size_t *length) {
    size_t offset = sizeof(struct ipt_entry);
    size_t capacity = offset + 256;
    unsigned char *buffer = calloc(1, capacity);
    struct ipt_entry *entry;
    int error;
    if (!buffer) return -ENOMEM;
    entry = (struct ipt_entry *)buffer;
    error = set_iface(entry->ip.iniface, entry->ip.iniface_mask, args->in_iface);
    if (error == 0) error = set_iface(entry->ip.outiface, entry->ip.outiface_mask, args->out_iface);
    if (error != 0) { free(buffer); return error; }
    if (args->source_cidr != NULL) {
        char address_text[INET_ADDRSTRLEN];
        const char *slash = strchr(args->source_cidr, '/');
        unsigned prefix = 32;
        struct in_addr address;
        size_t address_len = slash ? (size_t)(slash - args->source_cidr) : strlen(args->source_cidr);
        if (address_len == 0 || address_len >= sizeof(address_text)) { free(buffer); return -EINVAL; }
        memcpy(address_text, args->source_cidr, address_len);
        address_text[address_len] = '\0';
        if (slash) {
            char *end = NULL;
            unsigned long parsed = strtoul(slash + 1, &end, 10);
            if (end == slash + 1 || *end != '\0' || parsed > 32) { free(buffer); return -EINVAL; }
            prefix = (unsigned)parsed;
        }
        if (inet_pton(AF_INET, address_text, &address) != 1) { free(buffer); return -EINVAL; }
        entry->ip.src.s_addr = address.s_addr;
        entry->ip.smsk.s_addr = prefix == 0 ? 0 : htonl(UINT32_MAX << (32 - prefix));
    }
    if (args->kind == RVPN_RULE_TCPMSS) {
        struct xt_tcp tcp = {0};
        entry->ip.proto = IPPROTO_TCP;
        tcp.flg_mask = 0x06; /* SYN | RST */
        tcp.flg_cmp = 0x02;  /* SYN */
        error = add_match(buffer, &offset, "tcp", &tcp, sizeof(tcp));
        if (error != 0) { free(buffer); return error; }
    } else if (args->kind == RVPN_RULE_ESTABLISHED) {
        struct xt_state_info state = {0};
        state.statemask = (1U << (IP_CT_ESTABLISHED + 1)) | (1U << (IP_CT_RELATED + 1));
        error = add_match(buffer, &offset, "state", &state, sizeof(state));
        if (error != 0) { free(buffer); return error; }
    }
    entry->target_offset = (uint16_t)offset;
    if (args->kind == RVPN_RULE_TCPMSS) {
        struct xt_tcpmss_info info = {.mss = args->mss};
        error = add_target(buffer, offset, "TCPMSS", &info, sizeof(info), 0,
                           &entry->target_offset, &entry->next_offset);
    } else if (args->kind == RVPN_RULE_MASQUERADE) {
        struct nf_nat_ipv4_multi_range_compat info = {.rangesize = 1};
        error = add_target(buffer, offset, "MASQUERADE", &info, sizeof(info), 0,
                           &entry->target_offset, &entry->next_offset);
    } else {
        int verdict = args->kind == RVPN_RULE_ACCEPT ? -NF_ACCEPT - 1 : -NF_ACCEPT - 1;
        error = add_target(buffer, offset, NULL, NULL, 0, verdict,
                           &entry->target_offset, &entry->next_offset);
    }
    if (error != 0) { free(buffer); return error; }
    *length = entry->next_offset;
    *result = buffer;
    return 0;
}

static int build_v6(const rule_args *args, unsigned char **result, size_t *length) {
    size_t offset = sizeof(struct ip6t_entry);
    size_t capacity = offset + 256;
    unsigned char *buffer = calloc(1, capacity);
    struct ip6t_entry *entry;
    int error;
    if (!buffer) return -ENOMEM;
    entry = (struct ip6t_entry *)buffer;
    error = set_iface(entry->ipv6.iniface, entry->ipv6.iniface_mask, args->in_iface);
    if (error == 0) error = set_iface(entry->ipv6.outiface, entry->ipv6.outiface_mask, args->out_iface);
    if (error != 0) { free(buffer); return error; }
    if (args->source_cidr != NULL) {
        char address_text[INET6_ADDRSTRLEN];
        const char *slash = strchr(args->source_cidr, '/');
        unsigned prefix = 128;
        struct in6_addr address;
        size_t address_len = slash ? (size_t)(slash - args->source_cidr) : strlen(args->source_cidr);
        if (address_len == 0 || address_len >= sizeof(address_text)) { free(buffer); return -EINVAL; }
        memcpy(address_text, args->source_cidr, address_len);
        address_text[address_len] = '\0';
        if (slash) {
            char *end = NULL;
            unsigned long parsed = strtoul(slash + 1, &end, 10);
            if (end == slash + 1 || *end != '\0' || parsed > 128) { free(buffer); return -EINVAL; }
            prefix = (unsigned)parsed;
        }
        if (inet_pton(AF_INET6, address_text, &address) != 1) { free(buffer); return -EINVAL; }
        entry->ipv6.src = address;
        for (unsigned i = 0; i < 16; i++) {
            unsigned remaining = prefix > i * 8 ? prefix - i * 8 : 0;
            entry->ipv6.smsk.s6_addr[i] = remaining >= 8 ? 0xff : remaining == 0 ? 0 : (unsigned char)(0xff << (8 - remaining));
        }
    }
    if (args->kind == RVPN_RULE_TCPMSS) {
        struct xt_tcp tcp = {0};
        entry->ipv6.proto = IPPROTO_TCP;
        entry->ipv6.flags |= IP6T_F_PROTO;
        tcp.flg_mask = 0x06;
        tcp.flg_cmp = 0x02;
        error = add_match(buffer, &offset, "tcp", &tcp, sizeof(tcp));
        if (error != 0) { free(buffer); return error; }
    } else if (args->kind == RVPN_RULE_ESTABLISHED) {
        struct xt_state_info state = {0};
        state.statemask = (1U << (IP_CT_ESTABLISHED + 1)) | (1U << (IP_CT_RELATED + 1));
        error = add_match(buffer, &offset, "state", &state, sizeof(state));
        if (error != 0) { free(buffer); return error; }
    }
    entry->target_offset = (uint16_t)offset;
    if (args->kind == RVPN_RULE_TCPMSS) {
        struct xt_tcpmss_info info = {.mss = args->mss};
        error = add_target(buffer, offset, "TCPMSS", &info, sizeof(info), 0,
                           &entry->target_offset, &entry->next_offset);
    } else if (args->kind == RVPN_RULE_MASQUERADE) {
        struct nf_nat_range info = {0};
        error = add_target(buffer, offset, "MASQUERADE", &info, sizeof(info), 0,
                           &entry->target_offset, &entry->next_offset);
    } else {
        error = add_target(buffer, offset, NULL, NULL, 0, -NF_ACCEPT - 1,
                           &entry->target_offset, &entry->next_offset);
    }
    if (error != 0) { free(buffer); return error; }
    *length = entry->next_offset;
    *result = buffer;
    return 0;
}

static int apply_v4(const rule_args *args, const char *table, const char *chain, int add) {
    unsigned char *bytes = NULL;
    size_t length = 0;
    unsigned char *mask = NULL;
    struct xtc_handle *handle;
    int exists, result = build_v4(args, &bytes, &length);
    if (result != 0) return result;
    mask = malloc(length);
    if (!mask) { free(bytes); return -ENOMEM; }
    memset(mask, 0xff, length);
    memset(mask + offsetof(struct ipt_entry, nfcache), 0,
           sizeof(((struct ipt_entry *)0)->nfcache));
    memset(mask + offsetof(struct ipt_entry, comefrom), 0,
           sizeof(((struct ipt_entry *)0)->comefrom));
    memset(mask + offsetof(struct ipt_entry, counters), 0,
           sizeof(((struct ipt_entry *)0)->counters));
    handle = iptc_init(table);
    if (!handle) { result = errno ? -errno : -EIO; goto done; }
    exists = iptc_check_entry(chain, (const struct ipt_entry *)bytes, mask, handle);
    if (add && exists) { result = 0; goto free_handle; }
    if (!add && !exists) { result = 0; goto free_handle; }
    result = add ? iptc_insert_entry(chain, (const struct ipt_entry *)bytes, 1, handle)
                 : iptc_delete_entry(chain, (const struct ipt_entry *)bytes, mask, handle);
    if (!result) { result = errno ? -errno : -EIO; goto free_handle; }
    result = iptc_commit(handle);
    if (!result) result = errno ? -errno : -EIO;
free_handle:
    iptc_free(handle);
done:
    free(mask);
    free(bytes);
    return result;
}

static int apply_v6(const rule_args *args, const char *table, const char *chain, int add) {
    unsigned char *bytes = NULL;
    size_t length = 0;
    unsigned char *mask = NULL;
    struct ip6tc_handle *handle;
    int exists, result = build_v6(args, &bytes, &length);
    if (result != 0) return result;
    mask = malloc(length);
    if (!mask) { free(bytes); return -ENOMEM; }
    memset(mask, 0xff, length);
    memset(mask + offsetof(struct ip6t_entry, nfcache), 0,
           sizeof(((struct ip6t_entry *)0)->nfcache));
    memset(mask + offsetof(struct ip6t_entry, comefrom), 0,
           sizeof(((struct ip6t_entry *)0)->comefrom));
    memset(mask + offsetof(struct ip6t_entry, counters), 0,
           sizeof(((struct ip6t_entry *)0)->counters));
    handle = ip6tc_init(table);
    if (!handle) { result = errno ? -errno : -EIO; goto done; }
    exists = ip6tc_check_entry(chain, (const struct ip6t_entry *)bytes, mask, handle);
    if (add && exists) { result = 0; goto free_handle; }
    if (!add && !exists) { result = 0; goto free_handle; }
    result = add ? ip6tc_insert_entry(chain, (const struct ip6t_entry *)bytes, 1, handle)
                 : ip6tc_delete_entry(chain, (const struct ip6t_entry *)bytes, mask, handle);
    if (!result) { result = errno ? -errno : -EIO; goto free_handle; }
    result = ip6tc_commit(handle);
    if (!result) result = errno ? -errno : -EIO;
free_handle:
    ip6tc_free(handle);
done:
    free(mask);
    free(bytes);
    return result;
}

int rvpn_iptables_rule(int family, int kind, const char *table, const char *chain,
                       const char *in_iface, const char *out_iface,
                       const char *source_cidr, uint16_t mss, int add) {
    rule_args args = { .family = family, .kind = kind, .in_iface = in_iface,
                       .out_iface = out_iface, .source_cidr = source_cidr, .mss = mss };
    if (family == AF_INET) return apply_v4(&args, table, chain, add);
    if (family == AF_INET6) return apply_v6(&args, table, chain, add);
    return -EAFNOSUPPORT;
}
