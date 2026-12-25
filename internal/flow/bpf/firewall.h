// SPDX-License-Identifier: MIT
struct firewall_rule {
    __u8 source[16], destination[16];
    __u16 source_port, destination_port;
    __u8 source_prefix, destination_prefix, family, protocol;
    __u8 direction, action, flags, padding;
    __u32 id;
};

const volatile __u32 firewall_enabled = 0;
const volatile __u32 audit_mode = 0;
const volatile __u32 enforcement_hooks = 3;
const volatile __u32 permit_all_icmp = 1;

struct firewall_table {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 257);
    __type(key, __u32);
    __type(value, struct firewall_rule);
};

struct firewall_table rule_template SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 1);
    __type(key, __u32);
    __array(values, struct firewall_table);
} rules SEC(".maps") = {
    .values = {
        [0] = &rule_template,
    },
};

struct state_value {
    struct bpf_spin_lock lock;
    __u32 stage;
    __u64 last;
    __u32 generation, reason;
};

// Not LRU: a full table must not evict established connections silently.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, struct state_value);
} connections SEC(".maps");

struct fragment_key {
    __u8 source[16], destination[16];
    __u32 id;
    __u8 protocol, family, direction, padding;
};

struct fragment_value {
    struct bpf_spin_lock lock;
    __u32 generation;
    __u64 first;
    __u16 source_port, destination_port;
    __u8 protocol, retiring, padding[2];
};

struct packet_fragment {
    struct fragment_key key;
    int later;
};

#define FRAGMENT_TIMEOUT 30000000000ULL

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct fragment_key);
    __type(value, struct fragment_value);
} fragments SEC(".maps");

struct drop_event {
    struct flow_key key;
    __u64 time;
    __u32 rule;
    __u32 octets;
    __u8 direction, reason, tcp_flags, state_reason;
    __u32 generation;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1048576);
} drops SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drop_losses SEC(".maps");

static __always_inline int deny_verdict(__u8 direction) {
    // Both hooks still evaluate policy; only selected hooks return TCX_DROP.
    return audit_mode || !(enforcement_hooks & direction) ? -1 : 2;
}

static __always_inline int deny_state(struct flow_key *key, __u8 direction,
                                __u32 rule, __u8 reason, __u32 octets, __u32 generation,
                                __u8 tcp_flags, __u8 state_reason) {
    struct drop_event *event = bpf_ringbuf_reserve(&drops, sizeof(*event), 0);
    if (event) {
        event->key = *key;
        event->time = bpf_ktime_get_ns();
        event->rule = rule;
        event->octets = octets;
        event->direction = direction;
        event->generation = generation;
        event->reason = reason;
        event->tcp_flags = tcp_flags;
        event->state_reason = state_reason;
        bpf_ringbuf_submit(event, 0);
    } else {
        __u32 index = 0;
        __u64 *count = bpf_map_lookup_elem(&drop_losses, &index);
        if (count)
            *count += 1;
    }
    return deny_verdict(direction);
}

static __always_inline int deny(struct flow_key *key, __u8 direction,
                                __u32 rule, __u8 reason, __u32 octets, __u32 generation,
                                __u8 tcp_flags) {
    return deny_state(key, direction, rule, reason, octets, generation, tcp_flags, 0);
}

static __noinline int address_matches(const __u8 *address, const __u8 *network,
                                           __u8 prefix) {
    // Two word masks avoid the verifier's branch expansion across 16 bytes.
    __u64 value[2], expected[2];
    __builtin_memcpy(value, address, sizeof(value));
    __builtin_memcpy(expected, network, sizeof(expected));
    if (prefix < 64) {
        __u64 mask = prefix ? __builtin_bswap64(~0ULL << (64 - prefix)) : 0;
        return ((value[0] ^ expected[0]) & mask) == 0;
    }
    if (value[0] != expected[0])
        return 0;
    prefix -= 64;
    __u64 mask = prefix < 64 ? (prefix ? __builtin_bswap64(~0ULL << (64 - prefix)) : 0) : ~0ULL;
    return ((value[1] ^ expected[1]) & mask) == 0;
}

// A global BPF function is verified independently instead of once per caller state.
__noinline int rule_matches(struct firewall_rule *r, struct flow_key *k,
                                        __u8 direction) {
    if (!r || !k)
        return 0;
    if ((r->direction && r->direction != direction) ||
        (r->family && r->family != k->family) ||
        ((r->flags & 4) && r->protocol != k->protocol))
        return 0;
    int addresses = address_matches(k->source, r->source, r->source_prefix) &&
                    address_matches(k->destination, r->destination, r->destination_prefix);
    if (!addresses && (r->flags & 8))
        addresses = address_matches(k->destination, r->source, r->source_prefix) &&
                    address_matches(k->source, r->destination, r->destination_prefix);
    if (!addresses)
        return 0;
    if ((r->flags & 1) && k->source_port != r->source_port)
        return 0;
    if (r->flags & 2) {
        if (r->flags & 16)
            return k->source_port == r->destination_port || k->destination_port == r->destination_port;
        if (k->destination_port != r->destination_port)
            return 0;
    }
    return 1;
}

static __always_inline void state_key(struct flow_key *out, struct flow_key *key,
                                      __u8 direction, int reverse) {
    *out = *key;
    out->tos = 0;
    out->padding = direction;
    if (reverse) {
        __builtin_memcpy(out->source, key->destination, 16);
        __builtin_memcpy(out->destination, key->source, 16);
        out->source_port = key->destination_port;
        out->destination_port = key->source_port;
        out->padding = direction == 1 ? 2 : 1;
    }
}

struct rule_context {
    struct flow_key key;
    void *table;
    __u32 matched;
    __u8 direction, action, flags;
};

static long find_rule(__u32 index, void *data) {
    struct rule_context *context = data;
    struct firewall_rule *r = bpf_map_lookup_elem(context->table, &index);
    if (!r || !r->id)
        return 1;
    if (rule_matches(r, &context->key, context->direction)) {
        context->matched = r->id;
        context->action = r->action;
        context->flags = r->flags;
        return 1;
    }
    return 0;
}

static __always_inline int state_permitted(struct rule_context *context) {
    context->direction = context->key.padding;
    bpf_loop(256, find_rule, context, 0);
    // Stateless permission must not grant implicit permission to replies.
    return context->matched && context->action && !(context->flags & 64);
}

enum state_reason {
    STATE_NONE,
    STATE_MISSING,
    STATE_EXPIRED,
    STATE_REVOKED,
    STATE_TRANSITION,
    STATE_INACTIVE,
    STATE_RETIRING,
    STATE_GENERATION,
};

struct state_context {
    __u64 now;
    __u32 generation;
    __u8 reason;
};

static __always_inline int established(struct flow_key *key, __u8 direction,
                                       __u8 flags, struct state_context *context,
                                       struct rule_context *authorization) {
    if (key->protocol != 6 && key->protocol != 17)
        return 0;
    authorization->matched = 0;
    authorization->action = authorization->flags = 0;
    state_key(&authorization->key, key, direction, 0);
    struct state_value *state = bpf_map_lookup_elem(&connections, &authorization->key);
    int reverse = 0;
    if (!state) {
        state_key(&authorization->key, key, direction, 1);
        state = bpf_map_lookup_elem(&connections, &authorization->key);
        reverse = 1;
    }
    if (!state) {
        context->reason = STATE_MISSING;
        return 0;
    }
    int permitted = 0;
    if (state->generation != context->generation)
        permitted = state_permitted(authorization);
    int allow = 0;
    bpf_spin_lock(&state->lock);
    __u64 timeout = key->protocol == 17 || state->stage == 4 ? 30000000000ULL : 300000000000ULL;
    if (state->generation > context->generation) {
        // An old in-flight packet must not invalidate state from a newer table.
        context->reason = STATE_GENERATION;
    } else if (state->stage == 5) {
        context->reason = STATE_RETIRING;
    } else if (!state->stage) {
        context->reason = state->reason ? state->reason : STATE_INACTIVE;
    } else if ((__s64)(context->now - state->last) > (__s64)timeout) {
        state->stage = 0;
        state->reason = STATE_EXPIRED;
        context->reason = STATE_EXPIRED;
    } else if (state->generation != context->generation && !permitted) {
        state->stage = 0;
        state->reason = STATE_REVOKED;
        state->generation = context->generation;
        context->reason = STATE_REVOKED;
    } else {
        state->generation = context->generation;
        if (key->protocol == 17) {
            allow = 1;
        } else if (state->stage >= 3 && (flags & 0x14) && !(flags & 2)) {
            allow = 1;
        } else if (reverse && state->stage <= 3 && (flags & 0x17) == 0x12) {
            // A retransmitted SYN/ACK must not downgrade an established handshake.
            if (state->stage < 3)
                state->stage = 2;
            allow = 1;
        } else if (!reverse && state->stage == 2 && (flags & 0x16) == 0x10) {
            state->stage = 3;
            allow = 1;
        } else if (!reverse && state->stage == 1 && (flags & 0x17) == 2) {
            allow = 1;
        } else if ((flags & 6) == 4) {
            allow = 1;
        }
        if (!allow)
            context->reason = STATE_TRANSITION;
    }
    if (allow) {
        if ((__s64)(context->now - state->last) > 0)
            state->last = context->now;
        if (flags & 1)
            state->stage = 4;
        if (flags & 4) {
            state->stage = 0;
            state->reason = STATE_INACTIVE;
        }
    }
    bpf_spin_unlock(&state->lock);
    return allow;
}

static __noinline int remember(struct flow_key *key, __u8 direction,
                                    __u8 flags, __u64 now, __u32 generation) {
    if (key->protocol != 17 && !(key->protocol == 6 && (flags & 0x17) == 2))
        return 0;
    struct flow_key lookup;
    state_key(&lookup, key, direction, 0);
    struct state_value value = {.stage = 1, .last = now, .generation = generation};
    long result = bpf_map_update_elem(&connections, &lookup, &value, BPF_NOEXIST);
    if (result == -17) {
        struct state_value *existing = bpf_map_lookup_elem(&connections, &lookup);
        if (!existing)
            return 1;
        int retiring = 0;
        bpf_spin_lock(&existing->lock);
        if (existing->stage == 5 || existing->generation > generation) {
            retiring = 1;
        } else {
            if (existing->generation != generation || !existing->stage || existing->stage >= 3)
                existing->stage = 1;
            existing->last = now;
            existing->generation = generation;
            existing->reason = 0;
        }
        bpf_spin_unlock(&existing->lock);
        return retiring;
    }
    return result != 0;
}

static __always_inline int authorize_fragment(struct flow_key *key, struct fragment_key *fragment,
                                              __u64 now, __u32 generation) {
    if (!fragment)
        return 0;
    struct fragment_value value = {
        .generation = generation, .first = now,
        .source_port = key->source_port, .destination_port = key->destination_port,
        .protocol = key->protocol,
    };
    long result = bpf_map_update_elem(&fragments, fragment, &value, BPF_NOEXIST);
    if (result == -17) {
        struct fragment_value *existing = bpf_map_lookup_elem(&fragments, fragment);
        if (existing) {
            bpf_spin_lock(&existing->lock);
            if (!existing->retiring && existing->generation <= generation) {
                existing->generation = generation;
                existing->first = now;
                existing->source_port = key->source_port;
                existing->destination_port = key->destination_port;
                existing->protocol = key->protocol;
                result = 0;
            }
            bpf_spin_unlock(&existing->lock);
        }
    }
    return result != 0;
}

static __noinline int firewall(struct flow_key *key, __u8 direction,
                                    __u8 flags, __u32 octets,
                                    struct packet_fragment *packet_fragment) {
    if (!firewall_enabled)
        return -1;
    struct fragment_key *fragment = packet_fragment ? &packet_fragment->key : 0;
    int later = packet_fragment ? packet_fragment->later : 0;
    int icmp = permit_all_icmp && ((key->family == 4 && key->protocol == 1) ||
                                 (key->family == 6 && key->protocol == 58));
    if (icmp && !fragment)
        return -1;
    __u64 now = bpf_ktime_get_ns();
    struct rule_context context = {.key = *key, .direction = direction};
    __u32 slot = 0;
    // Snapshot one immutable table for the entire packet, including callback iterations.
    context.table = bpf_map_lookup_elem(&rules, &slot);
    if (!context.table)
        return deny(key, direction, 0, 5, octets, 0, flags);
    __u32 metadata = 256;
    struct firewall_rule *version = bpf_map_lookup_elem(context.table, &metadata);
    if (!version)
        return deny(key, direction, 0, 5, octets, 0, flags);
    __u32 generation = version->id;
    if (fragment) {
        struct fragment_value *state = bpf_map_lookup_elem(&fragments, fragment);
        int allow = 0;
        if (state) {
            bpf_spin_lock(&state->lock);
            if (later) {
                if (!state->retiring && state->generation == generation &&
                    state->first && now - state->first <= FRAGMENT_TIMEOUT) {
                    key->source_port = state->source_port;
                    key->destination_port = state->destination_port;
                    key->protocol = state->protocol;
                    allow = 1;
                }
            } else if (state->generation <= generation) {
                // A new first fragment must not inherit an earlier datagram's allowance.
                state->first = 0;
            }
            bpf_spin_unlock(&state->lock);
        }
        if (later)
            return allow ? -1 : deny(key, direction, 0, 3, octets, generation, flags);
    }
    int scanned = version->flags & 64;
    if (scanned) {
        bpf_loop(256, find_rule, &context, 0);
        if (context.matched && context.action && (context.flags & 64)) {
            if (authorize_fragment(key, fragment, now, generation))
                return deny(key, direction, context.matched, 4, octets, generation, flags);
            return -1;
        }
    }
    struct state_context state = {.now = now, .generation = generation};
    // Reuse the rule context for initiating-tuple validation to bound BPF stack usage.
    if (icmp || established(key, direction, flags, &state, &context)) {
        if (authorize_fragment(key, fragment, now, generation))
            return deny(key, direction, 0, 4, octets, generation, flags);
        return -1;
    }
    context.key = *key;
    context.direction = direction;
    context.matched = 0;
    context.action = context.flags = 0;
    bpf_loop(256, find_rule, &context, 0);
    if (context.matched) {
        if (!context.action) {
            if (context.flags & 32)
                return deny_verdict(direction);
            return deny_state(key, direction, context.matched, 1, octets, generation, flags, state.reason);
        }
        if (remember(key, direction, flags, now, generation))
            return deny_state(key, direction, context.matched, 4, octets, generation, flags, state.reason);
        if (authorize_fragment(key, fragment, now, generation))
            return deny(key, direction, context.matched, 4, octets, generation, flags);
        return -1;
    }
    return deny_state(key, direction, 0, 0, octets, generation, flags, state.reason);
}

struct expiry_context {
    void *table;
    __u64 now;
    __u32 generation;
};

static long expire_connection(void *map, const void *key, void *value, void *context) {
    struct state_value *state = value;
    const struct flow_key *flow = key;
    struct expiry_context *expiry = context;
    int expired = 0;
    int permitted = 0;
    if (state->generation != expiry->generation) {
        struct rule_context authorization = {.key = *flow, .table = expiry->table};
        permitted = state_permitted(&authorization);
    }
    bpf_spin_lock(&state->lock);
    __u64 timeout = flow->protocol == 17 || state->stage == 4 ? 30000000000ULL : 300000000000ULL;
    if (state->generation > expiry->generation) {
        // Cleanup using an older snapshot must not remove newer state.
    } else if (!state->stage || state->stage == 5 ||
               (__s64)(expiry->now - state->last) > (__s64)timeout ||
               (state->generation != expiry->generation && !permitted)) {
        // Claim the entry before deletion; packet handlers cannot refresh it.
        state->stage = 5;
        expired = 1;
    } else {
        state->generation = expiry->generation;
    }
    bpf_spin_unlock(&state->lock);
    if (expired)
        bpf_map_delete_elem(map, key);
    return 0;
}

static long expire_fragment(void *map, const void *key, void *value, void *context) {
    struct fragment_value *state = value;
    struct expiry_context *expiry = context;
    int expired = 0;
    bpf_spin_lock(&state->lock);
    if (state->generation != expiry->generation || !state->first ||
        expiry->now - state->first > FRAGMENT_TIMEOUT) {
        state->retiring = 1;
        expired = 1;
    }
    bpf_spin_unlock(&state->lock);
    if (expired)
        bpf_map_delete_elem(map, key);
    return 0;
}

SEC("classifier")
int expire_states(struct __sk_buff *skb) {
    __u32 slot = 0, metadata = 256;
    void *table = bpf_map_lookup_elem(&rules, &slot);
    if (!table)
        return 0;
    struct firewall_rule *version = bpf_map_lookup_elem(table, &metadata);
    if (!version)
        return 0;
    struct expiry_context expiry = {.table = table, .now = bpf_ktime_get_ns(), .generation = version->id};
    bpf_for_each_map_elem(&connections, expire_connection, &expiry, 0);
    bpf_for_each_map_elem(&fragments, expire_fragment, &expiry, 0);
    return 0;
}
