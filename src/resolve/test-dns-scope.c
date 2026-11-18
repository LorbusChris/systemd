/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <sys/socket.h>
#include <sys/uio.h>

#include "sd-event.h"

#include "bitmap.h"
#include "dns-answer.h"
#include "dns-packet.h"
#include "dns-question.h"
#include "dns-rr.h"
#include "fd-util.h"
#include "hashmap.h"
#include "in-addr-util.h"
#include "resolved-dns-cache.h"
#include "resolved-dns-scope.h"
#include "resolved-dns-transaction.h"
#include "resolved-dns-zone.h"
#include "resolved-link.h"
#include "resolved-llmnr.h"
#include "resolved-manager.h"
#include "resolved-mdns.h"
#include "tests.h"

typedef struct ScopeEnv {
        Manager manager;
        DnsScope scope;
        Link link;
        int sockets[2];
} ScopeEnv;

/* Wrap the libc boundary: LTO can resolve calls to the internal manager_send() before linker wrapping. */
/* NOLINTNEXTLINE(misc-use-internal-linkage) */
_public_ ssize_t __wrap_sendmsg(int fd, const struct msghdr *message, int flags);
/* glibc redirects sendmsg() to __sendmsg64() on 32-bit systems with 64-bit time_t. */
/* NOLINTNEXTLINE(misc-use-internal-linkage) */
_public_ ssize_t __wrap___sendmsg64(int fd, const struct msghdr *message, int flags);

/* The port of the protocol under test, set by scope_env_setup(). */
static uint16_t expected_port;

ssize_t __wrap_sendmsg(int fd, const struct msghdr *message, int flags) {
        const struct sockaddr_in *destination;

        assert(message);

        destination = message->msg_name;

        ASSERT_NOT_NULL(destination);
        ASSERT_EQ(destination->sin_family, AF_INET);
        ASSERT_EQ(be16toh(destination->sin_port), expected_port);
        ASSERT_EQ(message->msg_iovlen, (typeof(message->msg_iovlen)) 1);

        /* Preserve the datagram bytes, but deliver them only to the local socketpair. */
        return send(fd, message->msg_iov[0].iov_base, message->msg_iov[0].iov_len, flags);
}

ssize_t __wrap___sendmsg64(int fd, const struct msghdr *message, int flags) {
        return __wrap_sendmsg(fd, message, flags);
}

static void scope_env_setup(ScopeEnv *env, DnsProtocol protocol) {
        assert(env);

        expected_port = protocol == DNS_PROTOCOL_LLMNR ? LLMNR_PORT : MDNS_PORT;

        *env = (ScopeEnv) {
                .manager.enable_cache = DNS_CACHE_MODE_YES,
                .sockets = EBADF_PAIR,
        };

        ASSERT_OK_ERRNO(socketpair(AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0, env->sockets));
        env->manager.llmnr_ipv4_udp_fd = env->sockets[0];
        env->manager.mdns_ipv4_fd = env->sockets[0];
        ASSERT_OK(sd_event_new(&env->manager.event));
        env->link = (Link) { .manager = &env->manager, .ifindex = 1 };

        /* Not created via dns_scope_new(), as multicast scopes require a link and would join the multicast
         * groups on real sockets. Only what dns_scope_check_conflicts() needs is set up here. */
        env->scope = (DnsScope) {
                .manager = &env->manager,
                .link = &env->link,
                .protocol = protocol,
                .family = AF_INET,
                .cache.cache_max = DEFAULT_CACHE_MAX,
        };
}

static void scope_env_teardown(ScopeEnv *env) {
        assert(env);

        ordered_hashmap_free(env->scope.conflict_queue);
        sd_event_source_disable_unref(env->scope.conflict_event_source);
        dns_cache_flush(&env->scope.cache);
        dns_zone_flush(&env->scope.zone);
        dns_answer_unref(env->scope.mdns_pending_refresh);
        sd_event_source_disable_unref(env->scope.mdns_refresh_event_source);
        while (env->scope.transactions)
                dns_transaction_free(env->scope.transactions);
        hashmap_free(env->scope.transactions_by_key);
        hashmap_free(env->manager.dns_transactions);
        safe_close_pair(env->sockets);
        sd_event_unref(env->manager.event);
}

static void assert_no_packet(ScopeEnv *env) {
        uint8_t byte;

        assert(env);

        ASSERT_ERROR_ERRNO(recv(env->sockets[1], &byte, sizeof(byte), MSG_DONTWAIT), EAGAIN);
}

static DnsResourceRecord* a_rr(const char *name, uint32_t addr) {
        DnsResourceRecord *rr;

        rr = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_A, name);
        ASSERT_NOT_NULL(rr);
        rr->ttl = 120;
        rr->a.in_addr.s_addr = htobe32(addr);

        return rr;
}

static DnsResourceRecord* ptr_rr(const char *name, const char *target) {
        DnsResourceRecord *rr;

        rr = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_PTR, name);
        ASSERT_NOT_NULL(rr);
        rr->ttl = 120;
        ASSERT_NOT_NULL(rr->ptr.name = strdup(target));

        return rr;
}

/* Put 'rr' into the scope's zone, in the given state. */
static void zone_put_in_state(ScopeEnv *env, DnsResourceRecord *rr, DnsZoneItemState state) {
        DnsZoneItem *i;

        ASSERT_OK(dns_zone_put(&env->scope.zone, &env->scope, rr, /* probe= */ false));
        ASSERT_NOT_NULL(i = dns_zone_get(&env->scope.zone, rr));
        i->state = state;
}

/* Receive the next datagram the scope sent, as an extracted mDNS packet. */
static DnsPacket* recv_mdns_packet(ScopeEnv *env) {
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        ASSERT_OK(dns_packet_new(&p, DNS_PROTOCOL_MDNS, DNS_PACKET_SIZE_MAX, DNS_PACKET_SIZE_MAX));
        ssize_t n = ASSERT_OK_ERRNO(recv(env->sockets[1], DNS_PACKET_DATA(p), p->allocated, MSG_DONTWAIT));
        ASSERT_GE(n, (ssize_t) DNS_PACKET_HEADER_SIZE);
        p->size = (size_t) n;
        ASSERT_OK(dns_packet_extract(p));

        return TAKE_PTR(p);
}

static void cache_put_from(DnsScope *scope, DnsResourceRecord *rr, const union in_addr_union *owner) {
        _cleanup_(dns_answer_unrefp) DnsAnswer *answer = NULL;

        answer = dns_answer_new(1);
        ASSERT_NOT_NULL(answer);
        ASSERT_OK(dns_answer_add(answer, rr, /* ifindex= */ 0, DNS_ANSWER_CACHEABLE, /* rrsig= */ NULL));

        ASSERT_OK(dns_cache_put(&scope->cache, DNS_CACHE_MODE_YES, scope->protocol, rr->key,
                                DNS_RCODE_SUCCESS, answer, /* full_packet= */ NULL, /* query_flags= */ 0,
                                DNSSEC_UNSIGNED, /* nsec_ttl= */ UINT32_MAX, AF_INET, owner,
                                /* stale_retention_usec= */ 0));
}

/* Builds a reply carrying the specified record, as received from the specified sender. */
static DnsPacket* make_reply(DnsProtocol protocol, DnsResourceRecord *rr, const union in_addr_union *sender) {
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        assert(sender);

        ASSERT_OK(dns_packet_new(&p, protocol, /* min_alloc_dsize= */ 0, DNS_PACKET_SIZE_MAX));

        /* mDNS replies are authoritative, LLMNR replies must not carry the "C" bit (which is the AA bit) */
        DNS_PACKET_HEADER(p)->flags = htobe16(DNS_PACKET_MAKE_FLAGS(
                                                              1 /* qr */,
                                                              0 /* opcode */,
                                                              protocol == DNS_PROTOCOL_MDNS /* aa */,
                                                              0 /* tc */,
                                                              0 /* rd */,
                                                              0 /* ra */,
                                                              0 /* ad */,
                                                              0 /* cd */,
                                                              DNS_RCODE_SUCCESS));
        ASSERT_OK(dns_packet_append_rr(p, rr, /* flags= */ 0, /* start= */ NULL, /* rdata_start= */ NULL));
        DNS_PACKET_HEADER(p)->ancount = htobe16(1);

        p->family = AF_INET;
        p->sender = *sender;
        if (protocol == DNS_PROTOCOL_MDNS)
                p->destination.in = MDNS_MULTICAST_IPV4_ADDRESS;

        return TAKE_PTR(p);
}

/* ================================================================
 * dns_scope_check_conflicts()
 * ================================================================ */

/* Two responders answer for the same name with different data: the first answer is cached, the second
 * one is checked for conflicts against it. */
static void check_conflicts_between_two_responders(ScopeEnv *env) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *cached = NULL, *received = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        union in_addr_union first = { .in.s_addr = htobe32(0xc0000201) },  /* 192.0.2.1 */
                            second = { .in.s_addr = htobe32(0xc0000202) }; /* 192.0.2.2 */

        assert(env);

        cached = a_rr("host.local", 0xc0000264);   /* 192.0.2.100 */
        received = a_rr("host.local", 0xc0000265); /* 192.0.2.101 */

        cache_put_from(&env->scope, cached, &first);
        ASSERT_EQ(dns_cache_size(&env->scope.cache), 1u);
        ASSERT_OK_POSITIVE(dns_cache_check_conflicts(&env->scope.cache, received, AF_INET, &second));

        p = make_reply(env->scope.protocol, received, &second);
        dns_scope_check_conflicts(&env->scope, p);
}

TEST(dns_scope_check_conflicts_llmnr_sends_advisory) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *expected = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *sent = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_LLMNR);
        check_conflicts_between_two_responders(&env);

        /* LLMNR announces the conflict with a query that has the "C" bit set */
        ASSERT_EQ(ordered_hashmap_size(env.scope.conflict_queue), 1u);
        ASSERT_NOT_NULL(env.scope.conflict_event_source);

        ASSERT_OK(sd_event_source_set_time(env.scope.conflict_event_source, /* usec= */ 0));
        ASSERT_OK_POSITIVE(sd_event_run(env.manager.event, /* timeout= */ 0));
        ASSERT_OK(dns_packet_new(&sent, DNS_PROTOCOL_LLMNR, DNS_PACKET_SIZE_MAX, DNS_PACKET_SIZE_MAX));
        ssize_t n = ASSERT_OK_ERRNO(recv(env.sockets[1], DNS_PACKET_DATA(sent), sent->allocated, MSG_DONTWAIT));
        ASSERT_GE(n, (ssize_t) DNS_PACKET_HEADER_SIZE);
        sent->size = (size_t) n;
        assert_no_packet(&env);
        ASSERT_EQ(DNS_PACKET_QR(sent), 0);
        ASSERT_EQ(DNS_PACKET_LLMNR_C(sent), 1);
        ASSERT_EQ(DNS_PACKET_QDCOUNT(sent), 1);
        ASSERT_EQ(DNS_PACKET_ANCOUNT(sent), 0);
        ASSERT_EQ(DNS_PACKET_NSCOUNT(sent), 0);
        ASSERT_EQ(DNS_PACKET_ARCOUNT(sent), 1);
        ASSERT_OK(dns_packet_extract(sent));
        expected = a_rr("host.local", 0xc0000265);
        ASSERT_EQ(dns_question_size(sent->question), 1u);
        ASSERT_OK_POSITIVE(dns_question_contains_key(sent->question, expected->key));
        ASSERT_EQ(dns_answer_size(sent->answer), 1u);
        ASSERT_TRUE(dns_answer_contains(sent->answer, expected));
        ASSERT_TRUE(ordered_hashmap_isempty(env.scope.conflict_queue));
        ASSERT_NULL(env.scope.conflict_event_source);
}

TEST(dns_scope_check_conflicts_mdns_no_advisory) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        check_conflicts_between_two_responders(&env);

        /* mDNS has no such advisory, differing answers from several responders are not our business */
        ASSERT_TRUE(ordered_hashmap_isempty(env.scope.conflict_queue));
        ASSERT_NULL(env.scope.conflict_event_source);
        ASSERT_OK(sd_event_run(env.manager.event, /* timeout= */ 0));
        assert_no_packet(&env);
}

TEST(dns_scope_check_conflicts_mdns_nsec_no_advisory) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *cached = NULL, *received = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        union in_addr_union first = { .in.s_addr = htobe32(0xc0000201) },
                            second = { .in.s_addr = htobe32(0xc0000202) };

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        cached = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_NSEC, "host.local");
        ASSERT_NOT_NULL(cached);
        cached->ttl = 120;
        cached->nsec.next_domain_name = strdup("host.local");
        ASSERT_NOT_NULL(cached->nsec.next_domain_name);
        cached->nsec.types = bitmap_new();
        ASSERT_NOT_NULL(cached->nsec.types);
        ASSERT_OK(bitmap_set(cached->nsec.types, DNS_TYPE_AAAA));

        received = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_NSEC, "host.local");
        ASSERT_NOT_NULL(received);
        received->ttl = 120;
        received->nsec.next_domain_name = strdup("host.local");
        ASSERT_NOT_NULL(received->nsec.next_domain_name);
        received->nsec.types = bitmap_new();
        ASSERT_NOT_NULL(received->nsec.types);
        ASSERT_OK(bitmap_set(received->nsec.types, DNS_TYPE_AAAA));
        ASSERT_OK(bitmap_set(received->nsec.types, DNS_TYPE_A));

        cache_put_from(&env.scope, cached, &first);
        ASSERT_OK_POSITIVE(dns_cache_check_conflicts(&env.scope.cache, received, AF_INET, &second));
        p = make_reply(DNS_PROTOCOL_MDNS, received, &second);
        dns_scope_check_conflicts(&env.scope, p);
        ASSERT_TRUE(ordered_hashmap_isempty(env.scope.conflict_queue));
        ASSERT_NULL(env.scope.conflict_event_source);
        ASSERT_OK(sd_event_run(env.manager.event, /* timeout= */ 0));
        assert_no_packet(&env);
}

TEST(dns_scope_check_conflicts_mdns_own_record) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_key_unrefp) DnsResourceKey *key = NULL;
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *own = NULL, *received = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        union in_addr_union sender = { .in.s_addr = htobe32(0xc0000202) };
        DnsTransaction *t;
        DnsZoneItem *item;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        own = a_rr("host.local", 0xc0000264);
        received = a_rr("host.local", 0xc0000265);
        ASSERT_OK(dns_zone_put(&env.scope.zone, &env.scope, own, /* probe= */ false));
        item = dns_zone_get(&env.scope.zone, own);
        ASSERT_NOT_NULL(item);
        ASSERT_EQ((int) item->state, DNS_ZONE_ITEM_ESTABLISHED);

        /* Reuse a pending probe so verification does not need real sockets or multicast membership. */
        key = dns_resource_key_new(DNS_CLASS_IN, DNS_TYPE_ANY, "host.local");
        ASSERT_NOT_NULL(key);
        ASSERT_OK(dns_transaction_new(&t, &env.scope, key, /* bypass= */ NULL,
                                      SD_RESOLVED_NO_CACHE|SD_RESOLVED_NO_ZONE));
        t->state = DNS_TRANSACTION_PENDING;

        p = make_reply(DNS_PROTOCOL_MDNS, own, &sender);
        dns_scope_check_conflicts(&env.scope, p);
        ASSERT_EQ((int) item->state, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_NULL(item->probe_transaction);

        p = dns_packet_unref(p);
        p = make_reply(DNS_PROTOCOL_MDNS, received, &sender);
        dns_scope_check_conflicts(&env.scope, p);
        ASSERT_EQ((int) item->state, DNS_ZONE_ITEM_VERIFYING);
        ASSERT_PTR_EQ(item->probe_transaction, t);
        ASSERT_TRUE(t->probing);
        ASSERT_TRUE(ordered_hashmap_isempty(env.scope.conflict_queue));
        ASSERT_NULL(env.scope.conflict_event_source);
}

/* Another responder, 192.0.2.2, multicasts a copy of 'rr' with the given TTL, which 'scope' receives. */
static void receive_copy_on(DnsScope *scope, DnsResourceRecord *rr, uint32_t ttl) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *copy = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        union in_addr_union sender = { .in.s_addr = htobe32(0xc0000202) };

        ASSERT_NOT_NULL(copy = dns_resource_record_copy(rr));
        copy->ttl = ttl;
        p = make_reply(DNS_PROTOCOL_MDNS, copy, &sender);
        dns_scope_check_conflicts(scope, p);
}

static void receive_copy(ScopeEnv *env, DnsResourceRecord *rr, uint32_t ttl) {
        receive_copy_on(&env->scope, rr, ttl);
}

/* Another responder, 192.0.2.2, multicasts one response with all of 'rrs', each with its TTL from 'ttls',
 * and with the cache-flush bit iff 'unique', e.g. the goodbye packet of a host that leaves. */
static void receive_response(
                ScopeEnv *env,
                DnsResourceRecord *const *rrs,
                const uint32_t *ttls,
                const bool *unique,
                size_t n) {

        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        ASSERT_OK(dns_packet_new(&p, DNS_PROTOCOL_MDNS, /* min_alloc_dsize= */ 0, DNS_PACKET_SIZE_MAX));
        DNS_PACKET_HEADER(p)->flags = htobe16(DNS_PACKET_MAKE_FLAGS(
                                                              1 /* qr */,
                                                              0 /* opcode */,
                                                              1 /* aa */,
                                                              0 /* tc */,
                                                              0 /* rd */,
                                                              0 /* ra */,
                                                              0 /* ad */,
                                                              0 /* cd */,
                                                              DNS_RCODE_SUCCESS));

        for (size_t k = 0; k < n; k++) {
                _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *copy = NULL;

                ASSERT_NOT_NULL(copy = dns_resource_record_copy(rrs[k]));
                copy->ttl = ttls[k];
                ASSERT_OK(dns_packet_append_rr(p, copy, unique[k] ? DNS_ANSWER_CACHE_FLUSH : 0,
                                               /* start= */ NULL, /* rdata_start= */ NULL));
        }
        DNS_PACKET_HEADER(p)->ancount = htobe16((uint16_t) n);

        p->family = AF_INET;
        p->sender.in.s_addr = htobe32(0xc0000202);
        p->destination.in = MDNS_MULTICAST_IPV4_ADDRESS;

        dns_scope_check_conflicts(&env->scope, p);
}

/* Another responder sends a copy of 'rr' with the given TTL, from 'sender' to 'destination'. */
static void receive_copy_from_to(
                ScopeEnv *env,
                DnsResourceRecord *rr,
                uint32_t ttl,
                int family,
                const char *sender,
                const char *destination) {

        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *copy = NULL;
        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;
        union in_addr_union s, d;

        ASSERT_OK(in_addr_from_string(family, sender, &s));
        ASSERT_OK(in_addr_from_string(family, destination, &d));
        ASSERT_NOT_NULL(copy = dns_resource_record_copy(rr));
        copy->ttl = ttl;
        p = make_reply(env->scope.protocol, copy, &s);
        p->family = family;
        p->destination = d;
        dns_scope_check_conflicts(&env->scope, p);
}

/* Check whether the scope's refresh timer is armed. */
static bool refresh_armed(ScopeEnv *env) {
        sd_event_source *s = env->scope.mdns_refresh_event_source;

        return ASSERT_OK(sd_event_source_get_enabled(s, /* ret= */ NULL)) > 0;
}

/* Run the event loop until the refresh timer, which must be armed, has fired. */
static void run_until_refresh(ScopeEnv *env) {
        ASSERT_TRUE(refresh_armed(env));

        for (unsigned n = 0; refresh_armed(env); n++) {
                ASSERT_LT(n, 50u);
                ASSERT_OK(sd_event_run(env->manager.event, 100 * USEC_PER_MSEC));
        }
}

/* Run the event loop until the scope has sent a datagram. */
static void run_until_packet(ScopeEnv *env) {
        for (unsigned n = 0;; n++) {
                uint8_t byte;

                if (recv(env->sockets[1], &byte, sizeof(byte), MSG_PEEK|MSG_DONTWAIT) >= 0)
                        return;
                ASSERT_EQ(errno, EAGAIN);

                ASSERT_LT(n, 50u);
                ASSERT_OK(sd_event_run(env->manager.event, 100 * USEC_PER_MSEC));
        }
}

/* The time the refresh timer, which must be armed, is armed for. */
static usec_t refresh_time(ScopeEnv *env) {
        usec_t t;

        ASSERT_TRUE(refresh_armed(env));
        ASSERT_OK(sd_event_source_get_time(env->scope.mdns_refresh_event_source, &t));
        return t;
}

/* The next datagram must announce exactly 'rrs', each with our TTL, and with the cache-flush bit iff
 * 'unique'. */
static void assert_refresh_sent_n(
                ScopeEnv *env,
                DnsResourceRecord *const *rrs,
                const bool *unique,
                size_t n) {

        _cleanup_(dns_packet_unrefp) DnsPacket *p = NULL;

        p = recv_mdns_packet(env);
        ASSERT_EQ(DNS_PACKET_QR(p), 1);
        ASSERT_EQ(dns_answer_size(p->answer), n);
        for (size_t k = 0; k < n; k++) {
                DnsAnswerItem *item, *found = NULL;

                DNS_ANSWER_FOREACH_ITEM(item, p->answer)
                        if (dns_resource_record_equal(item->rr, rrs[k]) > 0)
                                found = item;

                ASSERT_NOT_NULL(found);
                ASSERT_EQ(found->rr->ttl, rrs[k]->ttl);
                ASSERT_EQ(!FLAGS_SET(found->flags, DNS_ANSWER_SHARED_OWNER), unique[k]);
        }
}

static void assert_refresh_sent(ScopeEnv *env, DnsResourceRecord *rr, bool unique) {
        assert_refresh_sent_n(env, &rr, &unique, 1);
}

/* RFC 6762 section 6.6: a goodbye from another host for a record we publish too, here the shared PTR of a
 * DNS-SD instance, would have queriers drop it a second later (section 10.1). We announce it again, with our
 * TTL, after the 20-120 ms of section 6. */
TEST(dns_scope_check_conflicts_mdns_refresh_after_goodbye) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL;
        usec_t before, when, again;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);

        before = now(CLOCK_BOOTTIME);
        receive_copy(&env, ptr, /* ttl= */ 0);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);
        ASSERT_OK(sd_event_source_get_time(env.scope.mdns_refresh_event_source, &when));
        ASSERT_GE(when, before + 20 * USEC_PER_MSEC);
        ASSERT_LE(when, now(CLOCK_BOOTTIME) + 120 * USEC_PER_MSEC);

        /* A second goodbye before the refresh goes out neither queues the record again nor moves the
         * timer. */
        receive_copy(&env, ptr, /* ttl= */ 0);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);
        ASSERT_OK(sd_event_source_get_time(env.scope.mdns_refresh_event_source, &again));
        ASSERT_EQ(again, when);

        run_until_refresh(&env);
        assert_refresh_sent(&env, ptr, /* unique= */ false);
        assert_no_packet(&env);
        ASSERT_NULL(env.scope.mdns_pending_refresh);
}

/* Unique records sent with less than half our TTL: their refresh carries the cache-flush bit, like our
 * announcements. The PTR of an address is one too, unlike the PTRs of DNS-SD. */
TEST(dns_scope_check_conflicts_mdns_refresh_unique_record) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL, *reverse = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        a = a_rr("host.local", 0xc0000264);
        reverse = ptr_rr("100.2.0.192.in-addr.arpa", "host.local");
        zone_put_in_state(&env, a, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, reverse, DNS_ZONE_ITEM_ESTABLISHED);

        DnsResourceRecord *rrs[] = { a, reverse };
        const uint32_t ttls[] = { 59, 59 };
        const bool unique[] = { true, true };
        receive_response(&env, rrs, ttls, unique, ELEMENTSOF(rrs));
        run_until_refresh(&env);
        assert_refresh_sent_n(&env, rrs, unique, ELEMENTSOF(rrs));
        assert_no_packet(&env);
}

/* The goodbye packet of a host that leaves carries all its records. We refresh those we publish too, here
 * the shared PTRs of a DNS-SD instance and of its service type, both without the cache-flush bit. We
 * refresh neither the PTR of the host's own instance, though it has the same name and type as ours, nor
 * the host's address. */
TEST(dns_scope_check_conflicts_mdns_refresh_records_of_a_goodbye_packet) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *address = NULL, *theirs = NULL,
                *instance = NULL, *enumeration = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        address = a_rr("other.local", 0xc0000202);
        theirs = ptr_rr("_http._tcp.local", "other._http._tcp.local");
        instance = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        enumeration = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        zone_put_in_state(&env, instance, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, enumeration, DNS_ZONE_ITEM_ESTABLISHED);

        DnsResourceRecord *goodbye[] = { address, theirs, instance, enumeration };
        const uint32_t ttls[] = { 0, 0, 0, 0 };
        const bool goodbye_unique[] = { true, false, false, false };
        receive_response(&env, goodbye, ttls, goodbye_unique, ELEMENTSOF(goodbye));
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 2u);

        DnsResourceRecord *ours[] = { instance, enumeration };
        const bool unique[] = { false, false };
        run_until_refresh(&env);
        assert_refresh_sent_n(&env, ours, unique, ELEMENTSOF(ours));
        assert_no_packet(&env);
}

/* Exactly half our TTL calls for no refresh, less than half does (RFC 6762 section 6.6). */
TEST(dns_scope_check_conflicts_mdns_refresh_below_half_the_ttl) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        a = a_rr("host.local", 0xc0000264);
        zone_put_in_state(&env, a, DNS_ZONE_ITEM_ESTABLISHED);

        receive_copy(&env, a, 60);
        ASSERT_NULL(env.scope.mdns_pending_refresh);
        ASSERT_NULL(env.scope.mdns_refresh_event_source);

        receive_copy(&env, a, 59);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);
        ASSERT_TRUE(refresh_armed(&env));
}

/* Against a TTL of 121, 60 is less than half and 61 is not. resolved publishes all its mDNS records with a
 * TTL of 120 (MDNS_DEFAULT_TTL), so this pins the comparison, not a case seen today. */
TEST(dns_scope_check_conflicts_mdns_refresh_below_half_an_odd_ttl) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        a = a_rr("host.local", 0xc0000264);
        a->ttl = 121;
        zone_put_in_state(&env, a, DNS_ZONE_ITEM_ESTABLISHED);

        receive_copy(&env, a, 61);
        ASSERT_NULL(env.scope.mdns_pending_refresh);

        receive_copy(&env, a, 60);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);
}

/* RFC 6762 section 7.4: a copy with at least our TTL, sent while our refresh waits, does what the refresh
 * would do for that record, which then stays unsent. A copy with less than our TTL leaves the refresh
 * pending. */
TEST(dns_scope_check_conflicts_mdns_refresh_suppressed_by_our_ttl) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL, *enumeration = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        enumeration = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, enumeration, DNS_ZONE_ITEM_ESTABLISHED);

        receive_copy(&env, ptr, /* ttl= */ 0);
        receive_copy(&env, enumeration, /* ttl= */ 0);
        receive_copy(&env, ptr, 119);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 2u);
        receive_copy(&env, ptr, 120);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);
        ASSERT_TRUE(dns_answer_contains(env.scope.mdns_pending_refresh, enumeration));
        receive_copy(&env, enumeration, 4500);
        ASSERT_NULL(env.scope.mdns_pending_refresh);

        /* Nothing goes out, also once the refresh would have been due, so the next refresh of either need not
         * wait a second. */
        if (refresh_armed(&env))
                run_until_refresh(&env);
        assert_no_packet(&env);
        ASSERT_EQ(dns_zone_get(&env.scope.zone, ptr)->mdns_refreshed_usec, 0u);
        ASSERT_EQ(dns_zone_get(&env.scope.zone, enumeration)->mdns_refreshed_usec, 0u);
}

/* Only what the zone has established is refreshed: nothing being verified, and nothing removed from the
 * zone, or withdrawn, before the refresh is due. */
TEST(dns_scope_check_conflicts_mdns_refresh_only_established_records) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *verifying = NULL, *ptr = NULL,
                *withdrawn = NULL, *enumeration = NULL;
        DnsZoneItem *i;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        verifying = a_rr("verifying.local", 0xc0000204);
        zone_put_in_state(&env, verifying, DNS_ZONE_ITEM_VERIFYING);
        receive_copy(&env, verifying, /* ttl= */ 0);
        ASSERT_NULL(env.scope.mdns_pending_refresh);
        ASSERT_NULL(env.scope.mdns_refresh_event_source);

        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        withdrawn = ptr_rr("_http._tcp.local", "withdrawn._http._tcp.local");
        enumeration = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, withdrawn, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, enumeration, DNS_ZONE_ITEM_ESTABLISHED);
        receive_copy(&env, ptr, /* ttl= */ 0);
        receive_copy(&env, withdrawn, /* ttl= */ 0);
        receive_copy(&env, enumeration, /* ttl= */ 0);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 3u);

        /* Remove one record from the zone, and withdraw another, as dns_scope_announce() does with a PTR
         * whose instance is gone. */
        dns_zone_remove_rr(&env.scope.zone, ptr);
        ASSERT_NOT_NULL(i = dns_zone_get(&env.scope.zone, withdrawn));
        i->state = DNS_ZONE_ITEM_WITHDRAWN;
        run_until_refresh(&env);
        assert_refresh_sent(&env, enumeration, /* unique= */ false);
        assert_no_packet(&env);
}

/* RFC 6762 section 6: a record goes out at most once a second, so its refresh right after the last one waits
 * until a second has passed, and no longer: the second after a goodbye is all the time there is (section
 * 10.1). The wait is the record's own: another record's refresh still goes out after the usual 20-120 ms,
 * without the waiting record. */
TEST(dns_scope_check_conflicts_mdns_refresh_at_most_once_a_second) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL, *other = NULL;
        usec_t before, when, last;
        DnsZoneItem *i;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        other = ptr_rr("_http._tcp.local", "other._http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, other, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_NOT_NULL(i = dns_zone_get(&env.scope.zone, ptr));

        receive_copy(&env, ptr, /* ttl= */ 0);
        before = now(CLOCK_BOOTTIME);
        run_until_refresh(&env);
        assert_refresh_sent(&env, ptr, /* unique= */ false);

        /* The time of the last refresh is when it went out, on CLOCK_BOOTTIME like the timer. */
        ASSERT_GE(i->mdns_refreshed_usec, before);
        ASSERT_LE(i->mdns_refreshed_usec, now(CLOCK_BOOTTIME));
        last = i->mdns_refreshed_usec;

        receive_copy(&env, ptr, /* ttl= */ 0);
        ASSERT_EQ(refresh_time(&env), last + USEC_PER_SEC);

        before = now(CLOCK_BOOTTIME);
        receive_copy(&env, other, /* ttl= */ 0);
        ASSERT_OK(sd_event_source_get_time(env.scope.mdns_refresh_event_source, &when));
        ASSERT_GE(when, before + 20 * USEC_PER_MSEC);
        ASSERT_LE(when, now(CLOCK_BOOTTIME) + 120 * USEC_PER_MSEC);

        /* The record's own second is still to come, and the timer is armed for exactly then. */
        run_until_packet(&env);
        assert_refresh_sent(&env, other, /* unique= */ false);
        ASSERT_EQ(refresh_time(&env), last + USEC_PER_SEC);

        run_until_refresh(&env);
        assert_refresh_sent(&env, ptr, /* unique= */ false);
        assert_no_packet(&env);
        ASSERT_GE(i->mdns_refreshed_usec, last + USEC_PER_SEC);
}

/* Records that wait for their own second go out as soon as it has passed, each: the timer is armed for the
 * one that is due first, not for the last one that waits. */
TEST(dns_scope_check_conflicts_mdns_refresh_earliest_due_first) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *x = NULL, *y = NULL, *z = NULL;
        usec_t x_last, y_last;
        DnsZoneItem *ix, *iy;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        x = ptr_rr("_http._tcp.local", "x._http._tcp.local");
        y = ptr_rr("_http._tcp.local", "y._http._tcp.local");
        z = ptr_rr("_ipp._tcp.local", "z._ipp._tcp.local");
        zone_put_in_state(&env, x, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, y, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, z, DNS_ZONE_ITEM_ESTABLISHED);
        ASSERT_NOT_NULL(ix = dns_zone_get(&env.scope.zone, x));
        ASSERT_NOT_NULL(iy = dns_zone_get(&env.scope.zone, y));

        /* x goes out, and y a little later. */
        receive_copy(&env, x, /* ttl= */ 0);
        run_until_refresh(&env);
        assert_refresh_sent(&env, x, /* unique= */ false);
        x_last = ix->mdns_refreshed_usec;
        ASSERT_OK(usleep_safe(200 * USEC_PER_MSEC));
        receive_copy(&env, y, /* ttl= */ 0);
        run_until_refresh(&env);
        assert_refresh_sent(&env, y, /* unique= */ false);
        y_last = iy->mdns_refreshed_usec;
        ASSERT_GE(y_last, x_last + 200 * USEC_PER_MSEC);

        /* Goodbyes for x and y, which both wait, and z, which goes out after the usual 20-120 ms. */
        receive_copy(&env, x, /* ttl= */ 0);
        receive_copy(&env, y, /* ttl= */ 0);
        receive_copy(&env, z, /* ttl= */ 0);
        run_until_packet(&env);
        assert_refresh_sent(&env, z, /* unique= */ false);
        ASSERT_EQ(refresh_time(&env), x_last + USEC_PER_SEC);

        run_until_packet(&env);
        assert_refresh_sent(&env, x, /* unique= */ false);
        ASSERT_EQ(refresh_time(&env), y_last + USEC_PER_SEC);

        run_until_refresh(&env);
        assert_refresh_sent(&env, y, /* unique= */ false);
        assert_no_packet(&env);
}

/* A record queued while a refresh is pending, which is due within the 20-120 ms that the record waits
 * anyway, goes out with that refresh, whatever wait the record drew: the timer stays as it is. */
TEST(dns_scope_check_conflicts_mdns_refresh_joins_pending_refresh) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL, *enumeration = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        enumeration = ptr_rr("_services._dns-sd._udp.local", "_http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, enumeration, DNS_ZONE_ITEM_ESTABLISHED);

        /* The record's own wait is earlier than the pending refresh in about half of the rounds. */
        for (unsigned n = 0; n < 100; n++) {
                sd_event_source *s = env.scope.mdns_refresh_event_source;
                usec_t when;

                /* Disarm, so that the first record schedules the refresh anew. */
                if (s)
                        ASSERT_OK(sd_event_source_set_enabled(s, SD_EVENT_OFF));

                receive_copy(&env, ptr, /* ttl= */ 0);
                when = refresh_time(&env);
                receive_copy(&env, enumeration, /* ttl= */ 0);
                ASSERT_EQ(refresh_time(&env), when);
        }

        DnsResourceRecord *rrs[] = { ptr, enumeration };
        const bool unique[] = { false, false };
        run_until_refresh(&env);
        assert_refresh_sent_n(&env, rrs, unique, ELEMENTSOF(rrs));
        assert_no_packet(&env);
}

/* The rest of a unique RRset that a refresh carries is what the zone has established: not an address that
 * is still being probed, e.g. one the link just got. A record of another type under the same name belongs
 * to another RRset and stays out too. */
TEST(dns_scope_check_conflicts_mdns_refresh_rrset_established_only) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL, *b = NULL, *probing = NULL,
                *aaaa = NULL;
        union in_addr_union address;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        a = a_rr("host.local", 0xc0000264);
        probing = a_rr("host.local", 0xc0000266);
        b = a_rr("host.local", 0xc0000265);
        ASSERT_NOT_NULL(aaaa = dns_resource_record_new_full(DNS_CLASS_IN, DNS_TYPE_AAAA, "host.local"));
        aaaa->ttl = 120;
        ASSERT_OK(in_addr_from_string(AF_INET6, "2001:db8::64", &address));
        aaaa->aaaa.in6_addr = address.in6;

        /* The zone lists the records of a key newest first, so the probing one sits between the others. */
        zone_put_in_state(&env, a, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, probing, DNS_ZONE_ITEM_PROBING);
        zone_put_in_state(&env, b, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, aaaa, DNS_ZONE_ITEM_ESTABLISHED);

        receive_copy(&env, a, /* ttl= */ 0);
        run_until_refresh(&env);

        DnsResourceRecord *rrs[] = { a, b };
        const bool unique[] = { true, true };
        assert_refresh_sent_n(&env, rrs, unique, ELEMENTSOF(rrs));
        assert_no_packet(&env);
        ASSERT_EQ(dns_zone_get(&env.scope.zone, probing)->mdns_refreshed_usec, 0u);
        ASSERT_EQ(dns_zone_get(&env.scope.zone, aaaa)->mdns_refreshed_usec, 0u);
}

/* A refresh of a unique record carries the rest of its RRset, each with the cache-flush bit, or queriers
 * would flush the others (RFC 6762 section 10.2): here the other address of the host. When copies of both
 * come with a short TTL, the RRset goes out once, not again a second later for the other. */
TEST(dns_scope_check_conflicts_mdns_refresh_whole_rrset) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL, *b = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        a = a_rr("host.local", 0xc0000264);
        b = a_rr("host.local", 0xc0000265);
        zone_put_in_state(&env, a, DNS_ZONE_ITEM_ESTABLISHED);
        zone_put_in_state(&env, b, DNS_ZONE_ITEM_ESTABLISHED);

        receive_copy(&env, a, /* ttl= */ 0);
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);

        DnsResourceRecord *rrs[] = { a, b };
        const bool unique[] = { true, true };
        run_until_refresh(&env);
        assert_refresh_sent_n(&env, rrs, unique, ELEMENTSOF(rrs));
        assert_no_packet(&env);
        ASSERT_GT(dns_zone_get(&env.scope.zone, b)->mdns_refreshed_usec, 0u);

        /* A second later, one goodbye packet carries both. */
        ASSERT_OK(usleep_safe(USEC_PER_SEC));
        const uint32_t ttls[] = { 0, 0 };
        receive_response(&env, rrs, ttls, unique, ELEMENTSOF(rrs));
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 2u);
        run_until_refresh(&env);
        assert_refresh_sent_n(&env, rrs, unique, ELEMENTSOF(rrs));
        assert_no_packet(&env);
}

/* A member of a unique RRset that waits for its second goes out anyway with a member that is due, as a
 * refresh carries the whole RRset (RFC 6762 section 10.2), e.g. an address the link got since the last
 * refresh: once, whichever of the two the goodbye packet lists first, and not again a second later. */
TEST(dns_scope_check_conflicts_mdns_refresh_takes_a_waiting_member_along) {
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL, *b = NULL;

        a = a_rr("host.local", 0xc0000264);
        b = a_rr("host.local", 0xc0000265);

        for (unsigned waiting_first = 0; waiting_first < 2; waiting_first++) {
                _cleanup_(scope_env_teardown) ScopeEnv env = {};
                DnsResourceRecord *ab[] = { a, b }, *ba[] = { b, a };
                const uint32_t ttls[] = { 0, 0 };
                const bool unique[] = { true, true };

                scope_env_setup(&env, DNS_PROTOCOL_MDNS);
                zone_put_in_state(&env, a, DNS_ZONE_ITEM_ESTABLISHED);
                receive_copy(&env, a, /* ttl= */ 0);
                run_until_refresh(&env);
                assert_refresh_sent(&env, a, /* unique= */ true);

                zone_put_in_state(&env, b, DNS_ZONE_ITEM_ESTABLISHED);
                receive_response(&env, waiting_first ? ab : ba, ttls, unique, ELEMENTSOF(ab));
                run_until_refresh(&env);
                assert_refresh_sent_n(&env, ab, unique, ELEMENTSOF(ab));
                assert_no_packet(&env);
                ASSERT_TRUE(dns_answer_isempty(env.scope.mdns_pending_refresh));
                ASSERT_FALSE(refresh_armed(&env));
        }
}

/* Only a response multicast to the mDNS group calls for a refresh: one sent to us alone did not reach the
 * other queriers, nor did one sent to another group, e.g. LLMNR's, that reached the socket. The same holds
 * for IPv6. */
TEST(dns_scope_check_conflicts_mdns_refresh_only_after_multicast) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);

        receive_copy_from_to(&env, ptr, /* ttl= */ 0, AF_INET, "192.0.2.2", "192.0.2.1");
        receive_copy_from_to(&env, ptr, /* ttl= */ 0, AF_INET, "192.0.2.2", "224.0.0.252");
        receive_copy_from_to(&env, ptr, /* ttl= */ 0, AF_INET6, "fe80::2", "fe80::1");
        receive_copy_from_to(&env, ptr, /* ttl= */ 0, AF_INET6, "fe80::2", "ff02::1:3");
        ASSERT_NULL(env.scope.mdns_pending_refresh);
        ASSERT_NULL(env.scope.mdns_refresh_event_source);

        receive_copy_from_to(&env, ptr, /* ttl= */ 0, AF_INET, "192.0.2.2", "224.0.0.251");
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);

        /* Dropped again by a copy with our TTL (section 7.4), and queued again by an IPv6 goodbye. */
        receive_copy_from_to(&env, ptr, /* ttl= */ 120, AF_INET6, "fe80::2", "ff02::fb");
        ASSERT_NULL(env.scope.mdns_pending_refresh);
        receive_copy_from_to(&env, ptr, /* ttl= */ 0, AF_INET6, "fe80::2", "ff02::fb");
        ASSERT_EQ(dns_answer_size(env.scope.mdns_pending_refresh), 1u);
}

/* An LLMNR scope refreshes nothing, not even after a reply that came to the mDNS group: its socket, bound to
 * any address, receives those too when they are sent to its port. */
TEST(dns_scope_check_conflicts_llmnr_no_refresh) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *a = NULL;

        scope_env_setup(&env, DNS_PROTOCOL_LLMNR);
        a = a_rr("host", 0xc0000264);
        zone_put_in_state(&env, a, DNS_ZONE_ITEM_ESTABLISHED);

        receive_copy_from_to(&env, a, /* ttl= */ 0, AF_INET, "192.0.2.2", "224.0.0.251");
        ASSERT_NULL(env.scope.mdns_pending_refresh);
        ASSERT_NULL(env.scope.mdns_refresh_event_source);
}

/* The 20-120 ms delay of RFC 6762 section 6 is random, so that responders that would refresh the same
 * record do not all send at once. Every delay falls within that range, the delays cover all of it, and the
 * timer fires on time. */
TEST(dns_scope_check_conflicts_mdns_refresh_delay_spread) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL;
        usec_t shortest = USEC_INFINITY, longest = 0, accuracy;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);
        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        zone_put_in_state(&env, ptr, DNS_ZONE_ITEM_ESTABLISHED);

        for (unsigned n = 0; n < 200; n++) {
                usec_t before, after, when;

                before = now(CLOCK_BOOTTIME);
                receive_copy(&env, ptr, /* ttl= */ 0);
                after = now(CLOCK_BOOTTIME);
                ASSERT_OK(sd_event_source_get_time(env.scope.mdns_refresh_event_source, &when));
                ASSERT_GE(when, before + 20 * USEC_PER_MSEC);
                ASSERT_LE(when, after + 120 * USEC_PER_MSEC);
                shortest = MIN(shortest, when - before);
                longest = MAX(longest, when - after);

                /* Disarm, so that the next goodbye schedules the refresh anew. */
                ASSERT_OK(sd_event_source_set_enabled(env.scope.mdns_refresh_event_source, SD_EVENT_OFF));
        }

        /* With 200 delays spread evenly over 100 ms, the odds that none falls into the first 10 ms are
         * 0.9^200, below 1e-9, and the same holds for the last 10 ms. */
        ASSERT_LT(shortest, 30 * USEC_PER_MSEC);
        ASSERT_GT(longest, 110 * USEC_PER_MSEC);

        /* sd-event's default accuracy would let the timer fire up to 250 ms late. */
        ASSERT_OK(sd_event_source_get_time_accuracy(env.scope.mdns_refresh_event_source, &accuracy));
        ASSERT_LE(accuracy, USEC_PER_MSEC);
}

/* A scope that goes away, e.g. with its link, takes a pending refresh with it. */
TEST(dns_scope_free_mdns_pending_refresh) {
        _cleanup_(scope_env_teardown) ScopeEnv env = {};
        _cleanup_(dns_resource_record_unrefp) DnsResourceRecord *ptr = NULL;
        DnsScope *scope;

        scope_env_setup(&env, DNS_PROTOCOL_MDNS);

        /* Joining the multicast group fails on the socketpair, which dns_scope_new() ignores. */
        ASSERT_OK(dns_scope_new(&env.manager, &scope, DNS_SCOPE_LINK, &env.link, /* delegate= */ NULL,
                                DNS_PROTOCOL_MDNS, AF_INET));
        ptr = ptr_rr("_http._tcp.local", "shared._http._tcp.local");
        ASSERT_OK(dns_zone_put(&scope->zone, scope, ptr, /* probe= */ false));

        receive_copy_on(scope, ptr, /* ttl= */ 0);
        ASSERT_EQ(dns_answer_size(scope->mdns_pending_refresh), 1u);
        ASSERT_OK_POSITIVE(sd_event_source_get_enabled(scope->mdns_refresh_event_source, /* ret= */ NULL));

        dns_scope_free(scope);

        /* Nothing is left to fire. */
        ASSERT_OK_ZERO(sd_event_run(env.manager.event, 200 * USEC_PER_MSEC));
        assert_no_packet(&env);
}

DEFINE_TEST_MAIN(LOG_DEBUG);
