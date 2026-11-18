#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eux
set -o pipefail

# shellcheck source=test/units/test-control.sh
. "$(dirname "$0")"/test-control.sh

SERVICE_TYPE_COUNT=10
SERVICE_COUNT=20
CONTAINER_ZONE="test-$RANDOM"
CONTAINER_1="test-mdns-1"
CONTAINER_2="test-mdns-2"

# Prepare containers
create_container() {
    local container="${1:?}"
    local stype sid svc

    # Prepare container's /etc
    #
    # Since we also need the various test suite related dropins from the host's /etc,
    # we'll overlay our customizations on top of that
    mkdir -p "/var/lib/machines/$container/etc/systemd/dnssd"
    # Create 20 test services for each service type (_testServiceX._udp) and number them sequentially,
    # i.e. create services 0-19 for _testService0._udp, services 20-39 for _testService1._udp, and so on
    for stype in $(seq 0 $((SERVICE_TYPE_COUNT - 1))); do
        for sid in $(seq 0 $((SERVICE_COUNT - 1))); do
            svc=$((stype * SERVICE_COUNT + sid))

            cat >"/var/lib/machines/$container/etc/systemd/dnssd/test-service-$container-$svc.dnssd" <<EOF
[Service]
Name=Test Service $svc on %H
Type=_testService$stype._udp
Port=98010
TxtText=DC=Device PN=123456 SN=1234567890
EOF
        done
    done

    # To make things fast, spawn the container with a transient version of what's currently the host's
    # rootfs, with a couple of tweaks to make the container unique enough
    mkdir -p "/run/systemd/system/systemd-nspawn@$container.service.d"
    cat >"/run/systemd/system/systemd-nspawn@$container.service.d/override.conf" <<EOF
[Service]
ExecStart=
ExecStart=systemd-nspawn --quiet --link-journal=try-guest --keep-unit --machine=%i --boot \
                         --volatile=yes --directory=/ \
                         --inaccessible=/etc/machine-id \
                         --inaccessible=/etc/hostname \
                         --resolv-conf=replace-stub \
                         --network-zone=$CONTAINER_ZONE \
                         --overlay=/etc:/var/lib/machines/$container/etc::/etc \
                         --hostname=$container
EOF
}

check_both() {
    local service_id="${1:?}"
    local result_file="${2:?}"
    local i svc

    # We should get 20 services per container, 40 total
    if [[ "$(wc -l <"$result_file")" -ge 40 ]]; then
        # Check if the services we got are the correct ones
        for i in $(seq 0 $((SERVICE_TYPE_COUNT - 1))); do
            svc=$((service_id * SERVICE_COUNT + i))
            if ! grep "Test Service $svc on $CONTAINER_1" "$result_file" ||
               ! grep "Test Service $svc on $CONTAINER_2" "$result_file"; then
                return 1
            fi
        done

        # We got all records and all of them are what we expect
        return 0
    fi

    return 1
}

check_first() {
    local service_id="${1:?}"
    local result_file="${2:?}"
    local i svc

    # We should get 20 services per container
    if [[ "$(wc -l <"$result_file")" -ge 20 ]]; then
        # Check if the services we got are the correct ones
        for i in $(seq 0 $((SERVICE_TYPE_COUNT - 1))); do
            svc=$((service_id * SERVICE_COUNT + i))
            if ! grep "Test Service $svc on $CONTAINER_1" "$result_file"; then
                return 1
            fi
            # This check assumes the second container is unreachable, so this shouldn't happen
            if grep "Test Service $svc on $CONTAINER_2" "$result_file"; then
                echo >&2 "Found a record from an unreachable container"
                cat "$result_file"
                exit 1
            fi
        done

        # We got all records and all of them are what we expect
        return 0
    fi

    return 1
}

run_and_check_services() {
    local service_id="${1:?}"
    local check_func="${2:?}"
    local unit_name="varlinkctl-$service_id-$SRANDOM.service"
    local error_file out_file parameters service_type tmp_file

    out_file="$(mktemp)"
    error_file="$(mktemp)"
    tmp_file="$(mktemp)"
    service_type="_testService$service_id._udp"
    parameters="{ \"domain\": null, \"type\": \"$service_type\", \"ifindex\": ${BRIDGE_INDEX:?}, \"flags\": 16785432 }"

    # shellcheck disable=SC2064
    # Note: unregister the trap once it's fired, otherwise it'll get propagated to functions that call this
    #       one, *sigh*
    # The stop comes first, so the unit is gone before its output files are
    # removed, and is best-effort: a unit which already exited on its own must
    # not make the removal be skipped.
    trap "trap - RETURN; systemctl stop $unit_name 2>/dev/null || :; rm -f $out_file $error_file $tmp_file" RETURN

    systemd-run --unit="$unit_name" --service-type=exec -p StandardOutput="file:$out_file" -p StandardError="file:$error_file" \
        varlinkctl call --more /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.BrowseServices "$parameters"

    for _ in {0..14}; do
        # The response format, for reference (it's JSON-SEQ):
        #
        # {
        #   "browser_service_data": [
        #     {
        #       "updateFlag": true,
        #       "family": 10,
        #       "name": "Test Service 13 on test-mdns-1",
        #       "type": "_testService0._udp",
        #       "domain": "local",
        #       "interface": 3
        #     },
        #     ...
        #   ]
        # }
        if [[ -s "$out_file" ]]; then
            # Extract the service name from each valid record...
            # jq --slurp --raw-output \
            #     ".[].browser_service_data[] | select(.updateFlag == true and .type == \"$service_type\" and .family == 10).name" "$out_file" | sort | tee "$tmp_file"
            grep -o '"name":"[^"]*"' "$out_file" | sed 's/"name":"//;s/"//g' | sort | tee "$tmp_file"
            # ...and compare them with what we expect
            if "$check_func" "$service_id" "$tmp_file"; then
                return 0
            fi
        fi

        sleep 2
    done

    cat "$out_file"
    cat "$error_file"
    return 1
}

testcase_all_sequential() {
    : "Test each service type (sequentially)"
    resolvectl flush-caches
    for id in $(seq 0 $((SERVICE_TYPE_COUNT - 1))); do
        run_and_check_services "$id" check_both
    done

    echo testcase_end
}

testcase_all_parallel() {
    : "Test each service type (in parallel)"
    local pid pids=() rc=0
    resolvectl flush-caches
    for id in $(seq 0 $((SERVICE_TYPE_COUNT - 1))); do
        run_and_check_services "$id" check_both &
        pids+=("$!")
    done
    for pid in "${pids[@]}"; do
        wait "$pid" || rc=1
    done
    return "$rc"
}

testcase_single_service_multiple_times() {
    : "Test one service type multiple times"
    resolvectl flush-caches
    for _ in {0..4}; do
        run_and_check_services 4 check_both
    done
}

# Helper function to run browse services with a custom ifindex
run_and_check_services_with_ifindex() {
    local service_id="${1:?}"
    local check_func="${2:?}"
    local ifindex="${3:?}"
    local unit_name="varlinkctl-$service_id-$SRANDOM.service"
    local error_file out_file parameters service_type tmp_file

    out_file="$(mktemp)"
    error_file="$(mktemp)"
    tmp_file="$(mktemp)"
    service_type="_testService$service_id._udp"
    parameters="{ \"domain\": \"$service_type.local\", \"type\": null, \"ifindex\": $ifindex, \"flags\": 16785432 }"

    # shellcheck disable=SC2064
    # Note: same as above about unregistering the trap once it's fired
    trap "trap - RETURN; systemctl stop $unit_name 2>/dev/null || :; rm -f $out_file $error_file $tmp_file" RETURN

    systemd-run --unit="$unit_name" --service-type=exec -p StandardOutput="file:$out_file" -p StandardError="file:$error_file" \
        varlinkctl call --more /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.BrowseServices "$parameters"

    for _ in {0..14}; do
        if [[ -s "$out_file" ]]; then
            grep -o '"name":"[^"]*"' "$out_file" | sed 's/"name":"//;s/"//g' | sort | tee "$tmp_file"
            if "$check_func" "$service_id" "$tmp_file"; then
                return 0
            fi
        fi

        sleep 2
    done

    cat "$out_file"
    cat "$error_file"
    return 1
}

testcase_browse_all_interfaces_ifindex_zero() {
    : "Test browsing all interfaces with ifindex=0"
    resolvectl flush-caches
    # Both zero and null should discover services on all mDNS interfaces.
    run_and_check_services_with_ifindex 0 check_both 0
    run_and_check_services_with_ifindex 0 check_both null
}

testcase_browse_ifindex_zero_no_flap() {
    : "ifindex=0 browse must not emit spurious 'removed' events while publishers stay up"
    resolvectl flush-caches

    local out_file unit_name service_type added removed
    local dummy="ravc-noflap"

    out_file="$(mktemp)"
    unit_name="varlinkctl-noflap-$SRANDOM.service"
    service_type="_testService5._udp"

    # The flap only manifests when the browser reconciles >=2 same-family mDNS
    # scopes: the pre-fix code diffed the browser's global service list against
    # each scope's partial answer, spuriously removing services absent from that
    # one scope. The host normally has only the container bridge as an mDNS
    # interface, so add a service-less dummy link with mDNS enabled to guarantee a
    # second (empty) scope that the ifindex=0 reconciliation must combine. This
    # must succeed -- without the second scope the testcase asserts nothing.
    # A previously interrupted run may have leaked the fixed-name link: RETURN traps
    # do not fire when set -e aborts a function mid-flight, so clear it first to keep
    # re-runs self-healing instead of tripping over EEXIST here.
    ip link del "$dummy" 2>/dev/null || :
    ip link add "$dummy" type dummy
    # Arm the cleanup before anything else can fail, so neither the fixed-name
    # link nor the output file leaks into later testcases: run_testcases runs
    # each testcase in its own subshell, whose EXIT trap fires however the
    # testcase ends. The browse unit may not exist yet, hence the best-effort
    # stop.
    # shellcheck disable=SC2064
    trap "systemctl stop $unit_name 2>/dev/null || :; ip link del $dummy 2>/dev/null || :; rm -f $out_file" EXIT
    ip link set "$dummy" up multicast on
    ip address add 169.254.171.171/16 dev "$dummy"
    resolvectl mdns "$dummy" yes
    [[ "$(resolvectl mdns "$dummy")" =~ :\ yes$ ]]
    sleep 2  # let resolved create the scope before we start browsing

    # Long-running browse across *all* interfaces (ifindex=0). With the
    # combined-answer reconciliation there must be no 'removed' event as long as
    # every publisher stays up. Use --timeout=infinity: the subscription goes idle
    # once everything is discovered, and varlinkctl's default 45s idle timeout
    # would sever it (and the assertion) mid-observation.
    systemd-run --unit="$unit_name" --service-type=exec -p StandardOutput="file:$out_file" \
        varlinkctl call --more --timeout=infinity /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.BrowseServices \
        "{ \"domain\": \"$service_type.local\", \"type\": \"\", \"ifindex\": 0, \"flags\": 16785432 }"

    # Wait until both containers' services (20 each, 40 total) have been
    # discovered. Count occurrences, not lines: varlinkctl --more emits compact
    # JSON-SEQ and one notify batches many entries onto a single line.
    for _ in {0..14}; do
        added="$( { grep -o '"updateFlag":"added"' "$out_file" || :; } | wc -l)"
        [[ "$added" -ge 40 ]] && break
        sleep 2
    done
    if [[ "${added:-0}" -lt 40 ]]; then
        echo >&2 "Did not discover the expected services on ifindex=0"
        cat "$out_file" >&2
        return 1
    fi

    # Observe a further window during which several continuous-query revisits
    # happen; a correct ifindex=0 browse emits zero 'removed' events while every
    # publisher stays up.
    sleep 12

    removed="$( { grep -o '"updateFlag":"removed"' "$out_file" || :; } | wc -l)"
    if [[ "${removed:-0}" -ne 0 ]]; then
        echo >&2 "Got $removed spurious 'removed' event(s) on ifindex=0 while all publishers were up:"
        grep -oE '"updateFlag":"removed"[^}]*"name":"[^"]*"' "$out_file" >&2 || :
        return 1
    fi

    echo testcase_end
}

# Did the browse output $1 report the instance named $3 removed after byte offset $2?
browse_reported_removal() {
    local file="${1:?}" off="${2:?}" name="${3:?}"

    tail -c "+$((off + 1))" "$file" | grep -E "\"updateFlag\":\"removed\"[^}]*\"name\":\"$name\"" >/dev/null
}

testcase_mdns_cooperating_responders() {
    : "A goodbye from one of two publishers of a record must make the other announce it again"
    resolvectl flush-caches

    local out_file error_file unit_name service_type orig_level off since invocation ok
    local refreshed sent journal
    orig_level="$(systemd-run -M "$CONTAINER_1" --wait --pipe -- resolvectl log-level)"
    out_file="$(mktemp)"
    error_file="$(mktemp)"
    unit_name="varlinkctl-coop-$SRANDOM.service"
    service_type="_coopBye._udp"

    # shellcheck disable=SC2064
    trap "systemctl stop $unit_name 2>/dev/null || :; \
          systemd-run -M $CONTAINER_2 --wait --pipe -- \
              systemctl stop second-publisher.service 2>/dev/null || :; \
          systemd-run -M $CONTAINER_2 --wait --pipe -- rm -f /run/second-publisher.py 2>/dev/null || :; \
          systemd-run -M $CONTAINER_1 --wait --pipe -- resolvectl log-level $orig_level 2>/dev/null || :; \
          systemd-run -M $CONTAINER_1 --wait --pipe -- \
              rm -f /etc/systemd/dnssd/shared-canary.dnssd 2>/dev/null || :; \
          systemd-run -M $CONTAINER_1 --wait --pipe -- \
              systemctl reload systemd-resolved.service 2>/dev/null || :; \
          rm -f $out_file $error_file" EXIT

    # The first publisher is the first container's resolved, serving the instance from a .dnssd
    # file; no %H in the name, so the PTR can be repeated verbatim below.
    systemd-run -M "$CONTAINER_1" --wait --pipe -- \
        tee /etc/systemd/dnssd/shared-canary.dnssd >/dev/null <<EOF
[Service]
Name=Shared Canary
Type=$service_type
Port=8010
EOF
    systemd-run -M "$CONTAINER_1" --wait --pipe -- systemctl reload systemd-resolved.service

    # The second publisher, in the second container, announces the same instance's PTR record,
    # which is what the browser keys on, plus a PTR of its own as the control, and says goodbye
    # for both when stopped. It leaves SRV and TXT to the first container. A second resolved cannot
    # play this part: its SRV would name its own host and so conflict with the first container's
    # (RFC 6762 section 9).
    systemd-run -M "$CONTAINER_2" --wait --pipe -- tee /run/second-publisher.py >/dev/null <<'EOF'
import signal
import socket
import struct
import sys
import time

# Announce the PTR records of the given DNS-SD instances, and send a goodbye (TTL 0) for them on
# SIGTERM.
# Usage: second-publisher.py IFACE TYPE INSTANCE...
iface, service_type, instances = sys.argv[1], sys.argv[2], sys.argv[3:]


def name(s):
    return b"".join(bytes([len(label)]) + label for label in s.encode().split(b".")) + b"\x00"


def packet(ttl):
    rrs = []
    for instance in instances:
        rdata = name(instance + "." + service_type + ".local")
        rrs.append(name(service_type + ".local") + struct.pack("!HHIH", 12, 1, ttl, len(rdata)) + rdata)
    return struct.pack("!HHHHHH", 0, 0x8400, 0, len(rrs), 0, 0) + b"".join(rrs)


sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
# Responses must come from port 5353 (RFC 6762 section 6); the port is shared with resolved.
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind(("", 5353))
sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                struct.pack("@4s4si", bytes(4), bytes(4), socket.if_nametoindex(iface)))
sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)


def send(ttl):
    sock.sendto(packet(ttl), ("224.0.0.251", 5353))
    print("sent the records with TTL", ttl, flush=True)


def goodbye(*_):
    send(0)
    sys.exit(0)


signal.signal(signal.SIGTERM, goodbye)
# RFC 6762 section 8.3: announce at least twice, a second apart. 120 s is the TTL resolved gives its
# records: less than half of it would make the first container refresh on these announcements too.
send(120)
time.sleep(1)
send(120)
signal.pause()
EOF

    # Browse first, and find the instance published by the first container alone: the second
    # publisher announces the same PTR, which would hide a .dnssd file that never loaded. Names are
    # matched with their closing quote, so that one cannot match as a prefix of another. Only
    # established records are refreshed, and the reload has the first container verify all its
    # records again, which takes about a second while it keeps answering with them: finding the
    # instance does not show that this is over, hence the sleep before each check.
    systemd-run --unit="$unit_name" --service-type=exec -p StandardOutput="file:$out_file" -p StandardError="file:$error_file" \
        varlinkctl call --more --timeout=infinity /run/systemd/resolve/io.systemd.Resolve io.systemd.Resolve.BrowseServices \
        "{ \"domain\": \"$service_type.local\", \"type\": \"\", \"ifindex\": ${BRIDGE_INDEX:?}, \"flags\": 16785432 }"
    ok=0
    for _ in {0..14}; do
        sleep 2
        if grep -F '"name":"Shared Canary"' "$out_file" >/dev/null; then
            ok=1
            break
        fi
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Never discovered $CONTAINER_1's Shared Canary"
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    systemd-run -M "$CONTAINER_2" --unit=second-publisher.service --service-type=exec --collect -- \
        python3 /run/second-publisher.py host0 "$service_type" "Shared Canary" "Lone Canary"
    ok=0
    for _ in {0..14}; do
        if grep -F '"name":"Lone Canary"' "$out_file" >/dev/null; then
            ok=1
            break
        fi
        sleep 2
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "Never discovered the second publisher's Lone Canary"
        # --collect unloads a failed unit, so only the journal still has why it failed.
        systemd-run -M "$CONTAINER_2" --wait --pipe -- journalctl -u second-publisher.service >&2 || :
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # The first container logs the refresh checked below at debug level.
    systemd-run -M "$CONTAINER_1" --wait --pipe -- resolvectl log-level debug

    # Note where the output and the journal stand, then let the second publisher leave: stopping its
    # unit sends it SIGTERM, on which it withdraws everything it announced in one goodbye packet.
    off="$(wc -c <"$out_file")"
    since="@$(date +%s)"
    invocation="$(systemd-run -M "$CONTAINER_1" --wait --pipe -- \
                      systemctl show -P InvocationID systemd-resolved.service)"
    if ! systemd-run -M "$CONTAINER_2" --wait --pipe -- systemctl stop second-publisher.service; then
        echo >&2 "Could not stop the second publisher, which may have exited before its goodbye"
        systemd-run -M "$CONTAINER_2" --wait --pipe -- journalctl -u second-publisher.service >&2 || :
        return 1
    fi

    # The control: the instance nobody else publishes must be removed, which shows that the
    # goodbye took effect.
    ok=0
    for _ in {0..14}; do
        if browse_reported_removal "$out_file" "$off" "Lone Canary"; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "The second publisher's own canary was not removed after its goodbye"
        systemd-run -M "$CONTAINER_2" --wait --pipe -- \
            journalctl -u second-publisher.service --since "$since" >&2 || :
        cat "$out_file" "$error_file" >&2
        return 1
    fi

    # The first container must have announced the shared instance's PTR again, since the goodbye
    # carried less than half its TTL (RFC 6762 section 6.6), and sent it: that one record, on
    # host0. Polled, as the journal can lag behind.
    refreshed="Refreshing 1 mDNS record(s) on scope host0 after a short TTL from another responder."
    sent="Emitted 1 mDNS announcement packet(s) carrying 1 record(s) on scope host0."
    ok=0
    for _ in {0..9}; do
        journal="$(systemd-run -M "$CONTAINER_1" --wait --pipe -- \
                       journalctl -u systemd-resolved.service --since "$since" -o cat || :)"
        # The refresh is sent right after its line, so the next emission line is its own.
        if awk -v refreshed="$refreshed" -v sent="$sent" '
                $0 == refreshed { armed = 1; next }
                armed && /^Emitted / { if ($0 == sent) found = 1; armed = 0 }
                END { exit !found }' <<<"$journal"; then
            ok=1
            break
        fi
        sleep 1
    done
    if [[ "$ok" -ne 1 ]]; then
        echo >&2 "$CONTAINER_1 did not announce the shared instance again after the goodbye"
        systemd-run -M "$CONTAINER_1" --wait --pipe -- \
            journalctl -u systemd-resolved.service --since "$since" >&2 || :
        return 1
    fi

    # The shared instance must therefore survive, as the refresh reached the browser within the
    # second after the goodbye. Check a little after the control's removal, by which time a
    # spurious removal would have been reported too.
    sleep 3
    if browse_reported_removal "$out_file" "$off" "Shared Canary"; then
        echo >&2 "One publisher's goodbye removed an instance the other still publishes:"
        tail -c "+$((off + 1))" "$out_file" >&2
        return 1
    fi

    # And the first container's resolved must still be the one that sent the refresh.
    if [[ "$(systemd-run -M "$CONTAINER_1" --wait --pipe -- \
                 systemctl show -P InvocationID systemd-resolved.service)" != "$invocation" ]]; then
        echo >&2 "$CONTAINER_1's systemd-resolved restarted during the testcase"
        systemd-run -M "$CONTAINER_1" --wait --pipe -- \
            journalctl -u systemd-resolved.service --since "$since" >&2 || :
        return 1
    fi

    echo testcase_end
}

testcase_second_unreachable() {
    : "Test each service type while the second container is unreachable"
    systemd-run -M "$CONTAINER_2" --wait --pipe -- networkctl down host0
    resolvectl flush-caches
    for id in $(seq 0 $((SERVICE_TYPE_COUNT - 1))); do
        run_and_check_services "$id" check_first
    done


    : "Test each service type after bringing the second container back up again"
    systemd-run -M "$CONTAINER_2" --wait --pipe -- networkctl up host0
    systemd-run -M "$CONTAINER_2" --wait --pipe -- \
        /usr/lib/systemd/systemd-networkd-wait-online --ipv4 --ipv6 --interface=host0 --operational-state=degraded --timeout=30
    for id in $(seq 0 $((SERVICE_TYPE_COUNT - 1))); do
        run_and_check_services "$id" check_both
    done
}

: "Setup host & containers"
# Note: create the drop-in intentionally under /run/ and copy it manually into the containers
mkdir -p /run/systemd/resolved.conf.d/
cat >/run/systemd/resolved.conf.d/99-mdns-llmnr.conf <<EOF
[Resolve]
MulticastDNS=yes
LLMNR=yes
EOF

systemctl unmask systemd-resolved.service systemd-networkd.{service,socket} systemd-machined.service
systemctl enable --now systemd-resolved.service systemd-networkd.{socket,service} systemd-machined.service
systemctl reload systemd-resolved.service systemd-networkd.service

for container in "$CONTAINER_1" "$CONTAINER_2"; do
    create_container "$container"
    mkdir -p "/var/lib/machines/$container/etc/systemd/resolved.conf.d/"
    cp /run/systemd/resolved.conf.d/99-mdns-llmnr.conf "/var/lib/machines/$container/etc/systemd/resolved.conf.d/"
    touch "/var/lib/machines/$container/etc/hostname"
    systemctl daemon-reload
    machinectl start "$container"
    # Wait for the system bus to start...
    timeout 30s bash -xec "while ! systemd-run -M '$container' --wait --pipe true; do sleep 1; done"
    # ...and from there wait for the machine bootup to finish. We don't really care if the container
    # boots up in a degraded state, hence the `:`
    timeout 30s systemd-run -M "$container" --wait --pipe -- systemctl --wait is-system-running || :
    # Wait until the veth interface is configured and turn on mDNS and LLMNR
    systemd-run -M "$container" --wait --pipe -- \
        /usr/lib/systemd/systemd-networkd-wait-online --ipv4 --ipv6 --interface=host0 --operational-state=degraded --timeout=30
    systemd-run -M "$container" --wait --pipe -- resolvectl mdns host0 yes
    systemd-run -M "$container" --wait --pipe -- resolvectl llmnr host0 yes
    systemd-run -M "$container" --wait --pipe -- networkctl status --no-pager
    systemd-run -M "$container" --wait --pipe -- resolvectl status --no-pager
    [[ "$(systemd-run -M "$container" --wait --pipe -- resolvectl mdns host0)" =~ :\ yes$ ]]
    [[ "$(systemd-run -M "$container" --wait --pipe -- resolvectl llmnr host0)" =~ :\ yes$ ]]
done

BRIDGE_INDEX="$(<"/sys/class/net/vz-$CONTAINER_ZONE/ifindex")"
machinectl list
resolvectl mdns "vz-$CONTAINER_ZONE" on
resolvectl llmnr "vz-$CONTAINER_ZONE" on
networkctl status
resolvectl status

# Run the actual test cases (functions prefixed by testcase_)
run_testcases

touch /testok
