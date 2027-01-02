#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Sanitized dedicated KVM acceptance: actual zero exit + exact sole success.

The command is selected by fixed repository workflow, never by external input.
Nothing except closed marker strings leaves the bounded capture.
"""
import os
import re
import select
import subprocess
import sys
import time

# Exact old allowlists, retained for failure diagnostics only.
SPECS = {
    'cyberchef': ('CyberChef readonly dedicated KVM acceptance completed (no write probe)', 'CyberChef readonly fixture observer rejected at (generated_file_identity|identity_stability|inspect_first|inspect_second|masked_device_identity|mount_access_ambiguous|mount_cgroup|mount_cgroup_missing|mount_contract|mount_proc_sys|mount_proc_sys_missing|mount_root_missing|mount_root_writable|mount_standard_device_contract|mount_target_ambiguous|mount_tmp_missing|mount_tmpfs_flags|mount_unexpected_writable|mount_unexpected_writable_kernel|mountinfo_malformed|process_mountinfo|process_stability|process_stat_before|process_uid|timeout|tmpfs_contract)|CyberChef readonly KVM acceptance failed at (preflight|checked fresh typed deployment|(initial|restart|mixed) (HTTP response|observer inventory|unauthenticated observer denial|authenticated observer transport|authenticated observer HTTP status|authenticated observer response contract)|real cell restart and repeated observation|schema eight mixed profile and named volume coexistence|readonly cleanup and sticky schema)'),
    'guest-only': ('Guest-only dedicated KVM acceptance completed', 'Guest-only KVM acceptance failed at (preflight|private checked deployment|routed peer denial before public|unrelated same tuple public HTTP|daemon restart|private cell stop snapshot restore start|retained owner and promotion denial|teardown)'),
    'internet-only': ('InternetOnly dedicated KVM acceptance completed', 'InternetOnly KVM acceptance failed at (preflight|restrictive restart|fresh immutable deploy|public forwarded DNS and TLS|private published HTTP reply|teardown)'),
    'interrupted-launch': ('Interrupted launch dedicated KVM acceptance completed', 'Interrupted launch KVM acceptance failed at (preflight|retained target and sibling|exact interrupted launch window|normal recovery and denials|frozen restart and denials|disposable teardown|unexpected new launch)'),
    'kuma': ('Uptime Kuma dedicated KVM acceptance completed', 'HOLD: Uptime Kuma acceptance failed at (preflight|checked initial deployment|private first-admin setup and monitor|stopped snapshot and nonroot disk ownership|fresh-context login and stop/start persistence|same-cell snapshot restore|delete/recreate owner pin and volume persistence|disposable teardown)'),
    'vikunja-private': ('Vikunja private catalog KVM acceptance completed', 'Vikunja private catalog KVM acceptance failed at (preflight|catalog InternetOnly policy denial|private network before deployment|immutable provider metadata|catalog Admin acknowledgements and domain denial|fresh private catalog checked deployment|catalog descriptor and replay denial|fresh health and two volume metadata|routed direct and node denial|private first user project task attachment|same cell restart health and persistence|same owner recreation with signup disabled|retained owner catalog denial|closed signup and retained app data|teardown)'),
    'memos-object-binding': ('Memos object-binding fixture passed', 'Memos object-binding fixture failed at (preflight|preflight-env-projection|preflight-invocation|preflight-mode|preflight-env-keys|preflight-hosted-identity|preflight-env-apply|preflight-namespace-read|preflight-namespace-pin|preflight-workspace-devices|preflight-host-state|preflight-source|preflight-pins|prerequisites|preboot|namespace|network|boot|binding|binding-guard|binding-proc-open|binding-namespace|binding-pidfd|binding-clone-exe|binding-anchor-read|binding-anchor-contract|binding-net-links|binding-net-addresses|binding-net-route4|binding-net-route6|binding-net-policy|binding-nft-table|binding-nft-guard|binding-nft-guard-read|binding-nft-guard-json|binding-nft-guard-meta|binding-nft-guard-rows|binding-nft-guard-row-shape|binding-nft-guard-table|binding-nft-guard-chain|binding-nft-guard-counter-shape|binding-nft-guard-counter-nonzero|binding-nft-guard-rule-shape|binding-nft-guard-inventory|binding-nft-guard-expression|binding-nft-guard-rule-1-count|binding-nft-guard-rule-1-expr-1|binding-nft-guard-rule-1-expr-2|binding-nft-guard-rule-1-expr-3|binding-nft-guard-rule-1-expr-4|binding-nft-guard-rule-2-count|binding-nft-guard-rule-2-expr-1|binding-nft-guard-rule-2-expr-2|binding-nft-guard-rule-2-expr-3|binding-nft-guard-rule-2-expr-4|binding-nft-guard-rule-3-count|binding-nft-guard-rule-3-expr-1|binding-nft-guard-rule-3-expr-2|binding-nft-guard-rule-3-expr-3|binding-nft-guard-rule-4-count|binding-nft-guard-rule-4-expr-1|binding-nft-guard-rule-4-expr-2|binding-nft-guard-rule-4-expr-3|binding-nft-guard-rule-4-expr-4|binding-net-forward4|binding-net-forward6|binding-network-contract|binding-process-before|binding-process-paths|binding-process-fds|binding-unix-read|binding-unix-listener|binding-owned-fds|binding-owned-disk|binding-owned-socket|binding-owned-tap|binding-process-contract|binding-process-after|binding-final-guard|health|proof|replay|shutdown|cleanup)'),
    'memos-phase1': ('Memos private phase-one KVM acceptance completed', 'Memos private phase-one KVM acceptance failed at (preflight|private network before deployment|checked explicit nonroot volume deployment|fresh database health and volume metadata|routed direct and node denial|stopped snapshot database ownership|same cell restart health|teardown)'),
    'numeric-echo': ('Numeric Echo selected-init KVM acceptance completed', 'Numeric Echo selected-init KVM acceptance failed at (preflight|bundle|seed|fixture-binary|clone|inject|network|boot|health|route-denial|selected-init-proof|replay-denial|shutdown|cleanup|receipt)'),
    'numeric-echo-release': ('Numeric Echo release KVM acceptance completed', 'Numeric Echo release KVM acceptance failed at (preflight|bundle|vmm-pins|dns-allowlist|namespace|network-guard|disk-clone|boot|health|route-denial|admission|identity|egress-revoke|stop-start|reboot|retire|retired-reboot|shutdown|cleanup|receipt)'),
    'numeric-echo-sealed': ('Numeric Echo sealed KVM acceptance completed', 'Numeric Echo sealed KVM acceptance failed at (preflight|bundle|vmm-pins|dns-allowlist|namespace|topology|renderer|closed-guard|disk-clone|boot|health|route-denial|lease-open|acquire|acquire-window|acquire-health-transport|acquire-health-response|acquire-post-transport|acquire-post-503|acquire-post-non200|acquire-guest-readiness|acquire-guest-session|acquire-guest-journal-read|acquire-guest-journal-begin|acquire-guest-fresh-inventory|acquire-guest-credential-guard|acquire-guest-pull-command|acquire-guest-pull-timeout|acquire-guest-pull-spawn|acquire-guest-pull-io|acquire-guest-pull-output-limit|acquire-guest-pull-exit-nonzero|acquire-guest-pull-signaled|acquire-guest-pull-id|acquire-guest-inspect-command|acquire-guest-inspect-metadata|acquire-guest-pinned-identity|acquire-guest-post-inventory|acquire-guest-journal-persist|acquire-guest-deadline|acquire-receipt|acquire-deadline|outer-result-read|outer-result-decode|outer-child-exit|outer-slirp-exit|lease-revoke|cache-proof|run|identity|stop-start|reboot|retire|retired-reboot|shutdown|cleanup|receipt|acquire-guest-pull-(?:command|timeout|spawn|io|output-limit|exit-nonzero|signaled)-net-(?:[01]{4}|unknown)-close-(?:verified|unknown))'),
    'numeric-echo-sealed-pinned-hosts': ('Numeric Echo sealed pinned-hosts KVM acceptance completed', 'Numeric Echo sealed pinned-hosts KVM acceptance failed at (preflight|bundle|vmm-pins|dns-allowlist|dns-refresh|namespace|topology|renderer|closed-guard|disk-clone|boot|health|route-denial|lease-open|acquire|acquire-window|acquire-health-transport|acquire-health-response|acquire-post-transport|acquire-post-503|acquire-post-non200|acquire-guest-readiness|acquire-guest-session|acquire-guest-journal-read|acquire-guest-journal-begin|acquire-guest-fresh-inventory|acquire-guest-credential-guard|acquire-guest-pull-command|acquire-guest-pull-timeout|acquire-guest-pull-spawn|acquire-guest-pull-io|acquire-guest-pull-output-limit|acquire-guest-pull-exit-nonzero|acquire-guest-pull-signaled|acquire-guest-pull-id|acquire-guest-inspect-command|acquire-guest-inspect-metadata|acquire-guest-pinned-identity|acquire-guest-post-inventory|acquire-guest-journal-persist|acquire-guest-deadline|acquire-receipt|acquire-deadline|outer-result-read|outer-result-decode|outer-child-exit|outer-slirp-exit|lease-revoke|cache-proof|run|identity|stop-start|reboot|retire|retired-reboot|shutdown|cleanup|receipt|acquire-guest-pull-(?:command|timeout|spawn|io|output-limit|exit-nonzero|signaled)-net-(?:[01]{4}|unknown)-close-(?:verified|unknown))'),
    'numeric-health': ('Numeric guest health-only KVM acceptance completed', 'Numeric guest health-only KVM acceptance failed at (preflight|bundle|vmm-pins|disk-clone|network-guard|boot|authenticated-health|authentication-denial|route-denial|shutdown|cleanup|receipt)'),
    'memos-phase2': ('Memos private phase-two KVM acceptance completed', 'Memos private phase-two KVM acceptance failed at (preflight|private network before deployment|fresh catalog preview and acknowledgement|checked catalog nonroot volume deployment|catalog descriptor receipt|catalog replay denial|fresh database health and volume metadata|routed direct and node denial|first private admin memo attachment|stopped snapshot database ownership|same cell restart health|restart authenticated persistence|same owner recreation|retained owner catalog denial|recreation authenticated persistence|teardown)'),
    'production-remap': ('Production remap KVM acceptance completed (workload root only)', 'Production remap KVM acceptance failed at (preflight|missing or wrong production bundle denial|exact checked deployment|actual HTTP and kernel namespace observation|real cell restart and repeated observation|ordinary guest remains independent|cleanup)'),
    'provider-catalog': ('Provider catalog dual KVM acceptance completed', 'Provider catalog dual KVM acceptance failed at (preflight|dual immutable metadata and replay rejection|Quay checked install and HTTP|GHCR checked install and HTTP|disposable teardown)'),
    'public-catalog': ('Public catalog dedicated KVM acceptance completed', 'Public catalog KVM acceptance failed at (preflight|authenticated resolution, immutable inspection and checked install|real HTTP and inventory|disposable teardown)'),
    'readonly': ('Readonly profile dedicated KVM acceptance completed (no write probe)', 'Readonly fixture observer rejected at (inspect_first|process_stat_before|process_uid|process_mountinfo|mount_contract|tmpfs_contract|generated_file_identity|masked_device_identity|process_stability|inspect_second|identity_stability|timeout|mountinfo_malformed|mount_target_ambiguous|mount_access_ambiguous|mount_root_writable|mount_tmpfs_flags|mount_proc_sys|mount_cgroup|mount_unexpected_writable|mount_unexpected_writable_kernel|mount_root_missing|mount_tmp_missing|mount_proc_sys_missing|mount_cgroup_missing|mount_standard_device_contract)|Readonly profile KVM acceptance failed at (preflight|checked fresh typed deployment|initial HTTP response|(initial|restart) (unauthenticated observer denial|authenticated observer transport|authenticated observer HTTP status|authenticated observer response contract)|live kernel boot identity evidence|real cell restart and repeated observation|readonly cleanup and sticky schema|schema five named volume coexistence)'),
    'remap': ('Remap fixture completed (workload root only)', 'Remap KVM fixture failed at (preflight|exact checked deployment|actual HTTP and kernel namespace observation|real cell restart and repeated observation|cleanup)'),
    'typed-start': ('Typed container start KVM acceptance completed', 'Typed container start KVM acceptance failed at (preflight|generic denial|cleanup|(nginx|whoami|cyberchef|remap) (request|deploy|initial identity|initial state and HTTP|running denial|explicit stop|authentication denial|maintenance denial|maintenance recovery|checked start|same object and VMM|restarted state and HTTP|restarted inventory and sibling|cell stop and denial|cell restart keeps workload stopped|profile teardown)|cyberchef restarted asset|remap (initial proof|initial durable pin|restarted proof|restarted durable pin))'),
    'whoami': ('Whoami readonly dedicated KVM acceptance completed (no write probe)', 'Whoami readonly fixture observer rejected at (mount_standard_device_contract|observation_contract|timeout)|Whoami readonly KVM acceptance failed at (preflight|checked fresh typed deployment|(initial|restart|mixed) (HTTP response|observer inventory|unauthenticated observer denial|authenticated observer transport|authenticated observer HTTP status|authenticated observer response contract)|real cell restart and repeated observation|schema six mixed profile and named volume coexistence|readonly cleanup and sticky schema)'),
}
MAX_OUTPUT=128*1024
MAX_LINE=4096
MAX_SECONDS=1900

def run(mode,command):
    success,failure=SPECS[mode]
    allowed=re.compile(failure,flags=re.ASCII)
    proc=None
    markers=[]
    success_count=0
    invalid=False
    pending=b""
    total=0
    status=1
    try:
        proc=subprocess.Popen(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        poll=select.poll();poll.register(proc.stdout,select.POLLIN|select.POLLHUP)
        deadline=time.monotonic()+MAX_SECONDS
        while True:
            remain=deadline-time.monotonic()
            if remain<=0 or not poll.poll(max(1,int(remain*1000))):
                invalid=True
                break
            block=os.read(proc.stdout.fileno(),4096)
            if not block: break
            total+=len(block)
            if total>MAX_OUTPUT:
                invalid=True
                pending=b""
                continue # discard oversized output without transmitting it
            pending+=block
            while b"\n" in pending:
                line,pending=pending.split(b"\n",1)
                if len(line)>MAX_LINE:
                    invalid=True;continue
                try: text=line.decode("ascii")
                except UnicodeError:
                    invalid=True;continue
                if text==success:
                    success_count+=1
                elif allowed.fullmatch(text):
                    if text not in markers and len(markers)<4: markers.append(text)
                    invalid=True
                else:
                    invalid=True
            if len(pending)>MAX_LINE:
                invalid=True;pending=b""
        if pending: invalid=True # require complete literal newline-terminated line
        status=proc.wait(timeout=max(.1,deadline-time.monotonic()))
    except (OSError,ValueError,subprocess.SubprocessError):
        invalid=True
    finally:
        if proc is not None:
            if proc.poll() is None:
                proc.kill() # only the direct command owned by this gate
                try: proc.wait(timeout=10)
                except subprocess.TimeoutExpired: invalid=True
            proc.stdout.close()
    if status==0 and success_count==1 and not invalid and not markers:
        print(success)
        return 0
    for marker in markers: print(marker)
    print("Dedicated KVM acceptance did not produce one verified success marker")
    return 1

def main(argv):
    if len(argv)<3 or argv[0] not in SPECS or argv[1]!="--":
        print("Dedicated KVM acceptance refused invalid gate input")
        return 1
    return run(argv[0],argv[2:])

if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))
