# SPDX-License-Identifier: AGPL-3.0-only
# Mountinfo field 6 is per-mount options (not superblock options).
# A readonly bind may still have rw superblock options after the separator.
function readonly(options,    parts,n,i,ro,rw) {
    n = split(options, parts, ",")
    for (i = 1; i <= n; i++) {
        if (parts[i] == "ro") ro++
        if (parts[i] == "rw") rw++
    }
    return ro == 1 && rw == 0
}
function relevant(path, base) {
    return path == base || index(path, base "/") == 1
}
{
    if (!relevant($5, "/proc/sys") && !relevant($5, "/sys/fs/cgroup"))
        next
    sep = 0
    for (i = 7; i <= NF; i++) {
        if ($i == "-") {
            if (sep) failed = 1
            sep = i
        }
    }
    if (!sep || sep + 3 != NF || !readonly($6))
        failed = 1
    if ($5 == "/proc/sys") {
        proc_count++
        if ($(sep + 1) != "proc") failed = 1
    }
    if ($5 == "/sys/fs/cgroup") {
        cgroup_count++
        if ($(sep + 1) != "cgroup2") failed = 1
    }
}
END {
    # Stacked mounts are ambiguous; never accept one ro record hiding rw.
    if (failed || proc_count != 1 || cgroup_count != 1)
        exit 1
}
