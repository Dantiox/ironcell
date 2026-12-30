# SPDX-License-Identifier: AGPL-3.0-only
# Only fixed expected Linux capability masks are accepted.
BEGIN {
    if (("x" expected) != "x0000000000000000" && ("x" expected) != "x0000000000000400")
        failed = 1
}
$1 == "CapEff:" || $1 == "CapPrm:" || $1 == "CapBnd:" {
    if (NF != 2 || ("x" $2) != ("x" expected) || seen[$1]++)
        failed = 1
    caps++
}
$1 == "NoNewPrivs:" {
    if (NF != 2 || ("x" $2) != "x1" || nnp++)
        failed = 1
}
$1 == "Seccomp:" {
    if (NF != 2 || ("x" $2) != "x2" || seccomp++)
        failed = 1
}
$1 == "Seccomp_filters:" {
    if (NF != 2 || $2 !~ /^[1-9][0-9]*$/ || filters++)
        failed = 1
}
END {
    # The pinned modern kernel must expose both. Do not silently claim
    # filter-count verification if a different kernel hides the field.
    if (failed || caps != 3 || nnp != 1 || seccomp != 1 || filters != 1)
        exit 1
}
