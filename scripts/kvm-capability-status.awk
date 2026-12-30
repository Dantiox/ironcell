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
END {
    if (failed || caps != 3 || nnp != 1)
        exit 1
}
