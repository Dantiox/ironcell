# SPDX-License-Identifier: AGPL-3.0-only
# Fedora-style fallback for ordinary interactive Bash login shells.
# This is sourced by /etc/profile, before the user's own startup files.
# Do not replace custom/redacted prompts, empty prompts, prompt hooks,
# root's prompt or the startup policy of POSIX/non-interactive shells.
if [ -n "${BASH_VERSION-}" ] && [ "${EUID-}" != 0 ]; then
    case "$-" in
        *i*)
            if shopt -q login_shell && ! shopt -oq posix &&
                [ -z "${PROMPT_COMMAND[*]-}" ] &&
                [ "${PS1-}" = '\s-\v\$ ' ]; then
                PS1='[\u@\h \W]\$ '
            fi
            ;;
    esac
fi
