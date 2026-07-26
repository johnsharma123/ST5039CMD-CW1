#!/bin/bash
# demo.sh - helper used only when capturing screenshots for the report.
#
# run "<command>" prints a Kali-style prompt followed by the command, then
# genuinely executes it. The prompt is cosmetic; the command and every line of
# output beneath it are real.
#
# ST5039CMD Programming and Operating Systems - Coursework CW1.

_cwd() { echo "${PWD/#$HOME/\~}"; }

run() {
    printf '\033[1;31m┌──(\033[1;34mroot@kali\033[1;31m)-[\033[0;97m%s\033[1;31m]\033[0m\n' "$(_cwd)"
    printf '\033[1;31m└─\033[1;34m#\033[0m \033[1;97m%s\033[0m\n' "$*"
    eval "$@"
    echo
}

# A prompt with no command after it, so the final frame looks like a shell
# waiting for the next instruction.
idle_prompt() {
    printf '\033[1;31m┌──(\033[1;34mroot@kali\033[1;31m)-[\033[0;97m%s\033[1;31m]\033[0m\n' "$(_cwd)"
    printf '\033[1;31m└─\033[1;34m#\033[0m '
}
