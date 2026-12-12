#!/usr/bin/env bash
set -euo pipefail

# Ubuntu 26.04 runners may have only the Microsoft apt feed configured.
# musl-tools is published in Ubuntu's Universe component, so add the official
# Ubuntu archive feed only when the current package indexes cannot see it.
if ! command -v musl-gcc >/dev/null 2>&1; then
    command -v apt-get >/dev/null 2>&1 || {
        echo "musl-gcc is missing and apt-get is unavailable; install musl-tools." >&2
        exit 1
    }

    if ! apt-cache show musl-tools >/dev/null 2>&1; then
        # shellcheck disable=SC1091
        source /etc/os-release
        if [[ "${ID:-}" != "ubuntu" || -z "${VERSION_CODENAME:-}" ]]; then
            echo "musl-tools is unavailable from configured package feeds." >&2
            exit 1
        fi

        signing=""
        if [[ -r /usr/share/keyrings/ubuntu-archive-keyring.gpg ]]; then
            signing="[signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg]"
        fi
        source_list=/etc/apt/sources.list.d/ubuntu-musl-universe.list
        {
            echo "deb ${signing} http://archive.ubuntu.com/ubuntu ${VERSION_CODENAME} main universe"
            echo "deb ${signing} http://archive.ubuntu.com/ubuntu ${VERSION_CODENAME}-updates main universe"
            echo "deb ${signing} http://security.ubuntu.com/ubuntu ${VERSION_CODENAME}-security main universe"
        } | if [[ "$EUID" -eq 0 ]]; then
            tee "$source_list" >/dev/null
        else
            sudo tee "$source_list" >/dev/null
        fi
    fi

    if [[ "$EUID" -eq 0 ]]; then
        apt-get -o APT::Architecture-Variants= update
        apt-get -o APT::Architecture-Variants= install -y musl-tools
    else
        sudo apt-get -o APT::Architecture-Variants= update
        sudo apt-get -o APT::Architecture-Variants= install -y musl-tools
    fi
fi

command -v musl-gcc >/dev/null 2>&1 || {
    echo "musl-tools installation completed but musl-gcc is still unavailable." >&2
    exit 1
}
