#!/bin/sh
# Visual Key Protocol (img-pgp) installer
#
# Pipe to a shell:
#   curl -fsSL https://raw.githubusercontent.com/SimiaCryptus/img-pgp/main/install.sh | sh
#
# Environment variables:
#   IMG_PGP_VERSION      Pin a specific release tag (e.g. v0.1.0). Defaults to latest.
#   IMG_PGP_INSTALL_DIR  Installation directory. Defaults to ${XDG_BIN_HOME:-$HOME/.local/bin}.
#   IMG_PGP_REPO         GitHub owner/repo. Defaults to SimiaCryptus/img-pgp.
#   IMG_PGP_SKIP_VERIFY  Set to 1 to skip SHA-256 checksum verification.
#   IMG_PGP_LOCAL        Set to 1 to force local cargo build, 0 to force remote download.
#   GITHUB_TOKEN         Optional GitHub token for API fallback requests.

_vkp_log() {
    printf '%s\n' "img-pgp: $*"
}

_vkp_err() {
    printf '%s\n' "img-pgp: error: $*" >&2
}

_vkp_have() {
    command -v "$1" >/dev/null 2>&1
}

_vkp_usage() {
    cat <<'EOF'
Usage: install.sh [OPTIONS]

Install the Visual Key Protocol (img-pgp) CLI binary for this OS and architecture.

Options:
  --local               Build and install img-pgp from the local workspace (auto inside repo)
  --remote              Force downloading a prebuilt GitHub release even inside a local checkout
  --version <tag>       Install a specific release tag (e.g. v0.1.0; implies --remote)
  --install-dir <dir>   Target directory for the binary (default: ~/.local/bin)
  --repo <owner/repo>   GitHub repository (default: SimiaCryptus/img-pgp)
  --skip-verify         Skip SHA-256 checksum verification
  -h, --help            Show this help message
EOF
}

_vkp_detect_target() {
    _vkp_os="$(uname -s 2>/dev/null)" || return 1
    _vkp_arch="$(uname -m 2>/dev/null)" || return 1

    if [ "$_vkp_os" = "Darwin" ] && [ "$_vkp_arch" = "x86_64" ]; then
        if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || printf '0')" = "1" ]; then
            _vkp_arch="arm64"
        fi
    fi

    case "$_vkp_arch" in
        x86_64|amd64) _vkp_arch_norm="x86_64" ;;
        aarch64|arm64) _vkp_arch_norm="aarch64" ;;
        *)
            _vkp_err "unsupported architecture: ${_vkp_arch} (OS: ${_vkp_os})"
            return 1
            ;;
    esac

    case "$_vkp_os" in
        Linux)
            _vkp_target="${_vkp_arch_norm}-unknown-linux-gnu"
            _vkp_archive_ext="tar.gz"
            _vkp_bin_ext=""
            ;;
        Darwin)
            _vkp_target="${_vkp_arch_norm}-apple-darwin"
            _vkp_archive_ext="tar.gz"
            _vkp_bin_ext=""
            ;;
        MINGW*|MSYS*|CYGWIN*)
            if [ "$_vkp_arch_norm" != "x86_64" ]; then
                _vkp_err "unsupported Windows architecture: ${_vkp_arch}"
                return 1
            fi
            _vkp_target="x86_64-pc-windows-msvc"
            _vkp_archive_ext="zip"
            _vkp_bin_ext=".exe"
            ;;
        *)
            _vkp_err "unsupported operating system: ${_vkp_os}"
            return 1
            ;;
    esac
    return 0
}

_vkp_download() {
    if _vkp_have curl; then
        curl -fsSL --retry 3 "$1" -o "$2"
    elif _vkp_have wget; then
        wget -qO "$2" "$1"
    else
        _vkp_err "either curl or wget is required to download releases"
        return 1
    fi
}

_vkp_resolve_latest_version() {
    _vkp_latest_url="https://github.com/${_vkp_repo}/releases/latest"
    _vkp_tag=""

    if _vkp_have curl; then
        _vkp_effective="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$_vkp_latest_url" 2>/dev/null || true)"
        case "$_vkp_effective" in
            */releases/tag/*)
                _vkp_tag="${_vkp_effective##*/releases/tag/}"
                _vkp_tag="${_vkp_tag%%\?*}"
                _vkp_tag="${_vkp_tag%%#*}"
                ;;
        esac
    fi

    if [ -z "$_vkp_tag" ]; then
        _vkp_api_url="https://api.github.com/repos/${_vkp_repo}/releases/latest"
        _vkp_api_json=""
        if _vkp_have curl; then
            if [ -n "${GITHUB_TOKEN:-}" ]; then
                _vkp_api_json="$(curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" -H "Accept: application/vnd.github+json" "$_vkp_api_url" 2>/dev/null || true)"
            else
                _vkp_api_json="$(curl -fsSL -H "Accept: application/vnd.github+json" "$_vkp_api_url" 2>/dev/null || true)"
            fi
        elif _vkp_have wget; then
            _vkp_api_json="$(wget -qO- --header="Accept: application/vnd.github+json" "$_vkp_api_url" 2>/dev/null || true)"
        fi
        _vkp_tag="$(printf '%s\n' "$_vkp_api_json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    fi

    if [ -z "$_vkp_tag" ]; then
        _vkp_err "could not determine latest release for ${_vkp_repo}; set IMG_PGP_VERSION or build from source"
        return 1
    fi
    _vkp_version="$_vkp_tag"
    return 0
}

_vkp_sha256() {
    if _vkp_have sha256sum; then
        sha256sum "$1" | awk '{print $1}'
    elif _vkp_have shasum; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif _vkp_have openssl; then
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    else
        return 1
    fi
}

_vkp_verify_checksum() {
    _vkp_archive_path="$1"
    _vkp_archive_name="$2"
    _vkp_sums_path="$3"

    if [ "$_vkp_skip_verify" = "1" ] || [ ! -f "$_vkp_sums_path" ]; then
        return 0
    fi
    _vkp_expected="$(awk -v name="$_vkp_archive_name" '$2 == name || $2 == "*" name {print $1; exit}' "$_vkp_sums_path")"
    if [ -z "$_vkp_expected" ]; then
        return 0
    fi
    _vkp_actual="$(_vkp_sha256 "$_vkp_archive_path" 2>/dev/null || true)"
    if [ -n "$_vkp_actual" ] && [ "$_vkp_actual" != "$_vkp_expected" ]; then
        _vkp_err "SHA-256 mismatch for ${_vkp_archive_name} (expected ${_vkp_expected}, got ${_vkp_actual})"
        return 1
    fi
    _vkp_log "verified SHA-256 checksum"
    return 0
}

_vkp_install_bin() {
    mkdir -p "$_vkp_install_dir" || return 1
    if _vkp_have install; then
        install -m 755 "$1" "${_vkp_install_dir}/$2"
    else
        cp "$1" "${_vkp_install_dir}/$2" && chmod 755 "${_vkp_install_dir}/$2"
    fi
}

_vkp_cleanup() {
    if [ -n "${_vkp_tmpdir:-}" ] && [ -d "${_vkp_tmpdir}" ]; then
        rm -rf "$_vkp_tmpdir"
    fi
}

img_pgp_install() {
    _vkp_repo="${IMG_PGP_REPO:-SimiaCryptus/img-pgp}"
    _vkp_version="${IMG_PGP_VERSION:-}"
    _vkp_install_dir="${IMG_PGP_INSTALL_DIR:-${XDG_BIN_HOME:-${HOME}/.local/bin}}"
    _vkp_skip_verify="${IMG_PGP_SKIP_VERIFY:-0}"
    _vkp_local_mode="${IMG_PGP_LOCAL:-auto}"
    _vkp_tmpdir=""

    while [ $# -gt 0 ]; do
        case "$1" in
            --local) _vkp_local_mode="1"; shift ;;
            --remote) _vkp_local_mode="0"; shift ;;
            --version) _vkp_version="$2"; _vkp_local_mode="0"; shift 2 ;;
            --install-dir) _vkp_install_dir="$2"; shift 2 ;;
            --repo) _vkp_repo="$2"; shift 2 ;;
            --skip-verify) _vkp_skip_verify="1"; shift ;;
            -h|--help) _vkp_usage; return 0 ;;
            *) _vkp_err "unknown option: $1"; return 1 ;;
        esac
    done

    _vkp_detect_target || return 1

    if [ "$_vkp_local_mode" = "auto" ]; then
        if [ -z "$_vkp_version" ] && [ -f "./Cargo.toml" ] && [ -f "./crates/vkp-cli/Cargo.toml" ] && _vkp_have cargo; then
            _vkp_local_mode="1"
        else
            _vkp_local_mode="0"
        fi
    fi

    _vkp_bin_name="img-pgp${_vkp_bin_ext}"

    if [ "$_vkp_local_mode" = "1" ]; then
        _vkp_log "building local release binary (${_vkp_bin_name})..."
        cargo build --release -p vkp-cli --bin img-pgp || return 1
        _vkp_install_bin "./target/release/${_vkp_bin_name}" "$_vkp_bin_name" || return 1
        _vkp_log "installed local build (${_vkp_bin_name}) to ${_vkp_install_dir}"
        return 0
    fi

    if [ -z "$_vkp_version" ]; then
        _vkp_log "resolving latest release from ${_vkp_repo}..."
        _vkp_resolve_latest_version || return 1
    else
        case "$_vkp_version" in
            v*) ;;
            *) _vkp_version="v${_vkp_version}" ;;
        esac
    fi

    _vkp_stage_name="img-pgp-${_vkp_version}-${_vkp_target}"
    _vkp_archive_name="${_vkp_stage_name}.${_vkp_archive_ext}"
    _vkp_base_url="https://github.com/${_vkp_repo}/releases/download/${_vkp_version}"
    _vkp_tmpdir="$(mktemp -d 2>/dev/null || mktemp -d -t img-pgp)" || return 1

    _vkp_log "downloading ${_vkp_archive_name}..."
    if ! _vkp_download "${_vkp_base_url}/${_vkp_archive_name}" "${_vkp_tmpdir}/${_vkp_archive_name}"; then
        _vkp_err "failed to download ${_vkp_base_url}/${_vkp_archive_name}"
        _vkp_cleanup
        return 1
    fi

    if [ "$_vkp_skip_verify" != "1" ]; then
        _vkp_download "${_vkp_base_url}/SHA256SUMS.txt" "${_vkp_tmpdir}/SHA256SUMS.txt" 2>/dev/null || true
        if ! _vkp_verify_checksum "${_vkp_tmpdir}/${_vkp_archive_name}" "$_vkp_archive_name" "${_vkp_tmpdir}/SHA256SUMS.txt"; then
            _vkp_cleanup
            return 1
        fi
    fi

    mkdir -p "${_vkp_tmpdir}/extract"
    if [ "$_vkp_archive_ext" = "zip" ]; then
        unzip -q "${_vkp_tmpdir}/${_vkp_archive_name}" -d "${_vkp_tmpdir}/extract" || { _vkp_cleanup; return 1; }
    else
        tar -xzf "${_vkp_tmpdir}/${_vkp_archive_name}" -C "${_vkp_tmpdir}/extract" || { _vkp_cleanup; return 1; }
    fi

    _vkp_stage_dir="${_vkp_tmpdir}/extract/${_vkp_stage_name}"
    [ -d "$_vkp_stage_dir" ] || _vkp_stage_dir="${_vkp_tmpdir}/extract"

    _vkp_install_bin "${_vkp_stage_dir}/${_vkp_bin_name}" "$_vkp_bin_name" || { _vkp_cleanup; return 1; }
    _vkp_log "installed ${_vkp_version} (${_vkp_bin_name}) to ${_vkp_install_dir}"
    _vkp_cleanup
    return 0
}

img_pgp_install "$@"
