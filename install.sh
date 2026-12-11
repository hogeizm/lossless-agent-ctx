#!/usr/bin/env bash
set -euo pipefail

BIN_NAME="lossless-agent-ctx"
CUR_UID="$(id -u)"
CUR_USER="$(id -un)"
OS_NAME="$(uname -s 2>/dev/null || printf 'unknown')"

reject_newline_path() {
  local p="$1"
  local label="${2:-path}"
  local nl=$'\n'
  case "$p" in
    *"$nl"*)
      printf 'error: refusing %s containing newline character\n' "$label" >&2
      exit 1
      ;;
  esac
}

PATH_DIRNAME_OUT=""
path_dirname() {
  local p="$1"
  while :; do
    case "$p" in
      "/")
        PATH_DIRNAME_OUT="/"
        return 0
        ;;
      */) p="${p%/}" ;;
      *) break ;;
    esac
  done
  case "$p" in
    */*)
      local d="${p%/*}"
      [ -z "$d" ] && d="/"
      PATH_DIRNAME_OUT="$d"
      ;;
    *)
      PATH_DIRNAME_OUT="."
      ;;
  esac
}

PATH_BASENAME_OUT=""
path_basename() {
  local p="$1"
  while :; do
    case "$p" in
      "/")
        PATH_BASENAME_OUT="/"
        return 0
        ;;
      */) p="${p%/}" ;;
      *) break ;;
    esac
  done
  PATH_BASENAME_OUT="${p##*/}"
}

SAFE_PWD_OUT=""
safe_pwd_p() {
  local raw=""
  if [ "$#" -ge 1 ] && [ -n "$1" ]; then
    raw="$(CDPATH='' cd -P -- "$1" && pwd -P; printf 'x')"
  else
    raw="$(pwd -P; printf 'x')"
  fi
  raw="${raw%x}"
  local nl=$'\n'
  if [ "${raw%"$nl"}" = "$raw" ]; then
    printf 'error: unexpected pwd -P output without trailing newline\n' >&2
    exit 1
  fi
  local phys="${raw%"$nl"}"
  reject_newline_path "$phys" "physical directory path"
  SAFE_PWD_OUT="$phys"
}

reject_newline_path "$0" "installer path"
path_dirname "$0"
safe_pwd_p "$PATH_DIRNAME_OUT"
SCRIPT_DIR="$SAFE_PWD_OUT"

DRY_RUN=0
ASSUME_YES=0
SKIP_BUILD=0
BINARY_OVERRIDE=""
INSTALL_PATH_ARG=""
AGENTS_CSV="claude,codex,antigravity"

TMP_STAGE_DIR=""
TMP_BUILD_DIR=""
cleanup() {
  if [ -n "${TMP_STAGE_DIR:-}" ] && [ -d "$TMP_STAGE_DIR" ]; then
    rm -rf -- "$TMP_STAGE_DIR"
  fi
  if [ -n "${TMP_BUILD_DIR:-}" ] && [ -d "$TMP_BUILD_DIR" ]; then
    rm -rf -- "$TMP_BUILD_DIR"
  fi
}
trap cleanup EXIT

usage() {
  cat <<EOF
${BIN_NAME} interactive installer

USAGE:
  ./install.sh [OPTIONS]

OPTIONS:
  -h, --help                Show this help message and exit
  --dry-run                 Preview all actions without writing binary or config files
  --yes                     Accept default paths and confirmations non-interactively
  --binary <PATH>           Use an existing prebuilt binary instead of running cargo build
  --skip-build              Skip cargo build (use Cargo target release binary or installed binary)
  --install-path <PATH>     Default binary destination (directory or .../${BIN_NAME}; default: ~/.local/bin/${BIN_NAME})
  --agents <csv>            Comma-separated agents to configure (default: claude,codex,antigravity)

INTERACTIVE DEFAULTS:
  - Press Enter at any prompt to accept the displayed default.
  - Enter a custom path (supports ~/) to override the binary or agent config target.
  - Enter 'skip' or 's' at an agent prompt to skip configuring that agent.
  - Every config file change is previewed with --dry-run and requires [Y/n] approval.
EOF
}

trim_ws() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

expand_tilde() {
  local p="$1"
  local rest=""
  # shellcheck disable=SC2088
  case "$p" in
    "~") printf '%s' "$HOME" ;;
    "~/"*)
      rest="${p#"~/"}"
      while :; do
        case "$rest" in
          /*) rest="${rest#/}" ;;
          *) break ;;
        esac
      done
      if [ -z "$rest" ]; then
        printf '%s' "$HOME"
      else
        printf '%s/%s' "${HOME%/}" "$rest"
      fi
      ;;
    *) printf '%s' "$p" ;;
  esac
}

# Resolve any relative or absolute path to a canonical physical absolute path.
# Relative paths (including `.//bin/...`) always retain their components under
# physical `$PWD` instead of stripping leading `./`. Uses `safe_pwd_p` and
# pure-shell `path_dirname`/`path_basename` so trailing newlines are never
# silently stripped by command substitution.
resolve_abs_path() {
  local p="$1"
  if [ -z "$p" ]; then
    printf ''
    return 0
  fi
  reject_newline_path "$p" "path"
  case "$p" in
    /*) ;;
    *)
      safe_pwd_p
      p="${SAFE_PWD_OUT}/${p}"
      ;;
  esac
  if [ -d "$p" ]; then
    safe_pwd_p "$p"
    printf '%s' "$SAFE_PWD_OUT"
    return 0
  fi
  local cur="$p"
  local suffix=""
  local base=""
  local next=""
  while [ ! -d "$cur" ]; do
    path_basename "$cur"
    base="$PATH_BASENAME_OUT"
    path_dirname "$cur"
    next="$PATH_DIRNAME_OUT"
    if [ -z "$suffix" ]; then
      suffix="$base"
    else
      suffix="${base}/${suffix}"
    fi
    if [ "$next" = "$cur" ]; then
      break
    fi
    cur="$next"
  done
  local phys_base="$cur"
  if [ -d "$cur" ]; then
    safe_pwd_p "$cur"
    phys_base="$SAFE_PWD_OUT"
  fi
  if [ -z "$suffix" ]; then
    printf '%s' "$phys_base"
  elif [ "$phys_base" = "/" ]; then
    printf '/%s' "$suffix"
  else
    printf '%s/%s' "${phys_base%/}" "$suffix"
  fi
}

# Print "<uid> <gid> <octal_mode>" (e.g. "501 20 0755" or "0 0 1777")
# compatibly across GNU Linux (`stat -c`) and macOS/BSD (`stat -f`).
stat_uid_gid_mode() {
  local p="$1"
  local out=""
  if out="$(stat -c '%u %g %a' -- "$p" 2>/dev/null)"; then
    printf '%s' "$out"
    return 0
  fi
  if out="$(stat -f '%u %g %Mp%Lp' -- "$p" 2>/dev/null)"; then
    printf '%s' "$out"
    return 0
  fi
  return 1
}

is_standard_sticky_tmp_dir() {
  case "$1" in
    /tmp|/private/tmp|/var/tmp|/private/var/tmp) return 0 ;;
    *) return 1 ;;
  esac
}

# Inspect extended ACLs when `ls -ld` indicates `+` on a path.
# Allows harmless `deny` entries (e.g. macOS `group:everyone deny delete` on $HOME)
# and owner/root entries; rejects third-party write/modify/delete grants or
# uninspectable ACLs (fail-closed).
check_path_acl() {
  local p="$1"
  local role="$2"
  local mode_str=""
  # shellcheck disable=SC2012
  mode_str="$(LC_ALL=C ls -ld -- "$p" 2>/dev/null | awk '{print $1}')"
  case "$mode_str" in
    *+) ;;
    *) return 0 ;;
  esac

  if [ "$OS_NAME" = "Darwin" ]; then
    local acl_lines=""
    # shellcheck disable=SC2012
    if ! acl_lines="$(LC_ALL=C ls -led -- "$p" 2>/dev/null | sed 1d)"; then
      printf 'error: unable to inspect extended ACL on %s (%s)\n' "$p" "$role" >&2
      exit 1
    fi
    if [ -z "$acl_lines" ]; then
      printf 'error: path %s (%s) reports an extended ACL (+) but no entries could be read\n' "$p" "$role" >&2
      exit 1
    fi
    local bad_entry=""
    if ! bad_entry="$(printf '%s\n' "$acl_lines" | awk -v cur_user="$CUR_USER" '
      BEGIN { bad = 0 }
      /^[[:space:]]*[0-9]+:/ {
        if (bad) next
        line = $0
        sub(/^[[:space:]]*[0-9]+:[[:space:]]*/, "", line)
        n = split(line, toks, /[[:space:]]+/)
        if (n < 3) next
        principal = toks[1]
        action = ""
        perms = ""
        for (i = 2; i <= n; i++) {
          if (toks[i] == "allow" || toks[i] == "deny") {
            action = toks[i]
            if (i + 1 <= n) perms = toks[i + 1]
            break
          }
        }
        if (action != "allow") next
        if (principal == ("user:" cur_user) || principal == "user:root") next
        m = split(perms, plist, ",")
        for (j = 1; j <= m; j++) {
          r = plist[j]
          if (r == "write" || r == "append" || r == "delete" ||
              r == "add_file" || r == "add_subdirectory" || r == "delete_child" ||
              r == "writeattr" || r == "writeextattr" || r == "writesecurity" ||
              r == "chown" || r == "write_data" || r == "append_data" ||
              r == "write_xattr" || r == "write_attributes" || r == "write_acl" ||
              r == "write_owner" || r == "all") {
            print principal " allow " perms
            bad = 1
            break
          }
        }
      }
      END { exit bad }
    ')"; then
      printf 'error: refusing %s with third-party writable ACL (%s): %s\n' \
        "$role" "${bad_entry:-unknown}" "$p" >&2
      exit 1
    fi
    return 0
  fi

  # Linux / POSIX getfacl inspection (fail-closed if getfacl is unavailable).
  if ! command -v getfacl >/dev/null 2>&1; then
    printf 'error: path %s (%s) has an extended ACL (+) but getfacl is unavailable to verify it\n' \
      "$p" "$role" >&2
    exit 1
  fi
  local acl_lines=""
  if ! acl_lines="$(LC_ALL=C getfacl -p -c -- "$p" 2>/dev/null)"; then
    printf 'error: unable to inspect extended ACL via getfacl on %s (%s)\n' "$p" "$role" >&2
    exit 1
  fi
  if [ -z "$acl_lines" ]; then
    printf 'error: path %s (%s) reports an extended ACL (+) but getfacl returned no entries\n' \
      "$p" "$role" >&2
    exit 1
  fi
  local bad_entry=""
  if ! bad_entry="$(printf '%s\n' "$acl_lines" | awk -v cur_user="$CUR_USER" '
    BEGIN { bad = 0 }
    /^[[:space:]]*$/ || /^[[:space:]]*#/ || /^default:/ { next }
    {
      if (bad) next
      line = $0
      eff = ""
      if (match(line, /#effective:[rwx-]+/)) {
        eff = substr(line, RSTART + 11, RLENGTH - 11)
      }
      sub(/[[:space:]]*#.*$/, "", line)
      n = split(line, f, ":")
      if (n < 3) next
      kind = f[1]
      who = f[2]
      perms = (eff != "") ? eff : f[3]
      if (kind == "mask") next
      if (kind == "user" && (who == "" || who == cur_user || who == "root")) next
      if (kind == "group" && (who == "" || who == "root")) next
      if (index(perms, "w") > 0) {
        print kind ":" who ":" perms
        bad = 1
      }
    }
    END { exit bad }
  ')"; then
    printf 'error: refusing %s with third-party writable ACL (%s): %s\n' \
      "$role" "${bad_entry:-unknown}" "$p" >&2
    exit 1
  fi
}

check_symlink_owner() {
  local p="$1"
  local meta=""
  if ! meta="$(stat_uid_gid_mode "$p")"; then
    printf 'error: failed to stat symlink %s for trust check\n' "$p" >&2
    exit 1
  fi
  local uid gid mode_oct
  read -r uid gid mode_oct <<EOF
$meta
EOF
  if [ "$uid" -ne "$CUR_UID" ] && [ "$uid" -ne 0 ]; then
    printf 'error: refusing untrusted symlink owned by uid %s (expected %s or 0): %s\n' \
      "$uid" "$CUR_UID" "$p" >&2
    exit 1
  fi
}

# Verify ownership, POSIX mode bits, and extended ACLs of a path (`target_file`,
# `target_dir`, or `ancestor_dir`).
check_path_trust() {
  local p="$1"
  local role="$2"
  local meta=""
  if ! meta="$(stat_uid_gid_mode "$p")"; then
    printf 'error: failed to stat %s for trust check\n' "$p" >&2
    exit 1
  fi
  local uid gid mode_oct
  read -r uid gid mode_oct <<EOF
$meta
EOF
  local mode_num=$((8#$mode_oct))
  local is_ww=0
  local is_gw=0
  local is_sticky=0
  [ $((mode_num & 0002)) -ne 0 ] && is_ww=1
  [ $((mode_num & 0020)) -ne 0 ] && is_gw=1
  [ $((mode_num & 01000)) -ne 0 ] && is_sticky=1

  if [ "$uid" -ne "$CUR_UID" ] && [ "$uid" -ne 0 ]; then
    printf 'error: refusing untrusted %s owned by uid %s (expected %s or 0): %s\n' \
      "$role" "$uid" "$CUR_UID" "$p" >&2
    exit 1
  fi

  case "$role" in
    target_file|target_dir)
      if [ "$is_ww" -eq 1 ]; then
        printf 'error: refusing world-writable %s (mode %s): %s\n' "$role" "$mode_oct" "$p" >&2
        exit 1
      fi
      if [ "$is_gw" -eq 1 ]; then
        printf 'error: refusing group-writable %s (mode %s, gid %s): %s\n' \
          "$role" "$mode_oct" "$gid" "$p" >&2
        exit 1
      fi
      ;;
    ancestor_dir)
      if [ "$is_ww" -eq 1 ]; then
        if ! { [ "$uid" -eq 0 ] && [ "$is_sticky" -eq 1 ] && is_standard_sticky_tmp_dir "$p"; }; then
          printf 'error: refusing untrusted world-writable ancestor directory (mode %s, uid %s): %s\n' \
            "$mode_oct" "$uid" "$p" >&2
          exit 1
        fi
      fi
      if [ "$is_gw" -eq 1 ]; then
        if ! { [ "$uid" -eq 0 ] && [ "$is_sticky" -eq 1 ] && is_standard_sticky_tmp_dir "$p"; }; then
          printf 'error: refusing untrusted group-writable ancestor directory (mode %s, gid %s): %s\n' \
            "$mode_oct" "$gid" "$p" >&2
          exit 1
        fi
      fi
      ;;
  esac

  check_path_acl "$p" "$role"
}

# Walk from `dir` (or its deepest existing ancestor) up to `/`, validating every
# directory's ownership, POSIX permissions, and extended ACLs.
validate_dir_chain_trust() {
  local dir="$1"
  local leaf_role="${2:-target_dir}"
  reject_newline_path "$dir" "directory path"
  local cur="$dir"
  local next=""
  while [ ! -e "$cur" ] && [ ! -L "$cur" ]; do
    path_dirname "$cur"
    next="$PATH_DIRNAME_OUT"
    [ "$next" = "$cur" ] && break
    cur="$next"
  done
  if [ -L "$cur" ]; then
    printf 'error: refusing to use symlink directory: %s\n' "$cur" >&2
    exit 1
  fi
  if [ ! -d "$cur" ]; then
    printf 'error: parent path is not a directory: %s\n' "$cur" >&2
    exit 1
  fi
  check_path_trust "$cur" "$leaf_role"
  while [ "$cur" != "/" ]; do
    path_dirname "$cur"
    next="$PATH_DIRNAME_OUT"
    [ "$next" = "$cur" ] && break
    cur="$next"
    check_path_trust "$cur" "ancestor_dir"
  done
}

make_abs_uncollapsed() {
  local p="$1"
  reject_newline_path "$p" "path"
  case "$p" in
    /*) printf '%s' "$p" ;;
    *)
      safe_pwd_p
      printf '%s/%s' "$SAFE_PWD_OUT" "$p"
      ;;
  esac
}

# Validate an executable path by walking EVERY component from `/` left-to-right.
# Whenever ANY component (intermediate directory OR final file) is a symlink,
# checks its owner, expands the symlink target (preserving any trailing newlines
# and rejecting newline-containing targets), and restarts validation from `/`
# (up to 40 total symlink hops to reject circular links).
validate_executable_trust() {
  local orig="$1"
  reject_newline_path "$orig" "binary path"
  local cur
  cur="$(make_abs_uncollapsed "$orig")"
  local hops=0

  while :; do
    check_path_trust "/" "ancestor_dir"

    local -a comps=()
    local rest="${cur#/}"
    local seg=""
    while [ -n "$rest" ]; do
      case "$rest" in
        */*)
          seg="${rest%%/*}"
          rest="${rest#*/}"
          ;;
        *)
          seg="$rest"
          rest=""
          ;;
      esac
      case "$seg" in
        ""|".") continue ;;
        *) comps+=("$seg") ;;
      esac
    done

    local n="${#comps[@]}"
    if [ "$n" -eq 0 ]; then
      printf 'error: binary path must not be root directory: %s\n' "$orig" >&2
      exit 1
    fi

    local prefix=""
    local restarted=0
    local idx=0
    while [ "$idx" -lt "$n" ]; do
      seg="${comps[$idx]}"
      local is_last=0
      [ "$idx" -eq $((n - 1)) ] && is_last=1

      if [ "$seg" = ".." ]; then
        if [ -n "$prefix" ]; then
          path_dirname "$prefix"
          prefix="$PATH_DIRNAME_OUT"
          [ "$prefix" = "/" ] && prefix=""
        fi
        idx=$((idx + 1))
        continue
      fi

      local candidate="${prefix}/${seg}"
      local parent_dir="${prefix:-/}"

      if [ -L "$candidate" ]; then
        check_symlink_owner "$candidate"
        hops=$((hops + 1))
        if [ "$hops" -gt 40 ]; then
          printf 'error: too many symlink levels (possible loop) resolving %s\n' "$orig" >&2
          exit 1
        fi
        local raw_link link_target
        raw_link="$(readlink -n -- "$candidate"; printf 'x')"
        link_target="${raw_link%x}"
        reject_newline_path "$link_target" "symlink target of ${candidate}"

        local tail_suffix=""
        local j=$((idx + 1))
        while [ "$j" -lt "$n" ]; do
          if [ -z "$tail_suffix" ]; then
            tail_suffix="${comps[$j]}"
          else
            tail_suffix="${tail_suffix}/${comps[$j]}"
          fi
          j=$((j + 1))
        done

        local expanded_target=""
        case "$link_target" in
          /*) expanded_target="$link_target" ;;
          *)
            if [ "$parent_dir" = "/" ]; then
              expanded_target="/${link_target}"
            else
              expanded_target="${parent_dir}/${link_target}"
            fi
            ;;
        esac

        if [ -n "$tail_suffix" ]; then
          cur="${expanded_target%/}/${tail_suffix}"
        else
          cur="$expanded_target"
        fi
        restarted=1
        break
      fi

      if [ "$is_last" -eq 1 ]; then
        check_path_trust "$parent_dir" "target_dir"
        if [ ! -f "$candidate" ] || [ ! -x "$candidate" ]; then
          printf 'error: binary target is not an executable regular file: %s\n' "$candidate" >&2
          exit 1
        fi
        check_path_trust "$candidate" "target_file"
        return 0
      else
        if [ ! -d "$candidate" ]; then
          printf 'error: path component is not a directory: %s\n' "$candidate" >&2
          exit 1
        fi
        check_path_trust "$candidate" "ancestor_dir"
        prefix="$candidate"
      fi

      idx=$((idx + 1))
    done

    if [ "$restarted" -eq 0 ]; then
      printf 'error: binary target is not an executable regular file: %s\n' "$orig" >&2
      exit 1
    fi
  done
}

# Reject untrusted install parent directories (symlinks) BEFORE `resolve_abs_path`
# dereferences symlinks.
validate_raw_binary_parent() {
  local raw="$1"
  local had_trailing_slash=0
  case "$raw" in
    */) had_trailing_slash=1 ;;
  esac
  local expanded
  expanded="$(expand_tilde "$raw")"
  if [ -z "$expanded" ]; then
    return 0
  fi
  local stripped="${expanded%/}"
  [ -z "$stripped" ] && stripped="/"

  if [ "$had_trailing_slash" -eq 1 ] || [ -d "$expanded" ] || [ -L "$stripped" ]; then
    if [ -L "$stripped" ] && { [ "$had_trailing_slash" -eq 1 ] || [ -d "$stripped" ]; }; then
      printf 'error: refusing to install binary into symlink directory: %s\n' "$stripped" >&2
      exit 1
    fi
  else
    local raw_parent
    path_dirname "$expanded"
    raw_parent="$PATH_DIRNAME_OUT"
    if [ -L "$raw_parent" ]; then
      printf 'error: refusing to install binary into symlink parent directory: %s\n' "$raw_parent" >&2
      exit 1
    fi
  fi
}

resolve_binary_target() {
  local raw="$1"
  local had_trailing_slash=0
  case "$raw" in
    */) had_trailing_slash=1 ;;
  esac
  local expanded
  expanded="$(expand_tilde "$raw")"
  if [ -z "$expanded" ]; then
    printf ''
    return 0
  fi
  local resolved=""
  if [ "$had_trailing_slash" -eq 1 ] || [ -d "$expanded" ]; then
    resolved="${expanded%/}/${BIN_NAME}"
  else
    resolved="$expanded"
  fi
  resolve_abs_path "$resolved"
}

# Parse Cargo `--message-format=json-render-diagnostics` stdout NDJSON for the
# `compiler-artifact` executable of `bin_name` (supports CARGO_BUILD_TARGET and
# `.cargo/config.toml` `build.target` without external JSON tools like jq).
extract_cargo_executable() {
  local bin_name="$1"
  awk -v bin="$bin_name" '
    function unescape_json_str(s, idx,    n, i, c, nx, out) {
      n = length(s)
      out = ""
      i = idx
      while (i <= n) {
        c = substr(s, i, 1)
        if (c == "\"") {
          return out
        }
        if (c == "\\") {
          i++
          if (i > n) return ""
          nx = substr(s, i, 1)
          if (nx == "\"" || nx == "\\" || nx == "/") {
            out = out nx
          } else if (nx == "n") {
            out = out "\n"
          } else if (nx == "r") {
            out = out "\r"
          } else if (nx == "t") {
            out = out "\t"
          } else if (nx == "b") {
            out = out "\b"
          } else if (nx == "f") {
            out = out "\f"
          } else {
            out = out "\\" nx
          }
        } else {
          out = out c
        }
        i++
      }
      return ""
    }
    index($0, "\"reason\":\"compiler-artifact\"") > 0 &&
    index($0, "\"kind\":[\"bin\"]") > 0 &&
    index($0, "\"name\":\"" bin "\"") > 0 {
      pos = index($0, "\"executable\":\"")
      if (pos > 0) {
        val = unescape_json_str($0, pos + 14)
        if (val != "") {
          found = val
        }
      }
    }
    END {
      if (found != "") {
        printf "%s", found
      }
    }
  '
}

shell_quote_single() {
  local s="$1"
  local out=""
  local rest="$s"
  while :; do
    case "$rest" in
      *"'"*)
        out="${out}${rest%%"'"*}'\\''"
        rest="${rest#*"'"}"
        ;;
      *)
        out="${out}${rest}"
        break
        ;;
    esac
  done
  printf "'%s'" "$out"
}

agent_display_name() {
  case "$1" in
    claude) printf 'Claude Code' ;;
    codex) printf 'Codex CLI' ;;
    antigravity) printf 'Antigravity CLI' ;;
    *) printf '%s' "$1" ;;
  esac
}

agent_default_config_path() {
  case "$1" in
    claude)
      if [ -n "${CLAUDE_CONFIG_DIR:-}" ]; then
        printf '%s/settings.json' "${CLAUDE_CONFIG_DIR%/}"
      else
        printf '%s/.claude/settings.json' "${HOME%/}"
      fi
      ;;
    codex)
      if [ -n "${CODEX_HOME:-}" ]; then
        printf '%s/hooks.json' "${CODEX_HOME%/}"
      else
        printf '%s/.codex/hooks.json' "${HOME%/}"
      fi
      ;;
    antigravity)
      printf '%s/.gemini/config/hooks.json' "${HOME%/}"
      ;;
  esac
}

codex_config_toml_path() {
  if [ -n "${CODEX_HOME:-}" ]; then
    printf '%s/config.toml' "${CODEX_HOME%/}"
  else
    printf '%s/.codex/config.toml' "${HOME%/}"
  fi
}

verify_binary_capabilities() {
  local bin="$1"
  local help_out=""
  if ! help_out="$("$bin" --help 2>&1)"; then
    printf 'error: failed to run %s --help\n%s\n' "$bin" "$help_out" >&2
    exit 1
  fi
  local req_flag
  for req_flag in --target --binary-path --claude-target --codex-target --antigravity-target; do
    case "$help_out" in
      *"$req_flag"*) ;;
      *)
        printf "error: binary %s does not support '%s'; rebuild from this repository or pass an up-to-date --binary\n" \
          "$bin" "$req_flag" >&2
        exit 1
        ;;
    esac
  done
}

require_opt_value() {
  local opt="$1"
  if [ "$#" -lt 2 ] || [ -z "$2" ]; then
    printf 'error: %s requires a value\n' "$opt" >&2
    exit 2
  fi
  case "$2" in
    -*)
      printf "error: %s requires a value (got option '%s'; use '%s=<value>' if the value starts with '-')\n" "$opt" "$2" "$opt" >&2
      exit 2
      ;;
  esac
}

REPLY_VALUE=""
prompt_input() {
  local prompt="$1"
  local default_val="$2"
  if [ "$ASSUME_YES" -eq 1 ]; then
    printf '%s %s [auto]\n' "$prompt" "$default_val"
    REPLY_VALUE="$default_val"
    return 0
  fi
  local reply=""
  printf '%s ' "$prompt"
  if ! IFS= read -r reply; then
    printf '\nerror: unexpected EOF while reading input; aborting without changes.\n' >&2
    exit 1
  fi
  reply="$(trim_ws "$reply")"
  if [ -z "$reply" ]; then
    REPLY_VALUE="$default_val"
  else
    REPLY_VALUE="$reply"
  fi
}

confirm_yn() {
  local prompt="$1"
  local default_yn="${2:-Y}"
  if [ "$ASSUME_YES" -eq 1 ]; then
    printf '%s [auto: %s]\n' "$prompt" "$default_yn"
    [ "$default_yn" = "Y" ]
    return $?
  fi
  local reply=""
  printf '%s ' "$prompt"
  if ! IFS= read -r reply; then
    printf '\nerror: unexpected EOF while waiting for confirmation; aborting.\n' >&2
    exit 1
  fi
  reply="$(trim_ws "$reply")"
  if [ -z "$reply" ]; then
    [ "$default_yn" = "Y" ]
    return $?
  fi
  case "$reply" in
    [yY]|[yY][eE][sS]) return 0 ;;
    [nN]|[nN][oO]) return 1 ;;
    *)
      printf 'Unrecognized response "%s"; treating as No.\n' "$reply"
      return 1
      ;;
  esac
}

# Parse CLI flags.
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --yes)
      ASSUME_YES=1
      shift
      ;;
    --skip-build)
      SKIP_BUILD=1
      shift
      ;;
    --binary)
      if [ "$#" -lt 2 ]; then
        printf 'error: --binary requires a path\n' >&2
        exit 2
      fi
      require_opt_value "--binary" "$2"
      BINARY_OVERRIDE="$2"
      shift 2
      ;;
    --binary=*)
      BINARY_OVERRIDE="${1#--binary=}"
      if [ -z "$BINARY_OVERRIDE" ]; then
        printf 'error: --binary requires a path\n' >&2
        exit 2
      fi
      shift
      ;;
    --install-path)
      if [ "$#" -lt 2 ]; then
        printf 'error: --install-path requires a path\n' >&2
        exit 2
      fi
      require_opt_value "--install-path" "$2"
      INSTALL_PATH_ARG="$2"
      shift 2
      ;;
    --install-path=*)
      INSTALL_PATH_ARG="${1#--install-path=}"
      if [ -z "$INSTALL_PATH_ARG" ]; then
        printf 'error: --install-path requires a path\n' >&2
        exit 2
      fi
      shift
      ;;
    --agents)
      if [ "$#" -lt 2 ]; then
        printf 'error: --agents requires a comma-separated list\n' >&2
        exit 2
      fi
      require_opt_value "--agents" "$2"
      AGENTS_CSV="$2"
      shift 2
      ;;
    --agents=*)
      AGENTS_CSV="${1#--agents=}"
      if [ -z "$AGENTS_CSV" ]; then
        printf 'error: --agents requires a comma-separated list\n' >&2
        exit 2
      fi
      shift
      ;;
    *)
      printf 'error: unknown option: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

# Validate and normalize --agents list.
SELECTED_AGENTS=()
OLD_IFS="$IFS"
IFS=','
for raw_agent in $AGENTS_CSV; do
  trimmed="$(trim_ws "$raw_agent")"
  [ -z "$trimmed" ] && continue
  case "$trimmed" in
    claude|codex|antigravity)
      already=0
      if [ "${#SELECTED_AGENTS[@]}" -gt 0 ]; then
        for existing in "${SELECTED_AGENTS[@]}"; do
          if [ "$existing" = "$trimmed" ]; then
            already=1
            break
          fi
        done
      fi
      if [ "$already" -eq 0 ]; then
        SELECTED_AGENTS+=("$trimmed")
      fi
      ;;
    *)
      IFS="$OLD_IFS"
      printf 'error: unsupported agent in --agents: %s (expected claude, codex, antigravity)\n' "$trimmed" >&2
      exit 2
      ;;
  esac
done
IFS="$OLD_IFS"

if [ "${#SELECTED_AGENTS[@]}" -eq 0 ]; then
  printf 'error: --agents must select at least one agent (claude, codex, antigravity)\n' >&2
  exit 2
fi

if [ -n "${CARGO_TARGET_DIR:-}" ]; then
  RAW_BUILD_TARGET_DIR="$(make_abs_uncollapsed "$(expand_tilde "$CARGO_TARGET_DIR")")"
else
  RAW_BUILD_TARGET_DIR="${SCRIPT_DIR}/target"
fi

if [ -n "$BINARY_OVERRIDE" ]; then
  raw_binary_override="$(make_abs_uncollapsed "$(expand_tilde "$BINARY_OVERRIDE")")"
  # Validate EVERY path component from `/` (including intermediate directory symlinks)
  # BEFORE resolving symlinks, executing, or copying.
  validate_executable_trust "$raw_binary_override"
  BINARY_OVERRIDE="$(resolve_abs_path "$raw_binary_override")"
  if [ ! -f "$BINARY_OVERRIDE" ] || [ ! -x "$BINARY_OVERRIDE" ]; then
    printf 'error: --binary path is not an executable file: %s\n' "$BINARY_OVERRIDE" >&2
    exit 1
  fi
fi

printf '=== %s Installer ===\n' "$BIN_NAME"
if [ "$DRY_RUN" -eq 1 ]; then
  printf '(dry-run mode: no binary or config files will be modified)\n'
fi
printf '\n'

# ==============================================================================
# Step 1: Build & Binary Installation
# ==============================================================================
printf '%s\n' '--- Step 1: Binary Installation ---'

DEFAULT_INSTALL_RAW="${INSTALL_PATH_ARG:-~/.local/bin/${BIN_NAME}}"

prompt_input "Binary install path [Enter for ${DEFAULT_INSTALL_RAW}]:" "$DEFAULT_INSTALL_RAW"
reject_newline_path "$REPLY_VALUE" "binary install path"
validate_raw_binary_parent "$REPLY_VALUE"
INSTALL_PATH="$(resolve_binary_target "$REPLY_VALUE")"

if [ -z "$INSTALL_PATH" ]; then
  printf 'error: binary install path must not be empty\n' >&2
  exit 1
fi

path_basename "$INSTALL_PATH"
INSTALL_BASENAME="$PATH_BASENAME_OUT"
if [ "$INSTALL_BASENAME" != "$BIN_NAME" ]; then
  printf "error: binary install path must be a directory or end with '%s' (got: %s)\n" "$BIN_NAME" "$INSTALL_PATH" >&2
  exit 1
fi

if [ -L "$INSTALL_PATH" ]; then
  printf 'error: refusing to overwrite symlink binary target: %s\n' "$INSTALL_PATH" >&2
  exit 1
fi
if [ -d "$INSTALL_PATH" ]; then
  printf 'error: refusing to overwrite directory binary target: %s\n' "$INSTALL_PATH" >&2
  exit 1
fi
if [ -e "$INSTALL_PATH" ]; then
  check_path_trust "$INSTALL_PATH" "target_file"
fi

path_dirname "$INSTALL_PATH"
INSTALL_DIR="$PATH_DIRNAME_OUT"
validate_dir_chain_trust "$INSTALL_DIR" "target_dir"
printf 'Target binary path: %s\n' "$INSTALL_PATH"

Q_BIN_NAME="$(shell_quote_single "$BIN_NAME")"
Q_INSTALL_PATH="$(shell_quote_single "$INSTALL_PATH")"

if [ -n "$BINARY_OVERRIDE" ]; then
  Q_BINARY_OVERRIDE="$(shell_quote_single "$BINARY_OVERRIDE")"
  BUILD_ACTION="install prebuilt binary (${Q_BINARY_OVERRIDE}) to ${Q_INSTALL_PATH} (will execute binary for CLI verification & hook setup)"
elif [ "$SKIP_BUILD" -eq 1 ]; then
  BUILD_ACTION="install existing build to ${Q_INSTALL_PATH} (skipping cargo build; will execute binary for CLI verification & hook setup)"
else
  BUILD_ACTION="build (cargo build --release --locked --bin ${Q_BIN_NAME} in a fresh private target dir) and install to ${Q_INSTALL_PATH} (will execute binary for CLI verification & hook setup)"
fi

ACTIVE_BIN=""
BINARY_INSTALLED=0
WOULD_INSTALL_BIN=0

if confirm_yn "Proceed to ${BUILD_ACTION}? [Y/n]" "Y"; then
  if [ "$DRY_RUN" -eq 1 ]; then
    WOULD_INSTALL_BIN=1
    printf '[dry-run] Would %s\n' "$BUILD_ACTION"
    # In --dry-run, ONLY execute an explicitly supplied --binary; never auto-execute
    # unrequested build artifacts or PATH binaries.
    if [ -n "$BINARY_OVERRIDE" ]; then
      ACTIVE_BIN="$BINARY_OVERRIDE"
    fi
  else
    SOURCE_BIN=""
    if [ -n "$BINARY_OVERRIDE" ]; then
      SOURCE_BIN="$BINARY_OVERRIDE"
    elif [ "$SKIP_BUILD" -eq 1 ]; then
      raw_source_bin=""
      if [ -n "${CARGO_BUILD_TARGET:-}" ] && [ -x "${RAW_BUILD_TARGET_DIR}/${CARGO_BUILD_TARGET}/release/${BIN_NAME}" ]; then
        raw_source_bin="${RAW_BUILD_TARGET_DIR}/${CARGO_BUILD_TARGET}/release/${BIN_NAME}"
      elif [ -x "${RAW_BUILD_TARGET_DIR}/release/${BIN_NAME}" ]; then
        raw_source_bin="${RAW_BUILD_TARGET_DIR}/release/${BIN_NAME}"
      elif [ -x "$INSTALL_PATH" ]; then
        raw_source_bin="$INSTALL_PATH"
      else
        printf 'error: --skip-build specified, but no prebuilt binary found under %s or %s (pass --binary <PATH>)\n' \
          "$RAW_BUILD_TARGET_DIR" "$INSTALL_PATH" >&2
        exit 1
      fi
      validate_executable_trust "$raw_source_bin"
      SOURCE_BIN="$(resolve_abs_path "$raw_source_bin")"
    else
      if ! command -v cargo >/dev/null 2>&1; then
        printf 'error: cargo not found in PATH; install Rust (1.89+) or pass --binary <PATH>\n' >&2
        exit 1
      fi
      # Create a fresh private 0700 target directory so Cargo never reuses a shared
      # or potentially tampered target/ cache or build script output.
      if [ -n "${CARGO_TARGET_DIR:-}" ]; then
        if [ -L "${RAW_BUILD_TARGET_DIR%/}" ]; then
          printf 'error: refusing symlink CARGO_TARGET_DIR: %s\n' "$RAW_BUILD_TARGET_DIR" >&2
          exit 1
        fi
        BUILD_TARGET_DIR="$(resolve_abs_path "$RAW_BUILD_TARGET_DIR")"
        validate_dir_chain_trust "$BUILD_TARGET_DIR" "target_dir"
        mkdir -p -- "$BUILD_TARGET_DIR"
        validate_dir_chain_trust "$BUILD_TARGET_DIR" "target_dir"
        TMP_BUILD_DIR="$(mktemp -d "${BUILD_TARGET_DIR%/}/.${BIN_NAME}-build.XXXXXX")"
      else
        build_parent="$(resolve_abs_path "${TMPDIR:-/tmp}")"
        validate_dir_chain_trust "$build_parent" "ancestor_dir"
        TMP_BUILD_DIR="$(mktemp -d "${build_parent%/}/${BIN_NAME}-build.XXXXXX")"
      fi
      chmod -- 700 "$TMP_BUILD_DIR"
      validate_dir_chain_trust "$TMP_BUILD_DIR" "target_dir"
      q_tmp_build_dir="$(shell_quote_single "$TMP_BUILD_DIR")"
      printf 'Building release binary (cargo build --release --locked --bin %s --target-dir %s)...\n' \
        "$Q_BIN_NAME" "$q_tmp_build_dir"
      cargo_json="$(cd -- "$SCRIPT_DIR" && CARGO_BUILD_BUILD_DIR="${TMP_BUILD_DIR}/build" cargo build --release --locked --bin "$BIN_NAME" --target-dir "$TMP_BUILD_DIR" --message-format=json-render-diagnostics)"
      SOURCE_BIN="$(printf '%s\n' "$cargo_json" | extract_cargo_executable "$BIN_NAME")"
      if [ -z "$SOURCE_BIN" ]; then
        printf 'error: cargo build succeeded but no compiler-artifact executable for %s was emitted\n' "$BIN_NAME" >&2
        exit 1
      fi
      validate_executable_trust "$SOURCE_BIN"
      SOURCE_BIN="$(resolve_abs_path "$SOURCE_BIN")"
      if [ ! -f "$SOURCE_BIN" ] || [ ! -x "$SOURCE_BIN" ]; then
        printf 'error: expected built binary not found or not executable at %s\n' "$SOURCE_BIN" >&2
        exit 1
      fi
    fi

    mkdir -p -- "$INSTALL_DIR"
    validate_dir_chain_trust "$INSTALL_DIR" "target_dir"
    if [ -L "$INSTALL_PATH" ] || [ -d "$INSTALL_PATH" ]; then
      printf 'error: refusing to overwrite symlink or directory binary target: %s\n' "$INSTALL_PATH" >&2
      exit 1
    fi
    if [ -e "$INSTALL_PATH" ]; then
      check_path_trust "$INSTALL_PATH" "target_file"
    fi
    if [ -e "$INSTALL_PATH" ] && [ "$SOURCE_BIN" -ef "$INSTALL_PATH" ]; then
      verify_binary_capabilities "$INSTALL_PATH"
      printf 'Binary is already in place at %s.\n' "$INSTALL_PATH"
    else
      TMP_STAGE_DIR="$(mktemp -d "${INSTALL_DIR}/.${BIN_NAME}.XXXXXX")"
      chmod -- 700 "$TMP_STAGE_DIR"
      cp -- "$SOURCE_BIN" "${TMP_STAGE_DIR}/${BIN_NAME}"
      chmod -- 755 "${TMP_STAGE_DIR}/${BIN_NAME}"
      # Verify the staged binary works and supports all required CLI options BEFORE
      # replacing any existing binary at $INSTALL_PATH.
      verify_binary_capabilities "${TMP_STAGE_DIR}/${BIN_NAME}"
      if [ -L "$INSTALL_PATH" ] || [ -d "$INSTALL_PATH" ]; then
        printf 'error: refusing to overwrite symlink or directory binary target: %s\n' "$INSTALL_PATH" >&2
        exit 1
      fi
      mv -f -- "${TMP_STAGE_DIR}/${BIN_NAME}" "$INSTALL_PATH"
      rmdir -- "$TMP_STAGE_DIR" 2>/dev/null || rm -rf -- "$TMP_STAGE_DIR"
      TMP_STAGE_DIR=""
      printf 'Installed binary to %s\n' "$INSTALL_PATH"
    fi
    ACTIVE_BIN="$(resolve_abs_path "$INSTALL_PATH")"
    BINARY_INSTALLED=1
  fi

  case ":${PATH:-}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      escaped_dir="$(shell_quote_single "$INSTALL_DIR")"
      printf 'WARNING: %s is not currently in your PATH.\n' "$INSTALL_DIR"
      printf '  Add this to your shell profile (e.g. ~/.zshrc or ~/.bashrc):\n'
      # shellcheck disable=SC2016
      printf '    export PATH=%s:"$PATH"\n' "$escaped_dir"
      ;;
  esac
else
  printf 'Skipped binary installation.\n'
  if [ -n "$BINARY_OVERRIDE" ]; then
    ACTIVE_BIN="$BINARY_OVERRIDE"
    printf 'Using prebuilt binary (will execute for CLI verification & hook previews/installation): %s\n' "$ACTIVE_BIN"
  elif [ "$DRY_RUN" -eq 0 ] && [ -x "$INSTALL_PATH" ]; then
    ACTIVE_BIN="$(resolve_abs_path "$INSTALL_PATH")"
    printf 'Using existing binary (will execute for CLI verification & hook previews/installation): %s\n' "$ACTIVE_BIN"
  fi
fi

printf '\n'

# ==============================================================================
# Step 2: Per-Agent Hook Configuration
# ==============================================================================
printf '%s\n' '--- Step 2: Agent Hook Configuration ---'

CODEX_INSTALLED=0
ANY_HOOK_ERRORS=0
CONFIGURED_CLAUDE_TARGET=""
CONFIGURED_CODEX_TARGET=""
CONFIGURED_ANTIGRAVITY_TARGET=""

if [ -z "$ACTIVE_BIN" ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] No --binary was provided; showing planned hook commands without executing any binary.\n'
    printf "          Pass '--binary <PATH>' to render live detailed hook diffs.\n"
    for agent in "${SELECTED_AGENTS[@]}"; do
      display_name="$(agent_display_name "$agent")"
      default_cfg="$(agent_default_config_path "$agent")"
      if [ -e "$default_cfg" ]; then
        exists_note="exists"
      else
        exists_note="does not exist yet"
      fi

      printf '\n[%s]\n' "$display_name"
      printf '  Default config: %s (%s)\n' "$default_cfg" "$exists_note"

      prompt_input "  Target path [Enter for default, or 'skip'/'s' to skip]:" "$default_cfg"
      case "$REPLY_VALUE" in
        [sS]|[sS][kK][iI][pP])
          printf '  Skipped %s.\n' "$display_name"
          continue
          ;;
      esac

      target_path="$(expand_tilde "$REPLY_VALUE")"
      q_agent="$(shell_quote_single "$agent")"
      q_target_flag="$(shell_quote_single "--target=${target_path}")"
      q_bin_flag="$(shell_quote_single "--binary-path=${INSTALL_PATH}")"
      printf '  [dry-run] Planned command: %s install --agent %s %s %s\n' \
        "$Q_INSTALL_PATH" "$q_agent" "$q_target_flag" "$q_bin_flag"
      if confirm_yn "  Write changes to ${target_path}? [Y/n]" "Y"; then
        printf '  [dry-run] Skipping write to %s.\n' "$target_path"
        case "$agent" in
          claude) CONFIGURED_CLAUDE_TARGET="$target_path" ;;
          codex) CONFIGURED_CODEX_TARGET="$target_path" ;;
          antigravity) CONFIGURED_ANTIGRAVITY_TARGET="$target_path" ;;
        esac
      else
        printf '  Skipped writing %s (file untouched).\n' "$target_path"
      fi
    done
  else
    printf 'No executable %s binary is available; skipping hook configuration.\n' "$BIN_NAME"
  fi
else
  ACTIVE_BIN="$(resolve_abs_path "$ACTIVE_BIN")"
  validate_executable_trust "$ACTIVE_BIN"
  verify_binary_capabilities "$ACTIVE_BIN"

  if [ "$DRY_RUN" -eq 1 ] && [ "$WOULD_INSTALL_BIN" -eq 1 ]; then
    HOOK_BIN_PATH="$INSTALL_PATH"
  else
    # Hooks will reference ACTIVE_BIN directly: verify basename matches `lossless-agent-ctx`.
    path_basename "$ACTIVE_BIN"
    active_base="$PATH_BASENAME_OUT"
    if [ "$active_base" != "$BIN_NAME" ]; then
      printf "error: cannot register hooks using binary '%s' because its basename is not '%s' (approve Step 1 binary installation or rename the binary to '%s')\n" \
        "$ACTIVE_BIN" "$BIN_NAME" "$BIN_NAME" >&2
      exit 1
    fi
    HOOK_BIN_PATH="$ACTIVE_BIN"
  fi

  for agent in "${SELECTED_AGENTS[@]}"; do
    display_name="$(agent_display_name "$agent")"
    default_cfg="$(agent_default_config_path "$agent")"
    if [ -e "$default_cfg" ]; then
      exists_note="exists"
    else
      exists_note="does not exist yet"
    fi

    printf '\n[%s]\n' "$display_name"
    printf '  Default config: %s (%s)\n' "$default_cfg" "$exists_note"

    prompt_input "  Target path [Enter for default, or 'skip'/'s' to skip]:" "$default_cfg"
    case "$REPLY_VALUE" in
      [sS]|[sS][kK][iI][pP])
        printf '  Skipped %s.\n' "$display_name"
        continue
        ;;
    esac

    target_path="$(expand_tilde "$REPLY_VALUE")"
    printf '  Previewing changes for %s...\n' "$target_path"

    if ! preview_out="$("$ACTIVE_BIN" install --agent "$agent" --target="$target_path" --binary-path="$HOOK_BIN_PATH" --dry-run 2>&1)"; then
      printf '  ERROR previewing %s (%s):\n%s\n' "$display_name" "$target_path" "$preview_out" >&2
      ANY_HOOK_ERRORS=1
      continue
    fi
    printf '%s\n' "$preview_out" | while IFS= read -r pline; do
      printf '    %s\n' "$pline"
    done

    if confirm_yn "  Write changes to ${target_path}? [Y/n]" "Y"; then
      if [ "$DRY_RUN" -eq 1 ]; then
        printf '  [dry-run] Skipping write to %s.\n' "$target_path"
      else
        if install_out="$("$ACTIVE_BIN" install --agent "$agent" --target="$target_path" --binary-path="$HOOK_BIN_PATH" 2>&1)"; then
          printf '%s\n' "$install_out" | while IFS= read -r iline; do
            printf '    %s\n' "$iline"
          done
          case "$agent" in
            claude) CONFIGURED_CLAUDE_TARGET="$target_path" ;;
            codex)
              CONFIGURED_CODEX_TARGET="$target_path"
              CODEX_INSTALLED=1
              ;;
            antigravity) CONFIGURED_ANTIGRAVITY_TARGET="$target_path" ;;
          esac
        else
          printf '  ERROR installing %s hook to %s:\n%s\n' "$display_name" "$target_path" "$install_out" >&2
          ANY_HOOK_ERRORS=1
        fi
      fi
    else
      printf '  Skipped writing %s (file untouched).\n' "$target_path"
    fi
  done
fi

printf '\n'

# ==============================================================================
# Step 3: Post-Install Guidance & Verification
# ==============================================================================
printf '%s\n' '--- Step 3: Post-Install Guidance & Verification ---'

DOCTOR_ARGS=()
if [ -n "$CONFIGURED_CLAUDE_TARGET" ]; then
  DOCTOR_ARGS+=("--claude-target=${CONFIGURED_CLAUDE_TARGET}")
fi
if [ -n "$CONFIGURED_CODEX_TARGET" ]; then
  DOCTOR_ARGS+=("--codex-target=${CONFIGURED_CODEX_TARGET}")
fi
if [ -n "$CONFIGURED_ANTIGRAVITY_TARGET" ]; then
  DOCTOR_ARGS+=("--antigravity-target=${CONFIGURED_ANTIGRAVITY_TARGET}")
fi

DOCTOR_JSON=""
if [ -n "$ACTIVE_BIN" ]; then
  if [ "${#DOCTOR_ARGS[@]}" -gt 0 ]; then
    DOCTOR_JSON="$("$ACTIVE_BIN" doctor "${DOCTOR_ARGS[@]}")"
  else
    DOCTOR_JSON="$("$ACTIVE_BIN" doctor)"
  fi
elif [ "$DRY_RUN" -eq 1 ]; then
  printf '[dry-run] Planned verification command: %s doctor' "$Q_INSTALL_PATH"
  if [ "${#DOCTOR_ARGS[@]}" -gt 0 ]; then
    for darg in "${DOCTOR_ARGS[@]}"; do
      printf ' %s' "$(shell_quote_single "$darg")"
    done
  fi
  printf '\n'
fi

if [ "$CODEX_INSTALLED" -eq 1 ]; then
  codex_cfg="$(codex_config_toml_path)"
  limit_status="$(printf '%s\n' "$DOCTOR_JSON" | awk '
    !done && match($0, /"tool_output_token_limit_status"[[:space:]]*:[[:space:]]*"[^"]+"/) {
      s = substr($0, RSTART, RLENGTH)
      sub(/^"tool_output_token_limit_status"[[:space:]]*:[[:space:]]*"/, "", s)
      sub(/"$/, "", s)
      print s
      done = 1
    }
  ')"
  detected_limit="$(printf '%s\n' "$DOCTOR_JSON" | awk '
    !done && match($0, /"tool_output_token_limit"[[:space:]]*:[[:space:]]*[0-9]+/) {
      s = substr($0, RSTART, RLENGTH)
      sub(/^"tool_output_token_limit"[[:space:]]*:[[:space:]]*/, "", s)
      print s
      done = 1
    }
  ')"
  printf '\n[Codex CLI Post-Install Checklist]\n'
  printf "  1. Start 'codex' and open '/hooks' to review and trust the new %s entries.\n" "$BIN_NAME"
  printf "     (Codex skips untrusted hooks until approved in '/hooks'.)\n"
  case "$limit_status" in
    set)
      printf "  2. Found top-level 'tool_output_token_limit = %s' in %s.\n" "$detected_limit" "$codex_cfg"
      ;;
    unset)
      printf "  2. Top-level 'tool_output_token_limit' is not set in %s.\n" "$codex_cfg"
      printf "     Add the following at the TOP LEVEL (before any '[section]' header) of %s:\n" "$codex_cfg"
      printf '       tool_output_token_limit = 80000\n'
      printf '     (This installer intentionally does not modify %s.)\n' "$codex_cfg"
      ;;
    invalid)
      printf "  2. Top-level 'tool_output_token_limit' in %s has an invalid value (must be a positive integer).\n" "$codex_cfg"
      printf "     Replace the existing top-level 'tool_output_token_limit' key in %s with:\n" "$codex_cfg"
      printf '       tool_output_token_limit = 80000\n'
      printf '     (Do not add a duplicate key; this installer intentionally does not modify %s.)\n' "$codex_cfg"
      ;;
    *)
      printf "  2. Could not read or parse %s.\n" "$codex_cfg"
      printf "     Inspect and repair %s, then ensure top-level 'tool_output_token_limit = 80000' is set.\n" "$codex_cfg"
      ;;
  esac
fi

if [ -n "$ACTIVE_BIN" ]; then
  printf "\nRunning '%s doctor'...\n" "$ACTIVE_BIN"
  printf '%s\n' "$DOCTOR_JSON"
fi

if [ "$ANY_HOOK_ERRORS" -ne 0 ]; then
  printf '\nCompleted with one or more hook installation errors (see above).\n' >&2
  exit 1
fi

if [ "$DRY_RUN" -eq 1 ]; then
  printf '\nDry-run complete (no files were modified).\n'
elif [ "$BINARY_INSTALLED" -eq 1 ] || [ -n "$ACTIVE_BIN" ]; then
  printf '\nSetup complete.\n'
fi
