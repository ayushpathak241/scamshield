#!/usr/bin/env bash
# ScamShield environment check. READ-ONLY: installs nothing, changes nothing.
# Prints an OK / MISSING table for every tool the project needs on macOS.
# Note: no "set -e" on purpose - a failing probe must print MISSING, not abort.

row() { printf "%-26s %-9s %s\n" "$1" "$2" "$3"; }

# check NAME COMMAND VERSION_COMMAND
# A tool is OK only if COMMAND succeeds (exit code 0).
check() {
  local name="$1" probe="$2" vercmd="$3" ver
  if eval "$probe" >/dev/null 2>&1; then
    ver=$(eval "$vercmd" 2>&1 | head -n1)
    row "$name" "OK" "$ver"
  else
    row "$name" "MISSING" "-"
  fi
}

port_free() { ! lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }
out_port() { nc -z -G 5 "$1" "$2" >/dev/null 2>&1; }

echo "=== ScamShield Mac check ($(date '+%d %b %Y')) ==="
row "ITEM" "STATUS" "DETAIL"
row "----" "------" "------"

echo "--- Platform ---"
row "macOS / arch" "INFO" "$(sw_vers -productVersion 2>/dev/null) / $(uname -m)"
row "Shell" "INFO" "$SHELL"

echo "--- Tools ---"
check "Xcode CLT"        "xcode-select -p"                        "xcode-select -p"
check "Git"              "command -v git"                         "git --version"
check "dig"              "command -v dig"                         "dig -v"
check "traceroute"       "command -v traceroute"                  "echo present"
check "ping"             "command -v ping"                        "echo present"
check "openssl"          "command -v openssl"                     "openssl version"
check "make"             "command -v make"                        "make --version"
check "curl"             "command -v curl"                        "curl --version"
check "nc"               "command -v nc"                          "echo present"
check "Homebrew"         "test -x /opt/homebrew/bin/brew"         "/opt/homebrew/bin/brew --version"
check "Python 3.12 (brew)" "test -x /opt/homebrew/bin/python3.12" "/opt/homebrew/bin/python3.12 --version"
check "Docker CLI"       "command -v docker"                      "docker --version"
check "Docker Compose"   "docker compose version"                 "docker compose version"
check "Docker daemon"    "docker info"                            "echo running"
check "mkcert"           "command -v mkcert"                      "mkcert -version"
check "nss (certutil)"   "command -v certutil || test -x /opt/homebrew/opt/nss/bin/certutil" "echo present"
check "MySQL client"     "command -v mysql || test -x /opt/homebrew/opt/mysql-client/bin/mysql" "(command -v mysql >/dev/null && mysql --version) || /opt/homebrew/opt/mysql-client/bin/mysql --version"
check "Wireshark"        "test -d /Applications/Wireshark.app"    "echo installed"
check "ChmodBPF"         "ls /Library/LaunchDaemons/*ChmodBPF* /Library/Application\\ Support/Wireshark/ChmodBPF" "echo installed"
check "Postman"          "test -d /Applications/Postman.app"      "echo installed"
check "Cyberduck"        "test -d /Applications/Cyberduck.app"    "echo installed"

echo "--- Python / conda ---"
row "python3 resolves to" "INFO" "$(command -v python3) ($(python3 --version 2>&1))"
case "$(command -v python3)" in
  *miniconda*|*anaconda*|*conda*) row "python3 is conda?" "WARNING" "yes - project must use brew Python venv" ;;
  *) row "python3 is conda?" "OK" "no" ;;
esac
if [ -n "$CONDA_DEFAULT_ENV" ]; then
  row "conda env active" "WARNING" "$CONDA_DEFAULT_ENV (auto-activation likely on)"
else
  row "conda env active" "OK" "none"
fi
for CONDA in conda /opt/miniconda3/bin/conda; do
  if command -v "$CONDA" >/dev/null 2>&1; then
    row "conda auto_activate" "INFO" "$("$CONDA" config --show auto_activate auto_activate_base 2>/dev/null | tr '\n' ' ')"
    break
  fi
done

echo "--- Resources ---"
row "Free disk" "INFO" "$(df -h / | awk 'NR==2{print $4" free"}')"
for p in 8443 2121 3306; do
  if port_free "$p"; then row "Local port $p" "OK" "free"; else row "Local port $p" "BUSY" "in use"; fi
done

echo "--- Outbound network ---"
if out_port pop.gmail.com 995;  then row "pop.gmail.com:995 (POP3S)" "OK" "reachable"; else row "pop.gmail.com:995 (POP3S)" "MISSING" "blocked/unreachable"; fi
if out_port smtp.gmail.com 587; then row "smtp.gmail.com:587 (SMTP)" "OK" "reachable"; else row "smtp.gmail.com:587 (SMTP)" "MISSING" "blocked/unreachable"; fi
if dig +time=3 +tries=1 @8.8.8.8 google.com A +short 2>/dev/null | grep -q .; then
  row "DNS UDP/53 (8.8.8.8)" "OK" "answers"
else
  row "DNS UDP/53 (8.8.8.8)" "MISSING" "no answer"
fi
echo "=== done ==="
