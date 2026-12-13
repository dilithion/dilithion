#!/usr/bin/env bash
# Fails if any website/**/*.html loads an external script (src="http...) without an integrity= attribute.
# Usage: check_site_script_integrity.sh [--self-test] [dir]   (dir defaults to website)
set -u

scan() {
  local dir="$1" bad=0 f tag
  while IFS= read -r -d '' f; do
    # one <script ...> tag per line, even where a tag spans lines
    while IFS= read -r tag; do
      case "$tag" in
        *integrity=*) ;;
        *) echo "MISSING integrity: $f: $tag"; bad=1 ;;
      esac
    done < <(tr -d '\r' < "$f" | tr '\n' ' ' | grep -oiE '<script[^>]*src=["'"'"']?https?:[^>]*>' || true)
  done < <(find "$dir" -name '*.html' -print0)
  return $bad
}

if [ "${1:-}" = "--self-test" ]; then
  t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
  mkdir -p "$t/good" "$t/bad"
  echo '<script src="https://cdn.example/a.js" integrity="sha384-x" crossorigin="anonymous"></script><script src="js/local.js"></script>' > "$t/good/a.html"
  printf '<script\n src="https://cdn.example/a.js"></script>\n' > "$t/bad/a.html"
  scan "$t/good" >/dev/null || { echo "self-test FAILED: good fixture rejected"; exit 1; }
  scan "$t/bad" >/dev/null && { echo "self-test FAILED: bad fixture accepted"; exit 1; }
  echo "self-test OK"; exit 0
fi

dir="${1:-website}"
if scan "$dir"; then echo "OK: every external script under $dir carries integrity="; else exit 1; fi
