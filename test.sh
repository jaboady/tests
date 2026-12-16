cd "$HOME/Downloads"

wget -qO flashli-release.json \
  https://api.github.com/repos/protectli-root/protectli-firmware-updater/releases/tags/v1.1.62


python3 - <<'PY'
import json
import hashlib

with open("flashli-release.json") as f:
    release = json.load(f)

print("=== RELEASE INFORMATION ===")
print("Version:", release["tag_name"])
print("Published:", release["published_at"])
print("Draft:", release["draft"])
print("Prerelease:", release["prerelease"])

print("\n=== ARCHIVE VALIDATION ===")

asset = next(a for a in release["assets"]
             if a["name"] == "flashli.tar.gz")

with open("flashli.tar.gz", "rb") as f:
    actual = "sha256:" + hashlib.sha256(f.read()).hexdigest()

expected = asset.get("digest")

print("EXPECTED:", expected)
print("ACTUAL:  ", actual)

if not expected:
    print("PENDING: No official digest available")
elif expected == actual:
    print("SUCCESS: Flashli SHA256 validated")
else:
    print("ERROR: SHA256 mismatch")
    raise SystemExit(1)
PY
