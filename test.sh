(
set -e
umask 077

mkdir -p "$HOME/Tranolab/opnsense"
cd "$HOME/Tranolab/opnsense"

BASE="https://pkg.opnsense.org/releases/26.7"
IMAGE="OPNsense-26.7-vga-amd64.img"

echo "=== DOWNLOAD ==="

wget -c "$BASE/$IMAGE.bz2"
wget -c "$BASE/$IMAGE.sig"
wget -c "$BASE/OPNsense-26.7.pub"

echo "=== SHA256 VALIDATION ==="

echo "d975ed876e0650f6a5bf30b2e97218c5eaa370bef6597b19f43e22c1b950d3fc  $IMAGE.bz2" \
    | sha256sum --check --strict

echo "=== EXTRACTION ==="

bzip2 -dk "$IMAGE.bz2"

echo "=== SIGNATURE VALIDATION ==="

openssl base64 -d \
    -in "$IMAGE.sig" \
    -out image.sig

openssl dgst -sha256 \
    -verify OPNsense-26.7.pub \
    -signature image.sig \
    "$IMAGE"

echo "=== FINAL VALIDATION ==="

ls -lh "$IMAGE"

echo "SUCCESS: OPNsense image checks passed"
)
