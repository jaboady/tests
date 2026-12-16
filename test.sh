(
    set -e
    set -o pipefail
    umask 077

    cd "$HOME/Downloads"

    echo "=== HARDWARE VALIDATION ==="

    test "$(sudo dmidecode -s system-product-name)" = "VP6650"

    test "$(sudo dmidecode -s bios-version)" = "1.30"

    test -d /sys/firmware/efi

    echo "SUCCESS: Hardware and UEFI validated"

    echo "=== FLASHLI DOWNLOAD ==="

    wget -O flashli.tar.gz \
      https://github.com/protectli-root/protectli-firmware-updater/releases/download/v1.1.62/flashli.tar.gz

    echo "=== FLASHLI SHA256 ==="

    echo "f091c6a8f055c2cc828c9fb1098d5c471e864122deb81e83b0a650d1a35fb54f  flashli.tar.gz" \
      | sha256sum --check --strict

    echo "=== ARCHIVE VALIDATION ==="

    gzip -t flashli.tar.gz

    tar -xzf flashli.tar.gz

    cd protectli-firmware-updater-1.1.62

    echo "=== FIRMWARE SHA256 ==="

    echo "810c434bd0ce4018cd1dda3c591ddf67764b2a7929557742cd0f30dab7cf38dc  images/vp6650_ADZ6L514.bin" \
      | sha256sum --check --strict

    echo "=== FINAL VALIDATION ==="

    echo "SUCCESS: Flashli validated"
    echo "SUCCESS: AMI 1.80 firmware validated"
    echo "SUCCESS: Pre-flash software checks passed"
)
