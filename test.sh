cd "$HOME/Downloads"

tar -xzf flashli.tar.gz

cd protectli-firmware-updater-1.1.62

pwd
ls -lh



echo "=== VP6650 FIRMWARE ==="
find images -maxdepth 1 -type f -iname '*vp6650*' \
    -exec ls -lh {} \; \
    -exec sha256sum {} \;

echo "=== FLASHLI CONFIGURATION ==="
grep -in -A 15 -B 5 'vp6650' flashli/configurations.py

echo "=== HARDWARE IDENTIFICATION ==="
sudo dmidecode -s system-manufacturer
sudo dmidecode -s system-product-name
sudo dmidecode -s baseboard-product-name

echo "=== CURRENT BIOS ==="
sudo dmidecode -s bios-version
sudo dmidecode -s bios-release-date
