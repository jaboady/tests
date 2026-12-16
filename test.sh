sudo apt-get update && sudo apt-get install -y smartmontools


echo "=== BIOS ==="
sudo dmidecode -s bios-version

echo "=== CPU ==="
lscpu | grep -E 'Model name|^CPU\(s\):'

echo "=== MEMORY ==="
free -h

echo "=== STORAGE ==="
lsblk -d -o NAME,SIZE,MODEL,TRAN

echo "=== SSD SMART HEALTH ==="
for disk in $(lsblk -dn -o NAME,TRAN | awk '$2=="sata"{print $1}'); do
    echo "--- /dev/$disk ---"
    sudo smartctl -H -A "/dev/$disk"
done

echo "=== NETWORK CONTROLLERS ==="
lspci -nn | grep -i ethernet

echo "=== NETWORK INTERFACES ==="
ip -br link

echo "=== TPM ==="
ls -l /dev/tpm*

echo "=== UEFI ==="
test -d /sys/firmware/efi && echo "UEFI: OK"

echo "=== SECURE BOOT ==="
mokutil --sb-state

echo "=== HARDWARE ERRORS ==="
sudo dmesg --level=err,crit,alert,emerg

echo "=== END OF HARDWARE AUDIT ==="
